//! The authenticator: holds the gateway's private key, proves it to clients, checks their proofs
//! and hands verified connections to workers. It never sees a session.

use crate::packets::Packets;
use std::collections::HashMap;
use std::net::IpAddr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use wscage_protocol::MAX_HANDSHAKE;
use wscage_protocol::handshake::ServerProved;
use wscage_protocol::suite::{PublicKey, SigningKey, hex};
use wscaged_linux::{Context as _, Res, ipc};
use wscaged_runtime::manager::AuthStart;
use wscaged_runtime::proto::{AuthPolicy, Begin, Binding, FromAuth, ToAuth};
use wscaged_runtime::site;

/// Wait for each automatic answer.
const ANSWER: Duration = Duration::from_secs(15);
/// The client may ask its user about an unknown gateway before it sends its proof.
const PROOF: Duration = Duration::from_secs(75);

struct State {
    policy: Option<Arc<AuthPolicy>>,
    /// Running handshakes by peer.
    pending: HashMap<IpAddr, usize>,
    /// Waiting for the manager's decision.
    binds: HashMap<u64, oneshot::Sender<OwnedFd>>,
    next: u64,
}

struct Shared {
    key: SigningKey,
    ctl: Packets,
    state: Mutex<State>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("no code panics while holding it")
    }

    /// The stream limit of a profile, if this ingress serves it.
    fn limit(&self, ingress: usize, uuid: &[u8; 16]) -> Option<(Arc<AuthPolicy>, u16)> {
        let p = self.state().policy.clone()?;
        let limit = p.ingress.get(ingress)?.iter().find(|r| r.0 == *uuid)?.1;
        Some((p, limit))
    }

    /// The same, if this client may use it.
    fn granted(
        &self,
        ingress: usize,
        uuid: &[u8; 16],
        client: &PublicKey,
    ) -> Option<(Arc<AuthPolicy>, u16)> {
        let (p, limit) = self.limit(ingress, uuid)?;
        let grants = &p.clients.iter().find(|c| c.0 == client.as_bytes())?.1;
        grants.contains(uuid).then_some((p, limit))
    }
}

pub fn run(s: AuthStart) -> Res<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ctx("start runtime")?;
    rt.block_on(serve(s))
}

async fn serve(s: AuthStart) -> Res<()> {
    let key = site::receive_host_key(&s.key)?;
    drop(s.key);
    let state = State {
        policy: None,
        pending: HashMap::new(),
        binds: HashMap::new(),
        next: 1,
    };
    let ctl = Packets::new(s.ctl).ctx("control channel")?;
    let shared = Arc::new(Shared {
        key,
        ctl,
        state: Mutex::new(state),
    });
    let mut frontends = Vec::new();
    for (i, fd) in s.frontends.into_iter().enumerate() {
        frontends.push(listen(&shared, i, fd)?);
    }
    shared
        .ctl
        .post(&FromAuth::Ready, &[])
        .await
        .ctx("control channel")?;
    let mut candidate = None;
    while let Some((m, mut fds)) = shared.ctl.next::<ToAuth>().await.ctx("control channel")? {
        match m {
            ToAuth::Prepare => {
                let r = prepare(&shared.key, fds);
                let verdict = r.map(|p| candidate = Some(Arc::new(p)));
                shared
                    .ctl
                    .post(&FromAuth::Prepared(verdict), &[])
                    .await
                    .ctx("control channel")?;
            }
            ToAuth::Commit => shared.state().policy = candidate.take(),
            ToAuth::Abort => candidate = None,
            ToAuth::Granted(handle) => {
                if let (Some(tx), Some(fd)) = (shared.state().binds.remove(&handle), fds.pop()) {
                    let _ = tx.send(fd);
                }
            }
            ToAuth::Refused(handle) => drop(shared.state().binds.remove(&handle)),
            ToAuth::Frontend(i) => {
                let fd = fds.pop().ok_or("the manager sent no channel")?;
                let old = frontends.get_mut(i as usize).ok_or("unknown ingress")?;
                old.abort();
                *old = listen(&shared, i as usize, fd)?;
            }
        }
    }
    Ok(())
}

/// Reads a candidate policy. On reload it also proves that the host key stays the same.
fn prepare(active: &SigningKey, fds: Vec<OwnedFd>) -> Res<AuthPolicy> {
    let mut fds = fds.into_iter();
    let policy = ipc::read_blob(fds.next().ok_or("the manager sent no policy")?)?;
    if let Some(key) = fds.next()
        && site::receive_host_key(&key)?.public() != active.public()
    {
        return Err("the host key changed, which needs a restart".into());
    }
    Ok(policy)
}

/// Accepts new WebSockets from one frontend.
fn listen(shared: &Arc<Shared>, ingress: usize, fd: OwnedFd) -> Res<JoinHandle<()>> {
    let from = Packets::new(fd).ctx("frontend channel")?;
    let shared = shared.clone();
    Ok(tokio::spawn(async move {
        // The channel closes with its frontend, whose replacement brings a new one.
        while let Ok(Some((Begin { uuid, peer }, mut fds))) = from.next::<Begin>().await {
            let Some(fd) = fds.pop() else { return };
            let peer = peer.to_canonical();
            if let Some(slot) = Pending::take(&shared, peer)
                && let Ok(data) = Packets::new(fd)
            {
                tokio::spawn(handshake(slot, ingress, uuid, peer, data));
            } else {
                let _ = shared.ctl.post(&FromAuth::Failed(uuid), &[]).await;
            }
        }
    }))
}

/// Counts one running handshake for as long as it lives.
struct Pending(Arc<Shared>, IpAddr);

impl Pending {
    fn take(shared: &Arc<Shared>, peer: IpAddr) -> Option<Pending> {
        let mut s = shared.state();
        let max = s.policy.as_ref()?.max_pending;
        let total: usize = s.pending.values().sum();
        // Half for one address: enough for a reverse proxy, and never everything.
        if total >= max || s.pending.get(&peer).is_some_and(|n| *n >= max / 2) {
            return None;
        }
        *s.pending.entry(peer).or_default() += 1;
        Some(Pending(shared.clone(), peer))
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        let mut s = self.0.state();
        if let Some(n) = s.pending.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                s.pending.remove(&self.1);
            }
        }
    }
}

async fn handshake(slot: Pending, ingress: usize, uuid: [u8; 16], peer: IpAddr, data: Packets) {
    let shared = slot.0.clone();
    // The peer learns nothing about the reason. Its channel just closes.
    if exchange(&shared, ingress, uuid, peer, data).await.is_none() {
        let _ = shared.ctl.post(&FromAuth::Failed(uuid), &[]).await;
    }
}

/// `None` if the handshake failed before the manager could decide on it.
async fn exchange(
    shared: &Shared,
    ingress: usize,
    uuid: [u8; 16],
    peer: IpAddr,
    data: Packets,
) -> Option<()> {
    let receive = async |limit| timeout(limit, data.data(MAX_HANDSHAKE)).await.ok()?.ok()?;
    let send = async |b: Vec<u8>| timeout(ANSWER, data.send(&b, &[])).await.ok()?.ok();

    shared.limit(ingress, &uuid)?;
    let hello = receive(ANSWER).await?;
    let (st, server_hello, proof) = ServerProved::respond(&uuid, &shared.key, &hello).ok()?;
    send(server_hello).await?;
    send(proof).await?;
    let st = st.client_proof(&receive(PROOF).await?).ok()?;
    let (client, transcript) = (st.client.clone(), hex(&st.transcript[..12]));
    let (_, limit) = shared.granted(ingress, &uuid, &client)?;
    let (st, accept) = st.accept(limit).ok()?;
    send(accept).await?;
    let secrets = st.confirm(&receive(ANSWER).await?).ok()?;

    // A reload may have changed the policy since then. The manager decides on the current one.
    let (policy, _) = shared
        .granted(ingress, &uuid, &client)
        .filter(|g| g.1 == limit)?;
    let (tx, rx) = oneshot::channel();
    let handle = {
        let mut s = shared.state();
        s.next += 1;
        let handle = s.next;
        s.binds.insert(handle, tx);
        handle
    };
    let binding = Binding {
        handle,
        ingress: ingress as u32,
        uuid,
        fingerprint: client.fingerprint(),
        transcript,
        limit,
        generation: policy.generation,
        peer,
    };
    shared.ctl.post(&FromAuth::Bind(binding), &[]).await.ok()?;
    // From here on the manager counts the outcome.
    let worker = timeout(ANSWER, rx).await;
    shared.state().binds.remove(&handle);
    if let Ok(Ok(worker)) = worker {
        // This process keeps neither the channel nor the secrets.
        let _ = ipc::send_raw(&worker, &secrets[..], &[data.as_fd()], false);
    }
    Some(())
}
