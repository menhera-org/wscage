//! The signed hybrid handshake. Each state is its own type, so that only the next expected
//! message can be processed.

use crate::cbor::{Dec, Enc};
use crate::msg::Msg;
use crate::record::{
    APPLICATION, Channel, HANDSHAKE, Half, Handoff, TO_CLIENT, TO_SERVER, traffic_secret,
};
use crate::secret::Secret;
use crate::suite::{
    self, KEM_CT_LEN, KEM_KEY_LEN, KemKey, PublicKey, SIGNATURE_LEN, SUITE, SigningKey,
};
use crate::{Error, MAX_HANDSHAKE, PROTOCOL, Result, random};

const VERSION: u8 = 2;
const SERVER_CTX: &[u8] = b"wscage.v2/server";
const CLIENT_CTX: &[u8] = b"wscage.v2/client";

type Prk = Secret<48>;

fn hello(kind: u8, rnd: &[u8; 32], share: &[u8]) -> Vec<u8> {
    Enc::array(5)
        .uint(kind)
        .uint(VERSION)
        .uint(SUITE)
        .bytes(rnd)
        .bytes(share)
        .done()
}

fn parse_hello<const N: usize>(b: &[u8], kind: u8) -> Result<[u8; N]> {
    if b.len() > MAX_HANDSHAKE {
        return Err(Error::Limit);
    }
    let mut d = Dec::new(b);
    if (d.array()?, d.uint()?, d.uint()?, d.uint()?)
        != (5, kind.into(), VERSION.into(), SUITE.into())
    {
        return Err(Error::Malformed);
    }
    d.fixed::<32>()?;
    let share = d.fixed()?;
    d.end()?;
    Ok(share)
}

fn t0(uuid: &[u8; 16], c: &[u8], s: &[u8]) -> [u8; 48] {
    let e = Enc::array(6)
        .bytes(PROTOCOL)
        .uint(VERSION)
        .uint(SUITE)
        .bytes(uuid)
        .bytes(c)
        .bytes(s);
    suite::sha384(&e.done())
}

fn chain(t: &[u8; 48], proof: &[u8]) -> [u8; 48] {
    suite::sha384(&Enc::array(2).bytes(t).bytes(proof).done())
}

fn signed(role: u8, t: &[u8; 48], pk: &PublicKey) -> Vec<u8> {
    Enc::array(3)
        .uint(role)
        .bytes(t)
        .bytes(pk.as_bytes())
        .done()
}

fn make_proof(role: u8, t: &[u8; 48], key: &SigningKey, ctx: &[u8]) -> Vec<u8> {
    let sig = key.sign(&signed(role, t, key.public()), ctx);
    Enc::array(3)
        .uint(role)
        .bytes(key.public().as_bytes())
        .bytes(&sig[..])
        .done()
}

fn check_proof(plain: &[u8], role: u8, t: &[u8; 48], ctx: &[u8]) -> Result<PublicKey> {
    let mut d = Dec::new(plain);
    if (d.array()?, d.uint()?) != (3, role.into()) {
        return Err(Error::Malformed);
    }
    let pk = PublicKey::from_bytes(d.bytes(suite::PUBLIC_KEY_LEN)?)?;
    let sig = d.fixed::<SIGNATURE_LEN>()?;
    d.end()?;
    pk.verify(&signed(role, t, &pk), ctx, &sig)?;
    Ok(pk)
}

fn half(prk: &Prk, phase: u8, dir: u8, t: &[u8; 48]) -> Half {
    Half::new(phase, dir, *t, traffic_secret(prk, phase, dir, t))
}

// ---- client ----

/// Sent a ClientHello, waits for the ServerHello.
pub struct ClientHello {
    uuid: [u8; 16],
    kem: KemKey,
    hello: Vec<u8>,
}

/// Waits for the server proof.
pub struct ClientKeyed {
    t0: [u8; 48],
    prk: Prk,
}

/// Verified the server proof. The caller must now apply its pin policy to [`Self::gateway`].
pub struct ClientVerified {
    pub gateway: PublicKey,
    t1: [u8; 48],
    t0: [u8; 48],
    prk: Prk,
}

/// Sent the client proof, waits for ACCEPT.
pub struct ClientProved {
    channel: Channel,
}

impl ClientHello {
    /// Returns the state and the first message to send. `uuid` is the locally expected profile.
    pub fn start(uuid: [u8; 16]) -> (Self, Vec<u8>) {
        Self::start_with(uuid, &Secret::random(), random())
    }

    fn start_with(uuid: [u8; 16], seed: &Secret<96>, rnd: [u8; 32]) -> (Self, Vec<u8>) {
        let kem = KemKey::from_seed(seed);
        let hello = hello(0, &rnd, &kem.share());
        (
            ClientHello {
                uuid,
                kem,
                hello: hello.clone(),
            },
            hello,
        )
    }

    pub fn server_hello(self, s: &[u8]) -> Result<ClientKeyed> {
        let ct = parse_hello::<KEM_CT_LEN>(s, 1)?;
        let z = self.kem.decapsulate(&ct)?;
        let t0 = t0(&self.uuid, &self.hello, s);
        let prk = suite::hkdf_extract(&t0, &z[..]);
        Ok(ClientKeyed { t0, prk })
    }
}

impl ClientKeyed {
    pub fn server_proof(self, wire: &[u8]) -> Result<ClientVerified> {
        if wire.len() > MAX_HANDSHAKE {
            return Err(Error::Limit);
        }
        let p = half(&self.prk, HANDSHAKE, TO_CLIENT, &self.t0).open(wire)?;
        let gateway = check_proof(&p, 2, &self.t0, SERVER_CTX)?;
        Ok(ClientVerified {
            gateway,
            t1: chain(&self.t0, &p),
            t0: self.t0,
            prk: self.prk,
        })
    }
}

impl ClientVerified {
    /// Discloses the client identity. Call only after the gateway key was accepted.
    pub fn prove(self, key: &SigningKey) -> Result<(ClientProved, Vec<u8>)> {
        let q = make_proof(3, &self.t1, key, CLIENT_CTX);
        let wire = half(&self.prk, HANDSHAKE, TO_SERVER, &self.t0).seal(&q)?;
        let t2 = chain(&self.t1, &q);
        let channel = Channel {
            tx: half(&self.prk, APPLICATION, TO_SERVER, &t2),
            rx: half(&self.prk, APPLICATION, TO_CLIENT, &t2),
        };
        Ok((ClientProved { channel }, wire))
    }
}

impl ClientProved {
    /// Returns the channel, the server's stream limit and the CONFIRM to send.
    pub fn accept(mut self, wire: &[u8]) -> Result<(Channel, u16, Vec<u8>)> {
        let Msg::Accept(limit) = Msg::decode(&self.channel.rx.open(wire)?)? else {
            return Err(Error::Unexpected);
        };
        let confirm = self.channel.tx.seal(&Msg::Confirm.encode())?;
        Ok((self.channel, limit, confirm))
    }
}

// ---- server ----

/// Sent the ServerHello and server proof, waits for the client proof.
pub struct ServerProved {
    t1: [u8; 48],
    t0: [u8; 48],
    prk: Prk,
}

/// Verified the client proof. The caller must now authorize [`Self::client`].
pub struct ServerVerified {
    pub client: PublicKey,
    /// Hash of the whole exchange, for diagnostics.
    pub transcript: [u8; 48],
    channel: Channel,
}

/// Sent ACCEPT, waits for CONFIRM.
pub struct ServerAccepted {
    channel: Channel,
}

impl ServerProved {
    /// Answers a ClientHello. Returns the state, the ServerHello and the sealed server proof.
    pub fn respond(
        uuid: &[u8; 16],
        key: &SigningKey,
        c: &[u8],
    ) -> Result<(Self, Vec<u8>, Vec<u8>)> {
        Self::respond_with(uuid, key, c, &Secret::random(), random())
    }

    fn respond_with(
        uuid: &[u8; 16],
        key: &SigningKey,
        c: &[u8],
        seed: &Secret<64>,
        rnd: [u8; 32],
    ) -> Result<(Self, Vec<u8>, Vec<u8>)> {
        let share = parse_hello::<KEM_KEY_LEN>(c, 0)?;
        let (ct, z) = suite::encapsulate(&share, seed)?;
        let s = hello(1, &rnd, &ct);
        let t0 = t0(uuid, c, &s);
        let prk = suite::hkdf_extract(&t0, &z[..]);
        let p = make_proof(2, &t0, key, SERVER_CTX);
        let wire = half(&prk, HANDSHAKE, TO_CLIENT, &t0).seal(&p)?;
        Ok((
            ServerProved {
                t1: chain(&t0, &p),
                t0,
                prk,
            },
            s,
            wire,
        ))
    }

    pub fn client_proof(self, wire: &[u8]) -> Result<ServerVerified> {
        if wire.len() > MAX_HANDSHAKE {
            return Err(Error::Limit);
        }
        let q = half(&self.prk, HANDSHAKE, TO_SERVER, &self.t0).open(wire)?;
        let client = check_proof(&q, 3, &self.t1, CLIENT_CTX)?;
        let t2 = chain(&self.t1, &q);
        let channel = Channel {
            rx: half(&self.prk, APPLICATION, TO_SERVER, &t2),
            tx: half(&self.prk, APPLICATION, TO_CLIENT, &t2),
        };
        Ok(ServerVerified {
            client,
            transcript: t2,
            channel,
        })
    }
}

impl ServerVerified {
    pub fn accept(mut self, limit: u16) -> Result<(ServerAccepted, Vec<u8>)> {
        let wire = self.channel.tx.seal(&Msg::Accept(limit).encode())?;
        Ok((
            ServerAccepted {
                channel: self.channel,
            },
            wire,
        ))
    }
}

impl ServerAccepted {
    /// Completes the handshake. Returns the secrets for the connection worker.
    pub fn confirm(mut self, wire: &[u8]) -> Result<Handoff> {
        match Msg::decode(&self.channel.rx.open(wire)?)? {
            Msg::Confirm => Ok(self.channel.into_handoff()),
            _ => Err(Error::Unexpected),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const UUID: [u8; 16] = [7; 16];

    fn keys() -> (SigningKey, SigningKey) {
        (
            SigningKey::from_bytes(&[1; 64]),
            SigningKey::from_bytes(&[2; 64]),
        )
    }

    /// Runs a complete handshake and returns both channels.
    pub(crate) fn pair(limit: u16) -> (Channel, Channel) {
        let (server, client) = keys();
        let (st, c) = ClientHello::start(UUID);
        let (sst, s, p) = ServerProved::respond(&UUID, &server, &c).unwrap();
        let st = st.server_hello(&s).unwrap().server_proof(&p).unwrap();
        assert_eq!(&st.gateway, server.public());
        let (st, q) = st.prove(&client).unwrap();
        let sst = sst.client_proof(&q).unwrap();
        assert_eq!(&sst.client, client.public());
        let (sst, accept) = sst.accept(limit).unwrap();
        let (chan, got, confirm) = st.accept(&accept).unwrap();
        assert_eq!(got, limit);
        (
            chan,
            Channel::server_from_handoff(&sst.confirm(&confirm).unwrap()),
        )
    }

    #[test]
    fn completes_and_hands_off_at_sequence_one() {
        let (mut c, mut s) = pair(3);
        let wire = c.tx.seal(b"\x81\x09").unwrap();
        assert_eq!(&s.rx.open(&wire).unwrap()[..], b"\x81\x09");
        let wire = s.tx.seal(b"\x81\x09").unwrap();
        assert_eq!(&c.rx.open(&wire).unwrap()[..], b"\x81\x09");
    }

    /// Pins the wire format. If this changes, old and new peers no longer interoperate.
    #[test]
    fn deterministic_fixture() {
        let (server, _) = keys();
        let (st, c) = ClientHello::start_with(UUID, &Secret::copy_of(&[3; 96]).unwrap(), [4; 32]);
        let (sst, s, _) = ServerProved::respond_with(
            &UUID,
            &server,
            &c,
            &Secret::copy_of(&[5; 64]).unwrap(),
            [6; 32],
        )
        .unwrap();
        let st = st.server_hello(&s).unwrap();
        assert_eq!((c.len(), s.len()), (1257, 1161));
        assert_eq!(st.t0, sst.t0);
        assert_eq!(st.prk[..], sst.prk[..]);
        let fixture = format!("{}\n{}\n", suite::hex(&st.t0), suite::hex(&st.prk[..]));
        assert_eq!(fixture, include_str!("../testdata/handshake-fixture.txt"));
    }

    #[test]
    fn a_rerouted_uuid_fails_before_the_client_proof() {
        let (server, _) = keys();
        let (st, c) = ClientHello::start(UUID);
        let (_, s, p) = ServerProved::respond(&[8; 16], &server, &c).unwrap();
        assert_eq!(
            st.server_hello(&s).unwrap().server_proof(&p).err(),
            Some(Error::Crypto)
        );
    }

    #[test]
    fn tampering_and_splicing_fail() {
        let (server, client) = keys();
        let start = || ClientHello::start_with(UUID, &Secret::copy_of(&[3; 96]).unwrap(), [4; 32]);
        let (st, c) = start();
        for i in [1, 2, 3, 6, 60, 1200, 1256] {
            let mut bad = c.clone();
            bad[i] ^= 1;
            // Either the server refuses the hello or the client refuses the resulting proof.
            if let Ok((_, s, p)) = ServerProved::respond(&UUID, &server, &bad) {
                let (st, _) = start();
                assert!(
                    st.server_hello(&s)
                        .and_then(|st| st.server_proof(&p))
                        .is_err()
                );
            }
        }
        let (sst, s, _) = ServerProved::respond(&UUID, &server, &c).unwrap();
        let (_, _, other) = ServerProved::respond(&UUID, &server, &c).unwrap();
        assert!(st.server_hello(&s).unwrap().server_proof(&other).is_err());

        // A client proof from one exchange is useless in another.
        let (st, c) = ClientHello::start(UUID);
        let (_, s, p) = ServerProved::respond(&UUID, &server, &c).unwrap();
        let st = st.server_hello(&s).unwrap().server_proof(&p).unwrap();
        let (_, q) = st.prove(&client).unwrap();
        assert!(sst.client_proof(&q).is_err());
    }

    #[test]
    fn unknown_versions_and_suites_fail() {
        let (server, _) = keys();
        let (_, c) = ClientHello::start(UUID);
        for (i, v) in [(1, 1), (2, 3), (3, 2)] {
            let mut bad = c.clone();
            bad[i] = v;
            assert_eq!(
                ServerProved::respond(&UUID, &server, &bad).err(),
                Some(Error::Malformed)
            );
        }
        let mut long = c;
        long.push(0);
        assert!(ServerProved::respond(&UUID, &server, &long).is_err());
    }

    #[test]
    fn secrets_are_wiped_before_their_memory_is_freed() {
        use crate::freed::{found, watch};
        use crate::record::derive;
        fn secret<const N: usize>(label: &str) -> (Secret<N>, usize) {
            let mut s = Secret::zero();
            for (i, c) in s.chunks_mut(48).enumerate() {
                c.copy_from_slice(&suite::sha384(format!("{label}{i}").as_bytes())[..c.len()]);
            }
            let first = watch(&s[..]);
            (s, first)
        }
        let (control, first) = secret::<16>("control");
        drop(control.to_vec());
        assert_eq!(found(), Some(first), "the check itself works");
        drop(control);
        assert_eq!(found(), None);

        let (server, client) = (secret::<64>("server").0, secret::<64>("client").0);
        let (sk, ck) = (
            SigningKey::from_bytes(&server),
            SigningKey::from_bytes(&client),
        );
        let (seed, answer) = (secret::<96>("client kem").0, secret::<64>("server kem").0);
        let (st, c) = ClientHello::start_with(UUID, &seed, [4; 32]);
        let (sst, s, p) = ServerProved::respond_with(&UUID, &sk, &c, &answer, [6; 32]).unwrap();
        watch(&sst.prk[..]);
        let prk = Secret::<48>::copy_of(&sst.prk[..]).unwrap();
        let st = st.server_hello(&s).unwrap().server_proof(&p).unwrap();
        let (st, q) = st.prove(&ck).unwrap();
        let sst = sst.client_proof(&q).unwrap();
        for dir in [TO_SERVER, TO_CLIENT] {
            let t = traffic_secret(&prk, APPLICATION, dir, &sst.transcript);
            watch(&t[..]);
            let ctx = Enc::array(4).uint(APPLICATION).uint(dir).uint(0u8);
            let ctx = ctx.bytes(sst.transcript).done();
            watch(&derive::<32>(&t, "key", &ctx)[..]);
        }
        let (sst, accept) = sst.accept(1).unwrap();
        let (mut chan, _, confirm) = st.accept(&accept).unwrap();
        let handoff = sst.confirm(&confirm).unwrap();
        let mut theirs = Channel::server_from_handoff(&handoff);
        let wire = chan.tx.seal(b"x").unwrap();
        theirs.rx.open(&wire).unwrap();
        theirs.rx.advance().unwrap();
        // The task owns its secrets, like a real connection.
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async { tokio::spawn(async move { drop((chan, theirs)) }).await })
            .unwrap();
        drop((handoff, prk, seed, answer, sk, ck, server, client));
        assert_eq!(found(), None);
        crate::freed::stop();
    }
}
