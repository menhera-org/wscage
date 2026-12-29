//! Directional traffic keys, sealed records and key updates.

use crate::secret::Secret;
use crate::suite::{SUITE, hkdf_expand};
use crate::{Error, MAX_WIRE, PROTOCOL, Result, cbor};
use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use zeroize::Zeroizing;

pub(crate) const HANDSHAKE: u8 = 0;
pub(crate) const APPLICATION: u8 = 1;
pub(crate) const TO_SERVER: u8 = 0;
pub(crate) const TO_CLIENT: u8 = 1;

/// Records per epoch, including the closing KEY_UPDATE.
const EPOCH_RECORDS: u64 = 1 << 24;
/// Plaintext bytes per epoch.
const EPOCH_BYTES: u64 = 16 << 30;

/// `D(K, label, context, n)`. `context` is an encoded CBOR array.
pub(crate) fn derive<const N: usize>(prk: &[u8; 48], label: &str, context: &[u8]) -> Secret<N> {
    let info = cbor::Enc::array(4)
        .bytes(PROTOCOL)
        .bytes(label)
        .raw(context)
        .uint(N as u64)
        .done();
    hkdf_expand(prk, &info)
}

pub(crate) fn traffic_secret(prk: &[u8; 48], phase: u8, dir: u8, t: &[u8; 48]) -> Secret<48> {
    derive(
        prk,
        "traffic",
        &cbor::Enc::array(3).uint(phase).uint(dir).bytes(t).done(),
    )
}

/// One direction of one phase. The same type seals and opens; which one it does is fixed by the
/// side that owns it.
pub struct Half {
    phase: u8,
    dir: u8,
    epoch: u32,
    seq: u64,
    bytes: u64,
    transcript: [u8; 48],
    secret: Secret<48>,
    key: Secret<32>,
    iv: Secret<12>,
}

impl Half {
    pub(crate) fn new(phase: u8, dir: u8, transcript: [u8; 48], secret: Secret<48>) -> Self {
        let mut h = Half {
            phase,
            dir,
            epoch: 0,
            seq: 0,
            bytes: 0,
            transcript,
            secret,
            key: Secret::zero(),
            iv: Secret::zero(),
        };
        h.schedule();
        h
    }

    fn schedule(&mut self) {
        let ctx = cbor::Enc::array(4)
            .uint(self.phase)
            .uint(self.dir)
            .uint(self.epoch)
            .bytes(self.transcript)
            .done();
        self.key = derive(&self.secret, "key", &ctx);
        self.iv = derive(&self.secret, "iv", &ctx);
    }

    fn cipher(&self) -> (ChaCha20Poly1305, [u8; 12], Vec<u8>) {
        let mut nonce = *self.iv;
        for (n, s) in nonce[4..].iter_mut().zip(self.seq.to_be_bytes()) {
            *n ^= s;
        }
        let aad = cbor::Enc::array(8)
            .bytes(PROTOCOL)
            .uint(2u8)
            .uint(SUITE)
            .uint(self.phase)
            .uint(self.dir)
            .uint(self.epoch)
            .uint(self.seq)
            .bytes(self.transcript)
            .done();
        (ChaCha20Poly1305::new((&*self.key).into()), nonce, aad)
    }

    fn count(&mut self, plaintext: usize) -> Result<()> {
        self.bytes += plaintext as u64;
        if self.seq >= EPOCH_RECORDS || self.bytes > EPOCH_BYTES {
            return Err(Error::Limit);
        }
        Ok(())
    }

    /// Seals one plaintext as a complete binary message. The caller must send it, in order, or
    /// drop the connection.
    pub(crate) fn seal(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.count(plaintext.len())?;
        let (cipher, nonce, aad) = self.cipher();
        let sealed = cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Crypto)?;
        self.seq += 1;
        Ok(cbor::byte_string(&sealed))
    }

    pub(crate) fn open(&mut self, wire: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if wire.len() > MAX_WIRE {
            return Err(Error::Limit);
        }
        let sealed = cbor::open_byte_string(wire, MAX_WIRE)?;
        self.count(sealed.len().saturating_sub(16))?;
        let (cipher, nonce, aad) = self.cipher();
        let plain = cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| Error::Crypto)?;
        self.seq += 1;
        Ok(Zeroizing::new(plain))
    }

    /// Whether KEY_UPDATE must be the next record.
    pub(crate) fn update_due(&self) -> bool {
        self.seq >= EPOCH_RECORDS - 1 || self.bytes > EPOCH_BYTES - 2 * MAX_WIRE as u64
    }

    /// Moves to the next epoch, right after a KEY_UPDATE was sealed or opened.
    pub(crate) fn advance(&mut self) -> Result<()> {
        let next = self.epoch.checked_add(1).ok_or(Error::Limit)?;
        let ctx = cbor::Enc::array(4)
            .uint(1u8)
            .uint(self.dir)
            .uint(next)
            .bytes(self.transcript)
            .done();
        self.secret = derive(&self.secret, "update", &ctx);
        self.epoch = next;
        self.seq = 0;
        self.bytes = 0;
        self.schedule();
        Ok(())
    }
}

/// Both application directions of an authenticated connection, seen from one side.
pub struct Channel {
    pub(crate) tx: Half,
    pub(crate) rx: Half,
}

/// What the authenticator hands to a connection worker: T2, then the client and server
/// application secrets. Both directions are at epoch 0, sequence 1.
pub type Handoff = Secret<144>;

impl Channel {
    /// Rebuilds the server side from a handoff.
    pub fn server_from_handoff(h: &Handoff) -> Self {
        let part = |i: usize| &h[48 * i..48 * (i + 1)];
        let half = |i, dir| {
            let mut half = Half::new(
                APPLICATION,
                dir,
                part(0).try_into().expect("fixed split"),
                Secret::copy_of(part(i)).expect("fixed split"),
            );
            half.seq = 1;
            half
        };
        Channel {
            rx: half(1, TO_SERVER),
            tx: half(2, TO_CLIENT),
        }
    }

    pub(crate) fn into_handoff(self) -> Handoff {
        debug_assert!(self.rx.seq == 1 && self.tx.seq == 1 && self.rx.epoch + self.tx.epoch == 0);
        let mut h = Secret::zero();
        h[..48].copy_from_slice(&self.rx.transcript);
        h[48..96].copy_from_slice(&self.rx.secret[..]);
        h[96..].copy_from_slice(&self.tx.secret[..]);
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::{Msg, TcpDest};
    use crate::suite::hex;

    /// The record example of the design document, byte for byte.
    #[test]
    fn design_record_example() {
        let prk: [u8; 48] = std::array::from_fn(|i| i as u8);
        let t2: [u8; 48] = std::array::from_fn(|i| 0x30 + i as u8);
        let half = || {
            Half::new(
                APPLICATION,
                TO_SERVER,
                t2,
                traffic_secret(&prk, APPLICATION, TO_SERVER, &t2),
            )
        };
        let (mut tx, mut rx) = (half(), half());
        let dest = TcpDest::Name("build.example.org".into());
        let rows = [
            (
                Msg::Confirm,
                "8105",
                "52711a7e144b8c7e1bfdb4fa776021374395d1",
            ),
            (
                Msg::OpenPty {
                    id: 1,
                    term: "xterm".into(),
                    cols: 80,
                    rows: 24,
                },
                "85100145787465726d18501818",
                "581d2bdbd52525dbaf82c928350df8bffd730b9cf6f0384409a594af835377",
            ),
            (
                Msg::OpenTcp {
                    id: 3,
                    dest,
                    port: 22,
                },
                "85110300516275696c642e6578616d706c652e6f726716",
                "5827cd6bf53077a2ba0327be7ec367c4ed57289f5b3eb58613df97c684bc0add050897d1e3917f9781",
            ),
            (
                Msg::Data(1, b"ls\r".to_vec()),
                "831301436c730d",
                "57e391fe4beb8ba078c989a34bebaf212cef954b8b01c7a8",
            ),
            (
                Msg::Data(3, vec![0, 0xff, 0x80]),
                "8313034300ff80",
                "579e8979cb5623bfe5844a93dc4ba89128ceca9859ca0fd0",
            ),
            (
                Msg::KeyUpdate,
                "8106",
                "5235104eae350e26884b4f619c78b45d743915",
            ),
            (
                Msg::Resize {
                    id: 1,
                    cols: 132,
                    rows: 45,
                },
                "8415011884182d",
                "573e5378e1babf3f29b52e6dfec908abe499007f0bb1fbec",
            ),
        ];
        for (msg, plain, wire) in rows {
            assert_eq!(hex(&msg.encode()), plain);
            let sealed = tx.seal(&msg.encode()).unwrap();
            assert_eq!(hex(&sealed), wire);
            let opened = Msg::decode(&rx.open(&sealed).unwrap()).unwrap();
            assert_eq!(opened, msg);
            if msg == Msg::KeyUpdate {
                tx.advance().unwrap();
                rx.advance().unwrap();
            }
        }
    }

    #[test]
    fn replay_reorder_and_damage_fail() {
        let half = |dir| {
            Half::new(
                APPLICATION,
                dir,
                [1; 48],
                Secret::copy_of(&[2; 48]).unwrap(),
            )
        };
        let mut tx = half(0);
        let (a, b) = (tx.seal(b"a").unwrap(), tx.seal(b"b").unwrap());
        assert_eq!(half(0).open(&b).err(), Some(Error::Crypto));
        assert_eq!(half(1).open(&a).err(), Some(Error::Crypto));
        let mut rx = half(0);
        rx.open(&a).unwrap();
        assert_eq!(rx.open(&a).err(), Some(Error::Crypto));
        let mut bad = b.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(rx.open(&bad).err(), Some(Error::Crypto));
        rx.open(&b).unwrap();
    }

    #[test]
    fn epoch_limits_leave_room_for_the_update() {
        let mut h = Half::new(APPLICATION, 0, [1; 48], Secret::copy_of(&[2; 48]).unwrap());
        h.seq = EPOCH_RECORDS - 1;
        assert!(h.update_due());
        h.seal(b"update").unwrap();
        assert_eq!(h.seal(b"late").err(), Some(Error::Limit));
        h.advance().unwrap();
        assert!(!h.update_due());
        h.seal(b"next").unwrap();
        h.epoch = u32::MAX;
        assert_eq!(h.advance().err(), Some(Error::Limit));
    }
}
