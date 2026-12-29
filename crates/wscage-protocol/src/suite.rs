//! Suite 1. Every primitive is a published standard, so that the wire format has no moving parts:
//!
//! * `X25519MLKEM768` shares and shared secret (RFC 10024, FIPS 203, RFC 7748)
//! * `MLDSA44-Ed25519-SHA512` composite signatures (RFC 10073, FIPS 204, RFC 8032)
//! * HKDF-SHA-384 (RFC 5869) and ChaCha20-Poly1305 (RFC 8439)

// DECISION(2026-12-29): suite 1 uses X25519MLKEM768 from RFC 10024. Why: the wire format must not
//   depend on a draft that can still change. Rejected: X-Wing (still an Internet-Draft).

use crate::secret::Secret;
use crate::{Error, Result, random};
use ed25519_dalek::Signer as _;
use hkdf::Hkdf;
use ml_dsa::MlDsa44;
use ml_kem::{Decapsulate as _, EncapsulationKey768, KeyExport as _};
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use zeroize::Zeroize as _;

pub const SUITE: u8 = 1;
pub const PUBLIC_KEY_LEN: usize = 1312 + 32;
pub const PRIVATE_KEY_LEN: usize = 32 + 32;
pub const SIGNATURE_LEN: usize = 2420 + 64;
pub const KEM_KEY_LEN: usize = 1184 + 32;
pub const KEM_CT_LEN: usize = 1088 + 32;

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";

/// A composite public key whose components both decode.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(Box<[u8; PUBLIC_KEY_LEN]>);

impl PublicKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        let b: [u8; PUBLIC_KEY_LEN] = b.try_into().map_err(|_| Error::Malformed)?;
        let ed: &[u8; 32] = b[1312..].try_into().expect("fixed split");
        let ed = ed25519_dalek::VerifyingKey::from_bytes(ed).map_err(|_| Error::Malformed)?;
        if ed.is_weak() {
            return Err(Error::Malformed);
        }
        Ok(PublicKey(Box::new(b)))
    }

    pub fn as_bytes(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Lowercase hexadecimal SHA-256 of the raw key.
    pub fn fingerprint(&self) -> String {
        hex(&Sha256::digest(&self.0[..]))
    }

    /// Accepts only if both component signatures verify.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8; SIGNATURE_LEN]) -> Result<()> {
        let rep = representative(msg, ctx);
        let (pq_pk, ed_pk) = self.0.split_at(1312);
        let (pq_sig, ed_sig) = sig.split_at(2420);
        let pq_pk = ml_dsa::VerifyingKey::<MlDsa44>::decode(
            &pq_pk.try_into().map_err(|_| Error::Malformed)?,
        );
        let pq_sig = ml_dsa::Signature::<MlDsa44>::try_from(pq_sig).map_err(|_| Error::Crypto)?;
        let pq_ok = pq_pk.verify_with_context(&rep, LABEL, &pq_sig);
        let ed_pk = ed25519_dalek::VerifyingKey::from_bytes(ed_pk.try_into().expect("fixed split"))
            .map_err(|_| Error::Malformed)?;
        let ed_sig = ed25519_dalek::Signature::from_bytes(ed_sig.try_into().expect("fixed split"));
        let ed_ok = ed_pk.verify_strict(&rep, &ed_sig).is_ok();
        (pq_ok && ed_ok).then_some(()).ok_or(Error::Crypto)
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({})", self.fingerprint())
    }
}

/// A composite signing key: the ML-DSA-44 seed, then the Ed25519 secret (RFC 10073 §4.2).
pub struct SigningKey {
    // Boxed for the same reason as `Secret`.
    pq: Box<ml_dsa::SigningKey<MlDsa44>>,
    ed: Box<ed25519_dalek::SigningKey>,
    public: PublicKey,
}

impl SigningKey {
    /// Generates both components independently. Returns the serialization to store as well.
    pub fn generate() -> (Self, Secret<PRIVATE_KEY_LEN>) {
        let raw = Secret::random();
        (Self::from_bytes(&raw), raw)
    }

    pub fn from_bytes(raw: &[u8; PRIVATE_KEY_LEN]) -> Self {
        let mut seed = ml_dsa::Seed::default();
        seed.copy_from_slice(&raw[..32]);
        let pq = Box::new(ml_dsa::SigningKey::<MlDsa44>::from_seed(&seed));
        seed.as_mut_slice().zeroize();
        let ed = Box::new(ed25519_dalek::SigningKey::from_bytes(
            raw[32..].try_into().expect("fixed split"),
        ));
        let mut public = Box::new([0; PUBLIC_KEY_LEN]);
        public[..1312].copy_from_slice(&pq.expanded_key().verifying_key().encode());
        public[1312..].copy_from_slice(ed.verifying_key().as_bytes());
        SigningKey {
            pq,
            ed,
            public: PublicKey(public),
        }
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Box<[u8; SIGNATURE_LEN]> {
        self.sign_with(msg, ctx, random())
    }

    fn sign_with(&self, msg: &[u8], ctx: &[u8], rnd: [u8; 32]) -> Box<[u8; SIGNATURE_LEN]> {
        let rep = representative(msg, ctx);
        let mut out = Box::new([0; SIGNATURE_LEN]);
        // FIPS 204 Algorithm 2 (hedged): M' = 0x00 || len(ctx) || ctx || M, with ctx = Label.
        let pq = self
            .pq
            .expanded_key()
            .sign_internal(&[&[0, LABEL.len() as u8], LABEL, &rep], &rnd.into());
        out[..2420].copy_from_slice(&pq.encode());
        out[2420..].copy_from_slice(&self.ed.sign(&rep).to_bytes());
        out
    }
}

/// RFC 10073 §2.2: `Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
fn representative(msg: &[u8], ctx: &[u8]) -> Vec<u8> {
    let len = u8::try_from(ctx.len()).expect("context labels are short constants");
    [PREFIX, LABEL, &[len], ctx, &Sha512::digest(msg)].concat()
}

/// The client's one-use X25519MLKEM768 key pair.
pub(crate) struct KemKey {
    pq: Box<ml_kem::DecapsulationKey768>,
    x: Box<x25519_dalek::StaticSecret>,
}

pub(crate) type SharedSecret = Secret<64>;

impl KemKey {
    pub(crate) fn from_seed(seed: &Secret<96>) -> Self {
        let mut d = ml_kem::Seed::default();
        d.copy_from_slice(&seed[..64]);
        let pq = Box::new(ml_kem::DecapsulationKey768::from_seed(d));
        d.as_mut_slice().zeroize();
        let x = x25519_key(&seed[64..]);
        KemKey { pq, x }
    }

    pub(crate) fn share(&self) -> [u8; KEM_KEY_LEN] {
        let mut out = [0; KEM_KEY_LEN];
        out[..1184].copy_from_slice(&self.pq.encapsulation_key().to_bytes());
        out[1184..].copy_from_slice(x25519_dalek::PublicKey::from(&*self.x).as_bytes());
        out
    }

    pub(crate) fn decapsulate(self, ct: &[u8; KEM_CT_LEN]) -> Result<SharedSecret> {
        let pq_ct = ct[..1088].try_into().expect("fixed split");
        let mut pq = self.pq.decapsulate(&pq_ct);
        let out = join(&pq, &self.x, ct[1088..].try_into().expect("fixed split"));
        pq.as_mut_slice().zeroize();
        out
    }
}

/// `seed` is 32 bytes of ML-KEM randomness followed by the ephemeral X25519 secret.
pub(crate) fn encapsulate(
    share: &[u8; KEM_KEY_LEN],
    seed: &Secret<64>,
) -> Result<([u8; KEM_CT_LEN], SharedSecret)> {
    let ek = share[..1184].try_into().expect("fixed split");
    // `new` performs the FIPS 203 §7.2 modulus check.
    let ek = EncapsulationKey768::new(&ek).map_err(|_| Error::Crypto)?;
    let m: &[u8; 32] = seed[..32].try_into().expect("fixed split");
    let (pq_ct, mut pq) = ek.encapsulate_deterministic(m.into());
    let x = x25519_key(&seed[32..]);
    let mut ct = [0; KEM_CT_LEN];
    ct[..1088].copy_from_slice(&pq_ct);
    ct[1088..].copy_from_slice(x25519_dalek::PublicKey::from(&*x).as_bytes());
    let z = join(&pq, &x, share[1184..].try_into().expect("fixed split"));
    pq.as_mut_slice().zeroize();
    Ok((ct, z?))
}

fn x25519_key(raw: &[u8]) -> Box<x25519_dalek::StaticSecret> {
    let mut x: [u8; 32] = raw.try_into().expect("fixed split");
    let key = Box::new(x.into());
    x.zeroize();
    key
}

/// The shared secret of RFC 10024 §4.3, ML-KEM first. Rejects a low-order X25519 share.
fn join(pq: &[u8], x: &x25519_dalek::StaticSecret, theirs: [u8; 32]) -> Result<SharedSecret> {
    let dh = x.diffie_hellman(&theirs.into());
    if !dh.was_contributory() {
        return Err(Error::Crypto);
    }
    let mut z = Secret::zero();
    z[..32].copy_from_slice(pq);
    z[32..].copy_from_slice(dh.as_bytes());
    Ok(z)
}

pub(crate) fn sha384(b: &[u8]) -> [u8; 48] {
    Sha384::digest(b).into()
}

pub(crate) fn hkdf_extract(salt: &[u8; 48], ikm: &[u8]) -> Secret<48> {
    let (mut prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
    let mut out = Secret::zero();
    out.copy_from_slice(&prk);
    prk.as_mut_slice().zeroize();
    out
}

pub(crate) fn hkdf_expand<const N: usize>(prk: &[u8; 48], info: &[u8]) -> Secret<N> {
    let mut out = Secret::zero();
    Hkdf::<Sha384>::from_prk(prk)
        .expect("a SHA-384 PRK is 48 bytes")
        .expand(info, &mut out[..])
        .expect("output is shorter than 255 blocks");
    out
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64ct::{Base64, Encoding as _};

    #[test]
    fn rfc10073_vector() {
        let v: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/rfc10073-mldsa44-ed25519.json"))
                .unwrap();
        let get = |k: &str| Base64::decode_vec(v[k].as_str().unwrap()).unwrap();
        let sk = SigningKey::from_bytes(get("sk")[..].try_into().unwrap());
        let pk = PublicKey::from_bytes(&get("pk")).unwrap();
        assert_eq!(sk.public(), &pk);
        let (m, ctx) = (get("m"), get("ctx"));
        for (sig, ctx) in [("s", &[][..]), ("sWithContext", &ctx)] {
            let sig: [u8; SIGNATURE_LEN] = get(sig).try_into().unwrap();
            pk.verify(&m, ctx, &sig).unwrap();
            assert!(pk.verify(&m, b"other", &sig).is_err());
            // Damage to either component must be fatal.
            for i in [0, SIGNATURE_LEN - 1] {
                let mut bad = sig;
                bad[i] ^= 1;
                assert!(pk.verify(&m, ctx, &bad).is_err());
            }
        }
        pk.verify(&m, &ctx, &sk.sign(&m, &ctx)).unwrap();
    }

    #[test]
    fn kem_agrees_and_rejects_bad_shares() {
        let key = KemKey::from_seed(&Secret::random());
        let share = key.share();
        let (ct, z) = encapsulate(&share, &Secret::random()).unwrap();
        assert_eq!(*key.decapsulate(&ct).unwrap(), *z);

        let mut low_order = share;
        low_order[1184..].fill(0);
        assert!(encapsulate(&low_order, &Secret::random()).is_err());
        let mut not_reduced = share;
        not_reduced[..3].fill(0xff);
        assert!(encapsulate(&not_reduced, &Secret::random()).is_err());
    }

    /// RFC 7748 §6.1, through the X25519 half of the combined secret.
    #[test]
    fn x25519_vector() {
        let un = |s: &str| -> [u8; 32] {
            std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        };
        let a = un("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let b_pub = un("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        let z = join(&[9; 32], &a.into(), b_pub).unwrap();
        assert_eq!(z[..32], [9; 32]);
        assert_eq!(
            z[32..],
            un("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        );
    }
}
