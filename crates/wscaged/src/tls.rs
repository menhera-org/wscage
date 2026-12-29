//! TLS credentials of one ingress, shared by TCP and QUIC.

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
    UnixTime,
};
use rustls::server::NoServerSessionStorage;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use webpki::{EndEntityCert, KeyUsage};
use wscage_protocol::{keytext, suite::hex};
use wscaged_linux::{Context as _, Res};
use wscaged_runtime::trusted;
use zeroize::Zeroizing;

const MAX_PEM: u64 = 1 << 20;
/// Closes QUIC connections without any traffic.
const IDLE: Duration = Duration::from_secs(60);

#[derive(Clone)]
pub struct Tls {
    pub tcp: Arc<rustls::ServerConfig>,
    pub quic: quinn::ServerConfig,
    /// SHA-256 of the leaf certificate.
    pub fingerprint: String,
}

/// Reads and checks a certificate chain and its private key.
pub fn load(chain: OwnedFd, key: OwnedFd) -> Res<Tls> {
    let chain = trusted::read_all(chain.into(), Path::new("tls_cert_chain"), MAX_PEM)?;
    let key = trusted::read_all(key.into(), Path::new("tls_private_key"), MAX_PEM)?;
    build(&chain, &key, UnixTime::now())
}

fn build(chain: &[u8], key: &[u8], now: UnixTime) -> Res<Tls> {
    let chain = CertificateDer::pem_slice_iter(chain)
        .collect::<Result<Vec<_>, _>>()
        .ctx("tls_cert_chain")?;
    let key = private_key(key)?;
    check(&chain, now)?;
    let fingerprint = {
        use sha2::Digest as _;
        hex(&sha2::Sha256::digest(&chain[0]))
    };
    let signer = rustls::crypto::ring::sign::any_supported_type(&key).ctx("tls_private_key")?;
    drop(key);
    let credentials = CertifiedKey::new(chain, signer);
    credentials
        .keys_match()
        .ctx("tls_private_key does not fit tls_cert_chain")?;
    let credentials = Arc::new(SingleCertAndKey::from(credentials));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = |versions: &[&'static rustls::SupportedProtocolVersion],
                  alpn: &[&[u8]]|
     -> Res<rustls::ServerConfig> {
        let mut c = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .ctx("TLS")?
            .with_no_client_auth()
            .with_cert_resolver(credentials.clone());
        c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        // Without resumption, every connection after a reload proves the new certificate.
        c.session_storage = Arc::new(NoServerSessionStorage {});
        c.send_tls13_tickets = 0;
        Ok(c)
    };
    let tcp = Arc::new(config(
        &[&rustls::version::TLS13, &rustls::version::TLS12],
        &[b"h2", b"http/1.1"],
    )?);
    let quic = quinn::crypto::rustls::QuicServerConfig::try_from(config(
        &[&rustls::version::TLS13],
        &[b"h3"],
    )?);
    let mut quic = quinn::ServerConfig::with_crypto(Arc::new(quic.ctx("QUIC")?));
    let mut t = quinn::TransportConfig::default();
    t.max_concurrent_bidi_streams(32u8.into())
        .max_concurrent_uni_streams(8u8.into())
        .datagram_receive_buffer_size(None)
        .max_idle_timeout(Some(IDLE.try_into().expect("a constant in range")));
    quic.transport_config(Arc::new(t));
    Ok(Tls {
        tcp,
        quic,
        fingerprint,
    })
}

/// Decodes a PEM key. The reader of rustls would leave unwiped copies of the key behind.
fn private_key(pem: &[u8]) -> Res<Zeroizing<PrivateKeyDer<'static>>> {
    let text = std::str::from_utf8(pem).map_err(|_| "tls_private_key: not a PEM file")?;
    type Wrap = fn(Vec<u8>) -> PrivateKeyDer<'static>;
    let formats: [(&str, Wrap); 3] = [
        ("PRIVATE KEY", |d| PrivatePkcs8KeyDer::from(d).into()),
        ("RSA PRIVATE KEY", |d| PrivatePkcs1KeyDer::from(d).into()),
        ("EC PRIVATE KEY", |d| PrivateSec1KeyDer::from(d).into()),
    ];
    for (label, wrap) in formats {
        let (begin, end) = (
            format!("-----BEGIN {label}-----"),
            format!("-----END {label}-----"),
        );
        let body = text
            .split_once(&begin)
            .and_then(|(_, rest)| rest.split_once(&end));
        if let Some((body, _)) = body {
            let mut b64 = Zeroizing::new(String::with_capacity(body.len()));
            body.split_ascii_whitespace().for_each(|l| b64.push_str(l));
            let mut der = keytext::decode_base64(&b64).ctx("tls_private_key")?;
            return Ok(Zeroizing::new(wrap(std::mem::take(&mut *der))));
        }
    }
    Err("tls_private_key: found no unencrypted PEM private key".into())
}

/// Checks validity period, server purpose and the signatures from the leaf to the last
/// certificate. Clients decide whether they trust that one.
fn check(chain: &[CertificateDer<'_>], now: UnixTime) -> Res<()> {
    let (leaf, rest) = chain
        .split_first()
        .ok_or("tls_cert_chain: no certificate found")?;
    let anchor =
        [webpki::anchor_from_trusted_cert(rest.last().unwrap_or(leaf)).ctx("tls_cert_chain")?];
    let leaf = EndEntityCert::try_from(leaf).ctx("tls_cert_chain")?;
    let result = leaf.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &anchor,
        rest,
        now,
        KeyUsage::server_auth(),
        None,
        None,
    );
    match result {
        Ok(_) => Ok(()),
        // A lone leaf names an issuer that is not in the file. Its own checks came first.
        Err(webpki::Error::UnknownIssuer) if rest.is_empty() => Ok(()),
        Err(e) => Err(format!("tls_cert_chain: {e:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    };

    #[test]
    fn accepts_only_consistent_credentials() {
        let now = UnixTime::now();
        let leaf = |f: &dyn Fn(&mut CertificateParams)| {
            let mut p = CertificateParams::new(vec!["edge.example.org".into()]).unwrap();
            f(&mut p);
            p
        };
        let key = KeyPair::generate().unwrap();
        let other = KeyPair::generate().unwrap();
        let pem = |p: CertificateParams| p.self_signed(&key).unwrap().pem();
        let good = pem(leaf(&|_| {}));
        let secret = key.serialize_pem();
        // Only the private scalar. The rest of the encoding also occurs in certificates.
        crate::freed::watch(&secret.lines().nth(2).unwrap().as_bytes()[..24]);
        crate::freed::watch(&key.serialize_der()[36..68]);
        // Forget the temporary value of the line above.
        crate::freed::found();
        let t = build(good.as_bytes(), secret.as_bytes(), now).unwrap();
        assert_eq!(t.fingerprint.len(), 64);
        // While `t` lives, because ring does not wipe the key that it holds.
        assert_eq!(crate::freed::found(), None);
        crate::freed::stop();
        let fails =
            |chain: &str, key: &str| build(chain.as_bytes(), key.as_bytes(), now).err().unwrap();
        assert!(fails(&good, &other.serialize_pem()).contains("does not fit"));
        assert!(fails("", &secret).contains("no certificate"));
        assert!(fails(&good, "x").contains("tls_private_key"));
        let old = pem(leaf(&|p| p.not_after = rcgen::date_time_ymd(2001, 1, 1)));
        assert!(fails(&old, &secret).contains("Expired"));
        let early = pem(leaf(&|p| p.not_before = rcgen::date_time_ymd(3000, 1, 1)));
        assert!(fails(&early, &secret).contains("NotValidYet"));
        let client = pem(leaf(&|p| {
            p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth]
        }));
        assert!(fails(&client, &secret).contains("tls_cert_chain"));

        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(vec![]).unwrap();
        // The default name is the same for every certificate.
        ca.distinguished_name
            .push(rcgen::DnType::CommonName, "test CA");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
        let issued = leaf(&|_| {})
            .signed_by(&key, &Issuer::from_params(&ca, &ca_key))
            .unwrap()
            .pem();
        build(issued.as_bytes(), secret.as_bytes(), now).unwrap();
        build(
            format!("{issued}{ca_pem}").as_bytes(),
            secret.as_bytes(),
            now,
        )
        .unwrap();
        // The leaf is not signed by the certificate that follows it.
        assert!(fails(&format!("{good}{ca_pem}"), &secret).contains("tls_cert_chain"));
    }
}
