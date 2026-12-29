//! The single-line text form of signing public keys, and raw Base64.

use crate::suite::{PUBLIC_KEY_LEN, PublicKey};
use base64ct::{Base64, Base64Unpadded, Encoding as _};
use zeroize::Zeroizing;

pub const ALGORITHM: &str = "wscage-mldsa44-ed25519";
/// Largest accepted public-key input, including its terminator.
pub const MAX_INPUT: usize = 4096;

/// Decodes standard Base64, unpadded or correctly padded, with canonical trailing bits.
/// The result may be a private key, and is wiped.
pub fn decode_base64(s: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(vec![0; s.len()]);
    let r = if s.ends_with('=') {
        Base64::decode(s, &mut out)
    } else {
        Base64Unpadded::decode(s, &mut out)
    };
    let n = r.map_err(|_| "invalid Base64")?.len();
    out.truncate(n);
    Ok(out)
}

pub fn encode_base64(b: &[u8]) -> String {
    Base64Unpadded::encode_string(b)
}

/// `algorithm base64`, as published in the status document.
pub fn public_token(key: &PublicKey) -> String {
    format!("{ALGORITHM} {}", encode_base64(key.as_bytes()))
}

/// The complete public-key line without its terminator. An empty comment is omitted.
pub fn format_line(key: &PublicKey, comment: &str) -> String {
    let sep = if comment.is_empty() { "" } else { " " };
    format!("{}{sep}{comment}", public_token(key))
}

pub fn check_comment(c: &str) -> Result<(), String> {
    if c.len() > 512 {
        return Err("the key comment is longer than 512 bytes".into());
    }
    if c.trim() != c
        || c.chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err("the key comment has control characters or surrounding whitespace".into());
    }
    Ok(())
}

/// Parses one line, or the raw Base64 field alone. Never echoes the input in an error.
pub fn parse_text(s: &str) -> Result<(PublicKey, String), String> {
    let ws = [' ', '\t'];
    let (b64, comment) = match s.split_once(ws) {
        Some((alg, rest)) => {
            if alg != ALGORITHM {
                return Err("unknown public key algorithm".into());
            }
            let rest = rest.trim_start_matches(ws);
            rest.split_once(ws)
                .map_or((rest, ""), |(k, c)| (k, c.trim_start_matches(ws)))
        }
        None => (s, ""),
    };
    check_comment(comment)?;
    // 1,344 is a multiple of three, so that the canonical field never has padding.
    if b64.len() != PUBLIC_KEY_LEN / 3 * 4 {
        return Err("the public key has the wrong length".into());
    }
    let key = PublicKey::from_bytes(&decode_base64(b64)?).map_err(|_| "invalid public key")?;
    Ok((key, comment.into()))
}

/// Parses a single record from standard input or a file: one line ending at EOF, LF or CRLF.
pub fn parse_record(input: &[u8]) -> Result<(PublicKey, String), String> {
    if input.len() > MAX_INPUT {
        return Err("the public key input is too long".into());
    }
    let s = std::str::from_utf8(input).map_err(|_| "the public key is not UTF-8 text")?;
    let s = s
        .strip_suffix('\n')
        .map_or(s, |s| s.strip_suffix('\r').unwrap_or(s));
    if s.contains(['\n', '\r']) {
        return Err("expected exactly one public key line".into());
    }
    parse_text(s)
}

/// Parses a public key file: exactly 1,344 raw bytes, or one text record.
pub fn parse_file(input: &[u8]) -> Result<(PublicKey, String), String> {
    if input.len() == PUBLIC_KEY_LEN && !input.starts_with(ALGORITHM.as_bytes()) {
        return Ok((
            PublicKey::from_bytes(input).map_err(|_| "invalid public key")?,
            String::new(),
        ));
    }
    parse_record(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::SigningKey;

    #[test]
    fn round_trips() {
        let key = SigningKey::from_bytes(&[5; 64]).public().clone();
        for comment in ["", "alice@laptop", "two words", "日本語 ラベル"] {
            let line = format_line(&key, comment);
            for end in ["", "\n", "\r\n"] {
                let got = parse_record(format!("{line}{end}").as_bytes()).unwrap();
                assert_eq!(got, (key.clone(), comment.to_string()));
            }
        }
        let b64 = encode_base64(key.as_bytes());
        assert_eq!(b64.len(), 1792);
        assert_eq!(parse_record(b64.as_bytes()).unwrap().0, key);
        assert_eq!(parse_file(key.as_bytes()).unwrap().0, key);
        assert_eq!(
            parse_text(&format!("{ALGORITHM}\t {b64} \t x")).unwrap().1,
            "x"
        );
    }

    #[test]
    fn rejects() {
        let key = SigningKey::from_bytes(&[5; 64]).public().clone();
        let line = format_line(&key, "a");
        let b64 = encode_base64(key.as_bytes());
        for bad in [
            format!("{line}\n{line}\n"),
            format!("{line}\n\n"),
            format!("{line} "),
            format!("{line}\u{7}"),
            format!("ssh-ed25519 {b64}"),
            format!("{} {b64}", ALGORITHM.to_uppercase()),
            format!("{ALGORITHM} {}", &b64[1..]),
            format!("{b64}="),
            format!("{ALGORITHM} {b64} {}", "x".repeat(513)),
            line[..PUBLIC_KEY_LEN].to_string(),
            String::new(),
        ] {
            assert!(parse_file(bad.as_bytes()).is_err());
        }
        assert!(decode_base64("AB").is_err(), "non-zero trailing bits");
        assert_eq!(decode_base64("AA").unwrap(), decode_base64("AA==").unwrap());
        assert!(decode_base64("AA=").is_err());
    }
}
