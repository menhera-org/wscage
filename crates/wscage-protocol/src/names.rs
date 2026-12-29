//! Validation shared by configuration files, command lines and the wire.

use crate::random;

/// Checks one decoded configuration key, or an operand that names an entry.
pub fn check_key(key: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err("a configuration key must not be empty".into());
    }
    if key.contains(['.', '/', '\\']) || key.chars().any(char::is_control) {
        return Err(format!(
            "configuration key {key:?} contains a period, slash, backslash or control character"
        ));
    }
    Ok(())
}

/// Parses a canonical lowercase hyphenated UUIDv4.
pub fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let b = s.as_bytes();
    if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') {
        return None;
    }
    let mut digits = b
        .iter()
        .enumerate()
        .filter(|(i, _)| ![8, 13, 18, 23].contains(i))
        .map(|(_, b)| match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        });
    let mut out = [0; 16];
    for o in &mut out {
        *o = digits.next()?? << 4 | digits.next()??;
    }
    (out[6] >> 4 == 4 && out[8] >> 6 == 2).then_some(out)
}

pub fn format_uuid(u: &[u8; 16]) -> String {
    let h = crate::suite::hex(u);
    [&h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..]].join("-")
}

pub fn new_uuid() -> [u8; 16] {
    let mut u: [u8; 16] = random();
    u[6] = u[6] & 0x0f | 0x40;
    u[8] = u[8] & 0x3f | 0x80;
    u
}

/// Letters, digits and hyphens in labels of 1 to 63 bytes, 253 bytes in total.
/// Underscores are allowed because real DNS names use them.
pub fn is_dns_name(s: &str) -> bool {
    (1..=253).contains(&s.len())
        && s.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// Whether `s` could only be a (possibly malformed) IPv4 literal. A resolver might accept
/// "127.1" or "0x7f.1" as an address, so such names must not travel as hostnames.
pub fn looks_numeric(s: &str) -> bool {
    let last = s.rsplit('.').next().unwrap_or(s);
    let hex = last.strip_prefix("0x").or(last.strip_prefix("0X"));
    last.bytes().all(|b| b.is_ascii_digit())
        || hex.is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The only form of a name that OPEN_TCP may carry.
pub fn is_canonical_fqdn(s: &str) -> bool {
    is_dns_name(s)
        && s.contains('.')
        && !looks_numeric(s)
        && !s.bytes().any(|b| b.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuids() {
        let s = "6d725cab-d0e2-4a53-81f7-2985417b6140";
        let u = parse_uuid(s).unwrap();
        assert_eq!(crate::suite::hex(&u), "6d725cabd0e24a5381f72985417b6140");
        assert_eq!(format_uuid(&u), s);
        assert_eq!(parse_uuid(&format_uuid(&new_uuid())).map(|_| ()), Some(()));
        for bad in [
            "6D725CAB-d0e2-4a53-81f7-2985417b6140",
            "6d725cab-d0e2-1a53-81f7-2985417b6140",
            "6d725cab-d0e2-4a53-01f7-2985417b6140",
            "00000000-0000-0000-0000-000000000000",
            "6d725cabd0e24a5381f72985417b6140",
            "{6d725cab-d0e2-4a53-81f7-2985417b614}",
            "",
        ] {
            assert_eq!(parse_uuid(bad), None, "{bad}");
        }
    }

    #[test]
    fn keys() {
        for good in ["default", "ChatGPT dot", "日本語", "a-b_c"] {
            check_key(good).unwrap();
        }
        for bad in ["", "build.prod", "a/b", "a\\b", "a\0b", "a\nb"] {
            check_key(bad).unwrap_err();
        }
    }

    #[test]
    fn fqdns() {
        for good in ["build.example.org", "a.b", "_srv.example.org", "1.example"] {
            assert!(is_canonical_fqdn(good), "{good}");
        }
        let long = format!("{}.org", "a".repeat(64));
        for bad in [
            "localhost",
            "a..b",
            "a.b.",
            "-a.b",
            "A.b",
            "127.1",
            "1.0x7f",
            "a b.c",
            &long,
        ] {
            assert!(!is_canonical_fqdn(bad), "{bad}");
        }
    }
}
