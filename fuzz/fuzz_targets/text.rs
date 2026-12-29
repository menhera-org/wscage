//! Text from users, files and the command line.
#![no_main]

use wscage_client::addr;
use wscage_protocol::{keytext, names};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok((key, comment)) = keytext::parse_record(data) {
        let line = keytext::format_line(&key, &comment);
        assert!(keytext::parse_text(&line).is_ok_and(|(k, c)| k == key && c == comment));
    }
    let _ = keytext::parse_file(data);
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = keytext::decode_base64(s);
    let _ = names::check_key(s);
    if let Some(u) = names::parse_uuid(s) {
        assert_eq!(names::format_uuid(&u), s);
    }
    let _ = addr::parse_direct(s, false);
    let _ = addr::parse_direct(s, true);
    let _ = addr::parse_dest(s);
    let _ = addr::parse_authority(s);
    let _ = addr::from_url(s, [0; 16], false);
});
