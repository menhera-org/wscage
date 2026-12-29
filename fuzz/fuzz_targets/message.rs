//! Every accepted message has exactly one encoding.
#![no_main]

use wscage_protocol::msg::Msg;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(m) = Msg::decode(data) {
        assert_eq!(m.encode(), data);
    }
});
