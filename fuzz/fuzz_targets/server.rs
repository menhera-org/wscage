//! What the privileged manager and the resolver accept from other processes and name servers.
#![no_main]

use wscaged_linux::ipc;
use wscaged_runtime::{dns, proto};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let _ = ipc::decode::<proto::FromFrontend>(data);
    let _ = ipc::decode::<proto::FromAuth>(data);
    let _ = ipc::decode::<proto::FromWorker>(data);
    let _ = ipc::decode::<proto::Begin>(data);
    let _ = ipc::decode::<wscaged_runtime::admin::Request>(data);
    let query = dns::query(7, "target.example.org", false);
    // Most answers have to repeat the question to get anywhere.
    let _ = dns::answer(&query, data);
    let _ = dns::answer(&query, &[&query[..2], &[0x81, 0x80], data].concat());
    if let Ok(s) = std::str::from_utf8(data) {
        dns::servers(s);
    }
});
