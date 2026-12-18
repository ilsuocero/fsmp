#![no_main]
use fsmpd::{imap::fuzz_imap_parsers, smtp::parse_rfc5322_full_bytes};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_rfc5322_full_bytes(data);
    let as_str = String::from_utf8_lossy(data);
    fuzz_imap_parsers(&as_str);
});
