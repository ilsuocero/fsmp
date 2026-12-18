#![no_main]
use fsmp_wire::{
    compute_frame_stamp_hash, open_asymmetric_frame, unpack_crdt_frame, xwing_from_seed96,
    XWingKeyPair, FRAME_SIZE,
};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

fn fuzz_keys() -> &'static ([u8; 32], XWingKeyPair) {
    static KEYS: OnceLock<([u8; 32], XWingKeyPair)> = OnceLock::new();
    KEYS.get_or_init(|| {
        let kp =
            xwing_from_seed96([0x11; 32], [0x22; 32], [0x33; 32]).expect("static fuzz keypair");
        ([0x44; 32], kp)
    })
}

fuzz_target!(|data: &[u8]| {
    let (crdt_key, xw_kp) = fuzz_keys();
    let mut frame = [0u8; FRAME_SIZE];
    let take = data.len().min(FRAME_SIZE);
    frame[..take].copy_from_slice(&data[..take]);
    let _ = compute_frame_stamp_hash(&frame);
    let _ = open_asymmetric_frame(&frame, xw_kp);
    let _ = unpack_crdt_frame(&frame, crdt_key);
});
