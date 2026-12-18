#![no_main]
use fsmp_wire::{
    compute_content_digest, decrypt_blob_chunks, parse_qr_pairing_uri, verify_delivery_receipt,
    EnvelopeContent, SignedDeliveryReceipt,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(content) = serde_json::from_slice::<EnvelopeContent>(data) {
        let _ = compute_content_digest(&content);
    }
    if let Ok(receipt) = serde_json::from_slice::<SignedDeliveryReceipt>(data) {
        let _ = verify_delivery_receipt(&receipt);
    }
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = parse_qr_pairing_uri(s);
    }
    if data.len() > 32 && data.len() <= 262_144 * 2 {
        let mut k_blob = [0u8; 32];
        k_blob.copy_from_slice(&data[..32]);
        let chunks = vec![data[32..].to_vec()];
        let _ = decrypt_blob_chunks(&k_blob, &chunks);
    }
});
