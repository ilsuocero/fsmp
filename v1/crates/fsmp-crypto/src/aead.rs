//! XChaCha20-Poly1305 AEAD and key-committing CEK derivation helpers.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};

use crate::{derive_key, CryptoError};

pub const KEY_SIZE: usize = 32;
pub const NONCE_SIZE: usize = 24;
pub const TAG_SIZE: usize = 16;

pub const KEY_COMMIT_CONTEXT: &str = "FSMP-V1-PAYLOAD-COMMIT";
pub const PAYLOAD_ENC_CONTEXT: &str = "FSMP-V1-PAYLOAD-ENC";

/// Key commitment binding `CEK` to both the `FSM1` frame and `ArchiveProof`.
pub fn key_commit(cek: &[u8; KEY_SIZE]) -> [u8; 32] {
    derive_key(KEY_COMMIT_CONTEXT, cek)
}

/// Payload encryption subkey derived from `CEK` with domain separation.
pub fn payload_enc_key(cek: &[u8; KEY_SIZE]) -> [u8; KEY_SIZE] {
    derive_key(PAYLOAD_ENC_CONTEXT, cek)
}

pub fn seal_xchacha(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)
}

pub fn open_xchacha(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Aead)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_rejection() {
        let key = [7u8; 32];
        let nonce = [3u8; 24];
        let ct = seal_xchacha(&key, &nonce, b"hello", b"aad-1").unwrap();
        assert_eq!(ct.len(), 5 + TAG_SIZE);
        let pt = open_xchacha(&key, &nonce, &ct, b"aad-1").unwrap();
        assert_eq!(pt, b"hello");
        assert!(open_xchacha(&key, &nonce, &ct, b"aad-2").is_err());
    }
}
