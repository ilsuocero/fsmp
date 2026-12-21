//! Authoritative cryptographic primitives for FSMP v1.0.
//!
//! All other crates and services MUST delegate cryptography here so there is
//! a single audited implementation of X-Wing, XChaCha20-Poly1305, Ed25519
//! strict verification, BLAKE3 KDF, PADMÉ chunking, Feldman VSS, OHTTP,
//! Argon2id PoW, and blind pass tokens.

pub mod aead;
pub mod kdf;
pub mod ohttp;
pub mod padme;
pub mod pow;
pub mod sign;
pub mod totp;
pub mod vss;
pub mod xwing;

use thiserror::Error;

pub use aead::{
    key_commit, open_xchacha, payload_enc_key, seal_xchacha, KEY_SIZE, NONCE_SIZE, TAG_SIZE,
};
pub use kdf::{
    cbor_encode, derive_key, derive_keyed_mac, derive_password_key, Argon2Params,
    PRODUCTION_ARGON2_M_KIB, PRODUCTION_ARGON2_P_COST, PRODUCTION_ARGON2_T_COST,
};
pub use ohttp::{
    open_request, open_response, seal_request, seal_response, OhttpConfig, OhttpInnerRequest,
    OhttpInnerResponse, OhttpKeypair, OhttpOpenedRequest, OhttpSealedRequest, OhttpSealedResponse,
};
pub use padme::{
    chunk_count, open_chunk, padme_padded_len, seal_chunk, ChunkMetadata, BLOB_CHUNK_PLAIN_SIZE,
    BLOB_CHUNK_SIZE, MAX_ATTACHMENT_BYTES,
};
pub use pow::{
    issue_blind_pass, solve_pow, verify_blind_pass, verify_pow, BlindPassToken, PowProof,
    DEFAULT_POW_BITS, DEFAULT_POW_M_KIB, DEFAULT_POW_T_COST, MIN_POW_BITS,
};
pub use sign::{Ed25519Keypair, Ed25519PublicKey, Ed25519Signature, SIG_SIZE};
pub use totp::{build_totp_otpauth_uri, generate_totp_secret_b32, totp_code_at, verify_totp_step};
pub use vss::{reconstruct_secret_32, split_secret_32, verify_share, GuardianShare, VssCommitment};
pub use xwing::{
    derive_mailbox_id, x25519_dh, XWingCiphertext, XWingKeypair, XWingPublicKey, XWING_CT_SIZE,
    XWING_LABEL, XWING_MLKEM_CT_SIZE, XWING_MLKEM_DK_SIZE, XWING_MLKEM_PK_SIZE, XWING_PK_SIZE,
    XWING_SK_SIZE,
};

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid key length: expected {expected}, got {got}")]
    InvalidKeyLength { expected: usize, got: usize },
    #[error("invalid length for {field}: expected {expected}, got {got}")]
    InvalidLength {
        field: &'static str,
        expected: usize,
        got: usize,
    },
    #[error("encoding error: {0}")]
    Encoding(String),
    #[error("aead operation failed")]
    Aead,
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("kem error: {0}")]
    Kem(String),
    #[error("rejected all-zero x25519 shared secret")]
    AllZeroSharedSecret,
    #[error("kdf error: {0}")]
    Kdf(String),
    #[error("invalid proof-of-work")]
    InvalidPow,
    #[error("invalid vss parameters or share: {0}")]
    Vss(String),
    #[error("invalid attachment chunk: {0}")]
    Chunk(String),
    #[error("key commitment mismatch")]
    KeyCommitMismatch,
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    use rand::RngCore;
    let mut out = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}
