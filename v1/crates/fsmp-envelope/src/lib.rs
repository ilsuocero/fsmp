//! Exact `4096 B` key-committing `FSM1` wire format, per-device OTK state,
//! Sealed Sender envelopes, and verifiable Model B `ArchiveProof`.

pub mod archive;
pub mod device_keys;
pub mod frame;
pub mod payload;

use thiserror::Error;

pub use archive::{
    build_archive_proof, verify_and_archive, ArchiveError, ArchiveProof, WormArchiveRecord,
    ARCHIVE_PROOF_SIZE,
};
pub use device_keys::{DeviceKeyState, PublicOtk, MAX_GRACE_SPKS};
pub use frame::{
    compute_key_selector_mask, open_frame, seal_cover_frame, seal_frame, FRAME_MAGIC, FRAME_SIZE,
    INNER_PADDED_SIZE,
};
pub use payload::{
    AttachmentRef, AuthMode, EnvelopeKind, InnerEnvelope, MailBody, MailHeaders,
    MAX_INNER_CBOR_SIZE,
};

#[derive(Debug, Error)]
pub enum EnvelopeError {
    #[error("crypto error: {0}")]
    Crypto(#[from] fsmp_crypto::CryptoError),
    #[error("identity error: {0}")]
    Identity(#[from] fsmp_identity::IdentityError),
    #[error("invalid frame magic or size")]
    InvalidFrame,
    #[error("inner envelope exceeds maximum padded size ({got} > {max})")]
    InnerTooLarge { got: usize, max: usize },
    #[error("encoding error: {0}")]
    Encoding(String),
    #[error("unknown or already-consumed one-time prekey {0}")]
    UnknownOtk(u64),
    #[error("authentication proof failed")]
    InvalidAuthProof,
    #[error("key commitment mismatch")]
    KeyCommitMismatch,
    #[error("archive verification failed: {0}")]
    Archive(String),
}
