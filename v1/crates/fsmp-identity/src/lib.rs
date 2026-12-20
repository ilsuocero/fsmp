//! Identity, strict `.fsmp.alt` addressing, DNSSEC DoH anchoring,
//! short-lived membership attestations, device grants, and self-certifying cards.

pub mod address;
pub mod attestation;
pub mod dns;
pub mod self_cert;

use thiserror::Error;

pub use address::{derive_subject_hash, FsmpAddress, FSMP_ALT_SUFFIX, KEY_ALT_SUFFIX};
pub use attestation::{
    ComplianceMode, DeviceGrant, DomainManifest, DomainPolicy, DomainRootRotation,
    MembershipAttestation, PinnedDomainAnchor, RevokeDevice, SenderTrustStatus,
    MAX_ATTESTATION_TTL_S, MAX_CLOCK_SKEW_S,
};
pub use dns::{DnsResolver, DnsTxtAnchor, DohResolver, ResolvedDnsRecord, StaticTestResolver};
pub use self_cert::{
    derive_self_key_id, format_self_key_id, ContactCard, DropboxUpdate, PetnameEntry,
    CARD_URI_PREFIX,
};

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("crypto error: {0}")]
    Crypto(#[from] fsmp_crypto::CryptoError),
    #[error("invalid address: {0}")]
    InvalidAddress(String),
    #[error("dns error: {0}")]
    Dns(String),
    #[error("dnssec AD=1 bit missing for {0}")]
    MissingDnssec(String),
    #[error("conflicting DNS anchors across independent resolvers for {0}")]
    ConflictingDnsAnchors(String),
    #[error("invalid anchor txt: {0}")]
    InvalidAnchor(String),
    #[error("invalid or expired attestation: {0}")]
    InvalidAttestation(String),
    #[error("invalid device grant or revocation: {0}")]
    InvalidDeviceGrant(String),
    #[error("pinned domain root mismatch for {0}")]
    PinMismatch(String),
    #[error("invalid contact card: {0}")]
    InvalidCard(String),
    #[error("encoding error: {0}")]
    Encoding(String),
    #[error("signature verification failed")]
    InvalidSignature,
}
