//! Deterministic RFC 6962 Key Transparency and Witness co-signing for FSMP v1.0.
//!
//! Leaf hashes are strictly deterministic over canonical CBOR (`KtEntry`),
//! with ZERO server-side wall-clock timestamps inside the Merkle leaf.

pub mod merkle;
pub mod witness;

use fsmp_crypto::{cbor_encode, Ed25519Keypair, Ed25519PublicKey, Ed25519Signature};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use merkle::{
    empty_root_hash, leaf_hash, node_hash, verify_consistency, verify_inclusion, ConsistencyProof,
    InclusionProof, KtLog,
};
pub use witness::{
    verify_equivocation_proof, verify_witness_quorum, EquivocationProof, WitnessCosignature,
    WitnessState, WitnessVerdict,
};

#[derive(Debug, Error)]
pub enum KtError {
    #[error("crypto error: {0}")]
    Crypto(#[from] fsmp_crypto::CryptoError),
    #[error("invalid inclusion proof")]
    InvalidInclusionProof,
    #[error("invalid consistency proof")]
    InvalidConsistencyProof,
    #[error("tree size regression: prev={prev}, got={got}")]
    TreeSizeRegression { prev: u64, got: u64 },
    #[error("domain mismatch: expected {expected}, got {got}")]
    DomainMismatch { expected: String, got: String },
    #[error("non-monotonic seq: expected {expected}, got {got}")]
    NonMonotonicSeq { expected: u64, got: u64 },
    #[error("insufficient witness quorum: required {required}, valid {valid}")]
    InsufficientWitnessQuorum { required: usize, valid: usize },
    #[error("equivocation detected")]
    EquivocationDetected,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("entry index out of range")]
    IndexOutOfRange,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum KtEntryKind {
    DomainGenesis {
        root_pk: Ed25519PublicKey,
        policy: String,
    },
    DomainRotation {
        old_root_pk: Ed25519PublicKey,
        new_root_pk: Ed25519PublicKey,
    },
    UserRegistration {
        subject_hash: [u8; 32],
        user_root_pk: Ed25519PublicKey,
    },
    DeviceGrantUpdate {
        subject_hash: [u8; 32],
        device_id: [u8; 16],
        grant_hash: [u8; 32],
    },
    UserRevocation {
        subject_hash: [u8; 32],
        revoked_at_s: u64,
    },
    DeviceRevocation {
        subject_hash: [u8; 32],
        device_id: [u8; 16],
        revoked_at_s: u64,
    },
}

/// Signed-author deterministic entry hashed directly into the Merkle tree.
/// Note: `logical_time_s` is chosen by the signer, NEVER server `Date.now()`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KtEntry {
    pub domain: String,
    pub seq: u64,
    pub logical_time_s: u64,
    pub kind: KtEntryKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedTreeHead {
    pub domain: String,
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    pub published_at_s: u64,
    pub sig_by_domain: Ed25519Signature,
}

impl SignedTreeHead {
    pub fn signing_bytes(
        domain: &str,
        tree_size: u64,
        root_hash: &[u8; 32],
        published_at_s: u64,
    ) -> Result<Vec<u8>, KtError> {
        #[derive(Serialize)]
        struct CanonicalSth<'a> {
            tag: &'static str,
            domain: &'a str,
            tree_size: u64,
            root_hash: &'a [u8; 32],
            published_at_s: u64,
        }
        Ok(cbor_encode(&CanonicalSth {
            tag: "FSMP-V1-STH",
            domain,
            tree_size,
            root_hash,
            published_at_s,
        })?)
    }

    pub fn sign(
        domain_kp: &Ed25519Keypair,
        domain: String,
        tree_size: u64,
        root_hash: [u8; 32],
        published_at_s: u64,
    ) -> Result<Self, KtError> {
        let msg = Self::signing_bytes(&domain, tree_size, &root_hash, published_at_s)?;
        let sig_by_domain = domain_kp.sign(&msg);
        Ok(Self {
            domain,
            tree_size,
            root_hash,
            published_at_s,
            sig_by_domain,
        })
    }

    pub fn verify(&self, domain_pk: &Ed25519PublicKey) -> Result<(), KtError> {
        let msg = Self::signing_bytes(
            &self.domain,
            self.tree_size,
            &self.root_hash,
            self.published_at_s,
        )?;
        domain_pk
            .verify(&msg, &self.sig_by_domain)
            .map_err(|_| KtError::InvalidSignature)
    }
}
