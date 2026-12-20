//! Sealed Sender `InnerEnvelope`, auth proofs, and fixed `2788 B` CBOR padding.

use fsmp_crypto::{
    cbor_encode, derive_keyed_mac, Ed25519Keypair, Ed25519PublicKey, XWingKeypair, XWingPublicKey,
};
use fsmp_identity::{DeviceGrant, MembershipAttestation};
use serde::{Deserialize, Serialize};

use crate::{EnvelopeError, INNER_PADDED_SIZE};

pub const MAX_INNER_CBOR_SIZE: usize = INNER_PADDED_SIZE - 2; // 2786 B

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum EnvelopeKind {
    Mail,
    Control,
    OptInReceipt,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum AuthMode {
    SignedNonRepudiable,
    Deniable2DH,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MailHeaders {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub sent_at_s: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MailBody {
    pub text_plain: String,
    pub text_html: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttachmentRef {
    pub blob_id: [u8; 32],
    pub filename: String,
    pub mime_type: String,
    pub plain_size: u64,
    pub total_chunks: u32,
    pub content_key: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InnerEnvelope {
    pub version: u8,
    pub msg_id: [u8; 16],
    pub kind: EnvelopeKind,
    pub auth_mode: AuthMode,
    pub sender_address: String,
    pub sender_device_id: [u8; 16],
    pub sender_device_grant: DeviceGrant,
    pub sender_membership: Option<MembershipAttestation>,
    pub auth_proof: Vec<u8>,
    pub headers: MailHeaders,
    pub body: MailBody,
    pub attachments: Vec<AttachmentRef>,
    /// Strictly opt-in; default `false`. Never emit receipts automatically.
    pub receipt_requested: bool,
    /// Reserved for user replies; never consumed by automatic receipts.
    pub reply_pass_token: Option<Vec<u8>>,
}

impl InnerEnvelope {
    pub fn canonical_digest(&self) -> Result<[u8; 32], EnvelopeError> {
        let mut copy = self.clone();
        copy.auth_proof.clear();
        let bytes = cbor_encode(&copy)?;
        let mut h = blake3::Hasher::new();
        h.update(b"FSMP-V1-INNER-DIGEST");
        h.update(&bytes);
        Ok(*h.finalize().as_bytes())
    }

    pub fn sign_non_repudiable(
        &mut self,
        sender_dev_sign_kp: &Ed25519Keypair,
    ) -> Result<(), EnvelopeError> {
        self.auth_mode = AuthMode::SignedNonRepudiable;
        let digest = self.canonical_digest()?;
        let sig = sender_dev_sign_kp.sign(&digest);
        self.auth_proof = sig.as_bytes().to_vec();
        Ok(())
    }

    pub fn sign_deniable_2dh(
        &mut self,
        sender_dev_xwing: &XWingKeypair,
        recipient_spk: &XWingPublicKey,
    ) -> Result<(), EnvelopeError> {
        self.auth_mode = AuthMode::Deniable2DH;
        let digest = self.canonical_digest()?;
        let dh = sender_dev_xwing.dh_x25519(&recipient_spk.x25519_pk)?;
        let mac = derive_keyed_mac(&dh, b"FSMP-V1-DENIABLE-2DH", &digest);
        self.auth_proof = mac.to_vec();
        Ok(())
    }

    pub fn verify_non_repudiable(
        &self,
        expected_dev_sign_pk: &Ed25519PublicKey,
    ) -> Result<(), EnvelopeError> {
        if self.auth_mode != AuthMode::SignedNonRepudiable {
            return Err(EnvelopeError::InvalidAuthProof);
        }
        let digest = self.canonical_digest()?;
        let sig = fsmp_crypto::Ed25519Signature::from_slice(&self.auth_proof)
            .map_err(|_| EnvelopeError::InvalidAuthProof)?;
        expected_dev_sign_pk
            .verify(&digest, &sig)
            .map_err(|_| EnvelopeError::InvalidAuthProof)
    }

    pub fn verify_deniable_2dh(
        &self,
        recipient_spk: &XWingKeypair,
        sender_dev_xwing_pk: &XWingPublicKey,
    ) -> Result<(), EnvelopeError> {
        if self.auth_mode != AuthMode::Deniable2DH {
            return Err(EnvelopeError::InvalidAuthProof);
        }
        let digest = self.canonical_digest()?;
        let dh = recipient_spk.dh_x25519(&sender_dev_xwing_pk.x25519_pk)?;
        let expected = derive_keyed_mac(&dh, b"FSMP-V1-DENIABLE-2DH", &digest);
        if !fsmp_crypto::ct_eq(&expected, &self.auth_proof) {
            return Err(EnvelopeError::InvalidAuthProof);
        }
        Ok(())
    }

    pub fn encode_padded(&self) -> Result<[u8; INNER_PADDED_SIZE], EnvelopeError> {
        let raw = cbor_encode(self)?;
        if raw.len() > MAX_INNER_CBOR_SIZE {
            return Err(EnvelopeError::InnerTooLarge {
                got: raw.len(),
                max: MAX_INNER_CBOR_SIZE,
            });
        }
        let mut out = [0u8; INNER_PADDED_SIZE];
        let len_le = (raw.len() as u16).to_le_bytes();
        out[..2].copy_from_slice(&len_le);
        out[2..2 + raw.len()].copy_from_slice(&raw);
        Ok(out)
    }

    pub fn decode_padded(padded: &[u8]) -> Result<Self, EnvelopeError> {
        if padded.len() != INNER_PADDED_SIZE {
            return Err(EnvelopeError::InvalidFrame);
        }
        let len = u16::from_le_bytes([padded[0], padded[1]]) as usize;
        if len == 0 || len > MAX_INNER_CBOR_SIZE {
            return Err(EnvelopeError::InvalidFrame);
        }
        ciborium::from_reader(&padded[2..2 + len])
            .map_err(|e| EnvelopeError::Encoding(e.to_string()))
    }
}
