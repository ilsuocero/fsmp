//! Model B verifiable `ArchiveProof` and fail-closed Org Archive Gateway.

use fsmp_crypto::{
    cbor_encode, ct_eq, key_commit, open_xchacha, payload_enc_key, random_bytes, seal_xchacha,
    Ed25519Keypair, Ed25519PublicKey, Ed25519Signature, XWingCiphertext, XWingKeypair,
    XWingPublicKey, KEY_SIZE, NONCE_SIZE, XWING_CT_SIZE,
};
use fsmp_identity::FsmpAddress;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{frame::payload_aad, EnvelopeError, InnerEnvelope, FRAME_MAGIC, FRAME_SIZE};

pub const ARCHIVE_PROOF_SIZE: usize = XWING_CT_SIZE + NONCE_SIZE + 48; // 1192 B

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArchiveProof {
    pub bytes: Vec<u8>,
}

impl ArchiveProof {
    pub fn from_slice(raw: &[u8]) -> Result<Self, ArchiveError> {
        if raw.len() != ARCHIVE_PROOF_SIZE {
            return Err(ArchiveError::InvalidSize(raw.len()));
        }
        Ok(Self {
            bytes: raw.to_vec(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WormArchiveRecord {
    pub seq: u64,
    pub prev_hash: [u8; 32],
    pub frame_hash: [u8; 32],
    pub key_commit: [u8; 32],
    pub envelope_digest: [u8; 32],
    pub archived_at_s: u64,
    pub record_hash: [u8; 32],
    pub gateway_pk: Ed25519PublicKey,
    pub sig: Ed25519Signature,
}

impl WormArchiveRecord {
    pub fn verify(&self) -> Result<(), ArchiveError> {
        let computed = compute_record_hash(
            &self.prev_hash,
            self.seq,
            &self.frame_hash,
            &self.key_commit,
            self.archived_at_s,
            &self.envelope_digest,
        );
        if !ct_eq(&computed, &self.record_hash) {
            return Err(ArchiveError::HashChainMismatch);
        }
        let msg = record_signing_bytes(self)?;
        self.gateway_pk
            .verify(&msg, &self.sig)
            .map_err(|_| ArchiveError::InvalidSignature)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("crypto error: {0}")]
    Crypto(#[from] fsmp_crypto::CryptoError),
    #[error("invalid archive proof size: {0}")]
    InvalidSize(usize),
    #[error("invalid frame magic or length")]
    InvalidFrame,
    #[error("archive cek box decryption failed")]
    DecryptFailed,
    #[error("key commitment mismatch (salamander attack blocked)")]
    KeyCommitMismatch,
    #[error("payload decryption with archive cek failed")]
    PayloadMismatch,
    #[error("envelope does not target configured organization domain {0}")]
    WrongOrgDomain(String),
    #[error("hash chain mismatch")]
    HashChainMismatch,
    #[error("invalid archive signature")]
    InvalidSignature,
    #[error("encoding error: {0}")]
    Encoding(String),
}

fn archive_aad(frame_header: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(12 + frame_header.len());
    aad.extend_from_slice(b"FSM1-ARCHIVE");
    aad.extend_from_slice(frame_header);
    aad
}

/// Builds a verifiable `1192 B` `ArchiveProof` wrapping the exact frame `CEK`.
pub fn build_archive_proof(
    archive_pk: &XWingPublicKey,
    frame: &[u8; FRAME_SIZE],
    cek: &[u8; KEY_SIZE],
) -> Result<ArchiveProof, EnvelopeError> {
    let (ct, ss) = archive_pk.encapsulate()?;
    let nonce = random_bytes::<NONCE_SIZE>();
    let aad = archive_aad(&frame[..1220]);
    let box_ct = seal_xchacha(&ss, &nonce, cek, &aad)?;
    if box_ct.len() != 48 {
        return Err(EnvelopeError::InvalidFrame);
    }
    let mut out = Vec::with_capacity(ARCHIVE_PROOF_SIZE);
    out.extend_from_slice(&ct.to_bytes());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&box_ct);
    Ok(ArchiveProof { bytes: out })
}

/// Fail-closed verification performed by the Org Archive Gateway *before*
/// storing or forwarding any `compliance=archive_required` frame.
#[allow(clippy::too_many_arguments)]
pub fn verify_and_archive(
    archive_kp: &XWingKeypair,
    gateway_sign_kp: &Ed25519Keypair,
    org_fqdn: &str,
    frame: &[u8],
    proof: &ArchiveProof,
    seq: u64,
    prev_hash: [u8; 32],
    archived_at_s: u64,
) -> Result<WormArchiveRecord, ArchiveError> {
    if frame.len() != FRAME_SIZE || frame[..4] != FRAME_MAGIC {
        return Err(ArchiveError::InvalidFrame);
    }
    if proof.bytes.len() != ARCHIVE_PROOF_SIZE {
        return Err(ArchiveError::InvalidSize(proof.bytes.len()));
    }
    let ct = XWingCiphertext::from_bytes(&proof.bytes[..XWING_CT_SIZE])?;
    let nonce: [u8; NONCE_SIZE] = proof.bytes[XWING_CT_SIZE..XWING_CT_SIZE + NONCE_SIZE]
        .try_into()
        .map_err(|_| ArchiveError::InvalidSize(proof.bytes.len()))?;
    let cek_box = &proof.bytes[XWING_CT_SIZE + NONCE_SIZE..];

    let ss = archive_kp.decapsulate(&ct)?;
    let aad = archive_aad(&frame[..1220]);
    let cek_vec =
        open_xchacha(&ss, &nonce, cek_box, &aad).map_err(|_| ArchiveError::DecryptFailed)?;
    let cek_arr: [u8; KEY_SIZE] = cek_vec
        .try_into()
        .map_err(|_| ArchiveError::DecryptFailed)?;
    let cek = Zeroizing::new(cek_arr);

    let frame_commit: [u8; 32] = frame[1188..1220]
        .try_into()
        .map_err(|_| ArchiveError::InvalidFrame)?;
    if !ct_eq(&key_commit(&cek), &frame_commit) {
        return Err(ArchiveError::KeyCommitMismatch);
    }

    let mailbox_id: [u8; 32] = frame[4..36]
        .try_into()
        .map_err(|_| ArchiveError::InvalidFrame)?;
    let payload_nonce: [u8; NONCE_SIZE] = frame[1268..1292]
        .try_into()
        .map_err(|_| ArchiveError::InvalidFrame)?;
    let p_aad = payload_aad(&mailbox_id, &frame_commit, &payload_nonce);
    let pkey = payload_enc_key(&cek);
    let padded = open_xchacha(&pkey, &payload_nonce, &frame[1292..], &p_aad)
        .map_err(|_| ArchiveError::PayloadMismatch)?;
    let env =
        InnerEnvelope::decode_padded(&padded).map_err(|e| ArchiveError::Encoding(e.to_string()))?;

    let target_org = org_fqdn.to_ascii_lowercase();
    let matches_sender = FsmpAddress::parse(&env.sender_address)
        .ok()
        .and_then(|a| a.fqdn().map(str::to_string))
        .as_deref()
        == Some(target_org.as_str());
    let matches_recipient = env
        .headers
        .to
        .iter()
        .chain(env.headers.cc.iter())
        .any(|addr| {
            FsmpAddress::parse(addr)
                .ok()
                .and_then(|a| a.fqdn().map(str::to_string))
                .as_deref()
                == Some(target_org.as_str())
        });
    if !matches_sender && !matches_recipient {
        return Err(ArchiveError::WrongOrgDomain(target_org));
    }

    let frame_hash = *blake3::hash(frame).as_bytes();
    let envelope_digest = env
        .canonical_digest()
        .map_err(|e| ArchiveError::Encoding(e.to_string()))?;
    let record_hash = compute_record_hash(
        &prev_hash,
        seq,
        &frame_hash,
        &frame_commit,
        archived_at_s,
        &envelope_digest,
    );
    let mut rec = WormArchiveRecord {
        seq,
        prev_hash,
        frame_hash,
        key_commit: frame_commit,
        envelope_digest,
        archived_at_s,
        record_hash,
        gateway_pk: gateway_sign_kp.public_key(),
        sig: Ed25519Signature([0u8; 64]),
    };
    let msg = record_signing_bytes(&rec)?;
    rec.sig = gateway_sign_kp.sign(&msg);
    Ok(rec)
}

fn compute_record_hash(
    prev_hash: &[u8; 32],
    seq: u64,
    frame_hash: &[u8; 32],
    key_commit: &[u8; 32],
    archived_at_s: u64,
    envelope_digest: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-V1-WORM-RECORD");
    h.update(prev_hash);
    h.update(&seq.to_le_bytes());
    h.update(frame_hash);
    h.update(key_commit);
    h.update(&archived_at_s.to_le_bytes());
    h.update(envelope_digest);
    *h.finalize().as_bytes()
}

fn record_signing_bytes(rec: &WormArchiveRecord) -> Result<Vec<u8>, ArchiveError> {
    #[derive(Serialize)]
    struct Body<'a> {
        tag: &'static str,
        seq: u64,
        prev_hash: &'a [u8; 32],
        frame_hash: &'a [u8; 32],
        key_commit: &'a [u8; 32],
        envelope_digest: &'a [u8; 32],
        archived_at_s: u64,
        record_hash: &'a [u8; 32],
    }
    cbor_encode(&Body {
        tag: "FSMP-V1-WORM-SIG",
        seq: rec.seq,
        prev_hash: &rec.prev_hash,
        frame_hash: &rec.frame_hash,
        key_commit: &rec.key_commit,
        envelope_digest: &rec.envelope_digest,
        archived_at_s: rec.archived_at_s,
        record_hash: &rec.record_hash,
    })
    .map_err(|e| ArchiveError::Encoding(e.to_string()))
}
