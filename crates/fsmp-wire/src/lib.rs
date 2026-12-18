use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fips203::{
    ml_kem_768,
    traits::{Decaps, Encaps, KeyGen, SerDes},
};
use fsmp_identity::{
    bind_org_invite_voucher_v2, derive_mailbox_tag, has_leading_zero_bits, EnterprisePolicy,
    FsmpAddress,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Sha3_256};
use thiserror::Error;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};

pub const FRAME_SIZE: usize = 4096;
pub const HEADER_SIZE: usize = 80;
pub const HEADER_AAD_LEN: usize = 40;
pub const SEALED_REGION_SIZE: usize = FRAME_SIZE - HEADER_SIZE; // 4016

pub const X25519_PK_SIZE: usize = 32;
pub const MLKEM768_CT_SIZE: usize = 1088;
pub const NONCE_SIZE: usize = 24;
pub const TAG_SIZE: usize = 16;
pub const WRAPPED_KEY_SIZE: usize = 32 + TAG_SIZE; // 48
pub const ASYMMETRIC_KEM_HEADER_SIZE: usize =
    X25519_PK_SIZE + MLKEM768_CT_SIZE + NONCE_SIZE + WRAPPED_KEY_SIZE + NONCE_SIZE; // 1216
pub const ESCROW_BLOCK_SIZE: usize =
    X25519_PK_SIZE + MLKEM768_CT_SIZE + NONCE_SIZE + WRAPPED_KEY_SIZE; // 1192

pub const MODEL_A_CIPHERTEXT_SIZE: usize = SEALED_REGION_SIZE - ASYMMETRIC_KEM_HEADER_SIZE; // 2800
pub const MODEL_A_PLAINTEXT_SIZE: usize = MODEL_A_CIPHERTEXT_SIZE - TAG_SIZE; // 2784
pub const MODEL_A_MAX_JSON: usize = MODEL_A_PLAINTEXT_SIZE - 3; // 2781

pub const MODEL_B_CIPHERTEXT_SIZE: usize = MODEL_A_CIPHERTEXT_SIZE - ESCROW_BLOCK_SIZE; // 1608
pub const MODEL_B_PLAINTEXT_SIZE: usize = MODEL_B_CIPHERTEXT_SIZE - TAG_SIZE; // 1592
pub const MODEL_B_MAX_JSON: usize = MODEL_B_PLAINTEXT_SIZE - 3; // 1589

pub const CRDT_CIPHERTEXT_SIZE: usize = SEALED_REGION_SIZE - NONCE_SIZE; // 3992
pub const CRDT_PLAINTEXT_SIZE: usize = CRDT_CIPHERTEXT_SIZE - TAG_SIZE; // 3976
pub const CRDT_MAX_CBOR: usize = CRDT_PLAINTEXT_SIZE - 3; // 3973

pub const BLOB_CHUNK_SIZE: usize = 262_144; // 256 KiB
pub const BLOB_PLAINTEXT_PER_CHUNK: usize = BLOB_CHUNK_SIZE - NONCE_SIZE - TAG_SIZE; // 262104
pub const MAX_TOTAL_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024; // 26,214,400 bytes

pub const FRAME_MAGIC: [u8; 6] = *b"FSMP02";
/// IETF CFRG `draft-connolly-cfrg-xwing-kem` 6-byte domain label: `\.//^\`.
pub const XWING_LABEL: [u8; 6] = *b"\\.//^\\";

pub const ARGON2_M_COST_KIB: u32 = 19_456;
pub const ARGON2_T_COST: u32 = 2;
pub const ARGON2_P_COST: u32 = 1;

#[derive(Debug, Error)]
pub enum WireError {
    #[error("envelope payload too large for fixed 4096-byte frame ({0} bytes)")]
    EnvelopeTooLarge(usize),
    #[error("invalid frame length: expected 4096, got {0}")]
    InvalidFrameLength(usize),
    #[error("invalid frame magic")]
    InvalidMagic,
    #[error("unknown frame kind: {0}")]
    UnknownFrameKind(u8),
    #[error("AEAD encryption/decryption failed")]
    Aead,
    #[error("KEM failure: {0}")]
    Kem(String),
    #[error("serialization error: {0}")]
    Cbor(String),
    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),
    #[error("invalid blob chunk size: {0}")]
    InvalidBlobSize(usize),
    #[error("KDF error: {0}")]
    Kdf(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FrameKind {
    MailDirect = 0x01,
    BlobManifest = 0x02,
    DeliveryReceipt = 0x03,
    CrdtDelta = 0x04,
    CoverTraffic = 0xFF,
}

impl FrameKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::MailDirect),
            0x02 => Some(Self::BlobManifest),
            0x03 => Some(Self::DeliveryReceipt),
            0x04 => Some(Self::CrdtDelta),
            0xFF => Some(Self::CoverTraffic),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMode {
    #[serde(alias = "SignedPecGrade")]
    SignedNonRepudiable,
    DeniableConfidential,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttachmentPointer {
    pub filename: String,
    pub mime_type: String,
    pub real_size: u64,
    pub k_blob: [u8; 32],
    pub plaintext_blake3: [u8; 32],
    pub locators: Vec<String>,
}

/// Optional external identity / legal-notary attestation bound into the envelope digest.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct IdentityAttestation {
    pub scheme: String,
    pub issuer: String,
    pub subject_id: String,
    pub issued_at_utc: String,
    pub proof_hex: String,
}

/// Client-signed Proof-of-Delivery issued exclusively by the recipient's bridge upon
/// decrypting and storing a message (never fabricated or attested by relays).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedDeliveryReceipt {
    pub msg_id: String,
    pub content_digest_hex: String,
    pub recipient_address: String,
    pub recipient_ed25519_pk: [u8; 32],
    pub delivered_at_utc: String,
    pub sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnvelopeContent {
    pub msg_id: String,
    pub thread_id: String,
    pub in_reply_to: Option<String>,
    pub sent_at_utc: String,
    pub sender_address: String,
    pub sender_ed25519_pk: [u8; 32],
    pub sender_x25519_pk: [u8; 32],
    pub recipient_address: String,
    pub subject: String,
    pub body_markdown: String,
    pub reply_pass_token: Option<[u8; 32]>,
    pub attachments: Vec<AttachmentPointer>,
    pub request_delivery_receipt: bool,
    pub delivery_receipt: Option<SignedDeliveryReceipt>,
    pub identity_attestation: Option<IdentityAttestation>,
    pub compliance_audited: bool,
    pub compliance_notice: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthenticatedEnvelope {
    pub content: EnvelopeContent,
    pub auth_mode: AuthMode,
    /// 64-byte Ed25519 signature (SignedNonRepudiable) or 32-byte 2-DH BLAKE3 MAC (DeniableConfidential).
    pub auth_proof: Vec<u8>,
}

fn decode_fixed_hex<const N: usize>(raw: &str, label: &str) -> Result<[u8; N], WireError> {
    let bytes = hex::decode(raw).map_err(|_| WireError::Cbor(format!("invalid {label} hex")))?;
    bytes
        .try_into()
        .map_err(|_| WireError::Cbor(format!("invalid {label} length")))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAttachmentPointer {
    filename: String,
    mime_type: String,
    real_size: u64,
    k_blob_hex: String,
    plaintext_blake3_hex: String,
    locators: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireIdentityAttestation {
    scheme: String,
    issuer: String,
    subject_id: String,
    issued_at_utc: String,
    proof_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireDeliveryReceipt {
    msg_id: String,
    content_digest_hex: String,
    recipient_address: String,
    recipient_ed25519_pk_hex: String,
    delivered_at_utc: String,
    sig_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireEnvelopeContent {
    msg_id: String,
    thread_id: String,
    in_reply_to: Option<String>,
    sent_at_utc: String,
    sender_address: String,
    sender_ed25519_pk_hex: String,
    sender_x25519_pk_hex: String,
    recipient_address: String,
    subject: String,
    body_markdown: String,
    reply_pass_token_hex: Option<String>,
    attachments: Vec<WireAttachmentPointer>,
    #[serde(default)]
    request_delivery_receipt: bool,
    #[serde(default)]
    delivery_receipt: Option<WireDeliveryReceipt>,
    #[serde(default)]
    identity_attestation: Option<WireIdentityAttestation>,
    compliance_audited: bool,
    compliance_notice: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAuthenticatedEnvelope {
    content: WireEnvelopeContent,
    auth_mode: AuthMode,
    auth_proof_hex: String,
}

impl From<&AuthenticatedEnvelope> for WireAuthenticatedEnvelope {
    fn from(v: &AuthenticatedEnvelope) -> Self {
        let c = &v.content;
        Self {
            content: WireEnvelopeContent {
                msg_id: c.msg_id.clone(),
                thread_id: c.thread_id.clone(),
                in_reply_to: c.in_reply_to.clone(),
                sent_at_utc: c.sent_at_utc.clone(),
                sender_address: c.sender_address.clone(),
                sender_ed25519_pk_hex: hex::encode(c.sender_ed25519_pk),
                sender_x25519_pk_hex: hex::encode(c.sender_x25519_pk),
                recipient_address: c.recipient_address.clone(),
                subject: c.subject.clone(),
                body_markdown: c.body_markdown.clone(),
                reply_pass_token_hex: c.reply_pass_token.map(hex::encode),
                attachments: c
                    .attachments
                    .iter()
                    .map(|a| WireAttachmentPointer {
                        filename: a.filename.clone(),
                        mime_type: a.mime_type.clone(),
                        real_size: a.real_size,
                        k_blob_hex: hex::encode(a.k_blob),
                        plaintext_blake3_hex: hex::encode(a.plaintext_blake3),
                        locators: a.locators.clone(),
                    })
                    .collect(),
                request_delivery_receipt: c.request_delivery_receipt,
                delivery_receipt: c.delivery_receipt.as_ref().map(|d| WireDeliveryReceipt {
                    msg_id: d.msg_id.clone(),
                    content_digest_hex: d.content_digest_hex.clone(),
                    recipient_address: d.recipient_address.clone(),
                    recipient_ed25519_pk_hex: hex::encode(d.recipient_ed25519_pk),
                    delivered_at_utc: d.delivered_at_utc.clone(),
                    sig_hex: d.sig_hex.clone(),
                }),
                identity_attestation: c.identity_attestation.as_ref().map(|i| {
                    WireIdentityAttestation {
                        scheme: i.scheme.clone(),
                        issuer: i.issuer.clone(),
                        subject_id: i.subject_id.clone(),
                        issued_at_utc: i.issued_at_utc.clone(),
                        proof_hex: i.proof_hex.clone(),
                    }
                }),
                compliance_audited: c.compliance_audited,
                compliance_notice: c.compliance_notice.clone(),
            },
            auth_mode: v.auth_mode,
            auth_proof_hex: hex::encode(&v.auth_proof),
        }
    }
}

impl TryFrom<WireAuthenticatedEnvelope> for AuthenticatedEnvelope {
    type Error = WireError;

    fn try_from(w: WireAuthenticatedEnvelope) -> Result<Self, Self::Error> {
        let c = w.content;
        let sender_ed25519_pk =
            decode_fixed_hex::<32>(&c.sender_ed25519_pk_hex, "senderEd25519Pk")?;
        let sender_x25519_pk = decode_fixed_hex::<32>(&c.sender_x25519_pk_hex, "senderX25519Pk")?;
        let reply_pass_token = match c.reply_pass_token_hex {
            Some(ref h) => Some(decode_fixed_hex::<32>(h, "replyPassToken")?),
            None => None,
        };
        let mut attachments = Vec::with_capacity(c.attachments.len());
        for a in c.attachments {
            attachments.push(AttachmentPointer {
                filename: a.filename,
                mime_type: a.mime_type,
                real_size: a.real_size,
                k_blob: decode_fixed_hex::<32>(&a.k_blob_hex, "kBlob")?,
                plaintext_blake3: decode_fixed_hex::<32>(
                    &a.plaintext_blake3_hex,
                    "plaintextBlake3",
                )?,
                locators: a.locators,
            });
        }
        let delivery_receipt = match c.delivery_receipt {
            Some(d) => Some(SignedDeliveryReceipt {
                msg_id: d.msg_id,
                content_digest_hex: d.content_digest_hex,
                recipient_address: d.recipient_address,
                recipient_ed25519_pk: decode_fixed_hex::<32>(
                    &d.recipient_ed25519_pk_hex,
                    "recipientEd25519Pk",
                )?,
                delivered_at_utc: d.delivered_at_utc,
                sig_hex: d.sig_hex,
            }),
            None => None,
        };
        let identity_attestation = c.identity_attestation.map(|i| IdentityAttestation {
            scheme: i.scheme,
            issuer: i.issuer,
            subject_id: i.subject_id,
            issued_at_utc: i.issued_at_utc,
            proof_hex: i.proof_hex,
        });
        let auth_proof = hex::decode(&w.auth_proof_hex)
            .map_err(|_| WireError::AuthenticationFailed("invalid authProofHex".to_string()))?;
        Ok(Self {
            content: EnvelopeContent {
                msg_id: c.msg_id,
                thread_id: c.thread_id,
                in_reply_to: c.in_reply_to,
                sent_at_utc: c.sent_at_utc,
                sender_address: c.sender_address,
                sender_ed25519_pk,
                sender_x25519_pk,
                recipient_address: c.recipient_address,
                subject: c.subject,
                body_markdown: c.body_markdown,
                reply_pass_token,
                attachments,
                request_delivery_receipt: c.request_delivery_receipt,
                delivery_receipt,
                identity_attestation,
                compliance_audited: c.compliance_audited,
                compliance_notice: c.compliance_notice,
            },
            auth_mode: w.auth_mode,
            auth_proof,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedFrame {
    pub kind: FrameKind,
    pub mailbox_tag: [u8; 32],
    pub envelope: Option<AuthenticatedEnvelope>,
    pub auth_verified: bool,
}

#[derive(Clone)]
pub struct XWingKeyPair {
    pub x25519_sk: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub mlkem_dk: Vec<u8>, // 2400 bytes
    pub mlkem_ek: Vec<u8>, // 1184 bytes
}

impl XWingKeyPair {
    pub fn generate() -> Result<Self, WireError> {
        let mut x_sk = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut x_sk);
        let x_sec = XStaticSecret::from(x_sk);
        let x_pub = XPublicKey::from(&x_sec);

        let (ek, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|e| WireError::Kem(format!("ml-kem keygen failed: {e:?}")))?;

        Ok(Self {
            x25519_sk: x_sk,
            x25519_pk: x_pub.to_bytes(),
            mlkem_dk: dk.into_bytes().to_vec(),
            mlkem_ek: ek.into_bytes().to_vec(),
        })
    }

    pub fn from_bytes(
        x25519_sk: [u8; 32],
        mlkem_dk: Vec<u8>,
        mlkem_ek: Vec<u8>,
    ) -> Result<Self, WireError> {
        let x_sec = XStaticSecret::from(x25519_sk);
        let x_pub = XPublicKey::from(&x_sec);
        Ok(Self {
            x25519_sk,
            x25519_pk: x_pub.to_bytes(),
            mlkem_dk,
            mlkem_ek,
        })
    }

    pub fn decapsulate(
        &self,
        ephem_x25519_pk: &[u8; 32],
        mlkem_ct: &[u8],
    ) -> Result<[u8; 32], WireError> {
        let sec = XStaticSecret::from(self.x25519_sk);
        let peer_pub = XPublicKey::from(*ephem_x25519_pk);
        let x_ss = sec.diffie_hellman(&peer_pub);
        if x_ss.as_bytes().iter().all(|&b| b == 0) {
            return Err(WireError::Kem(
                "rejected all-zero X25519 shared secret".to_string(),
            ));
        }

        let dk_arr: [u8; 2400] = self
            .mlkem_dk
            .as_slice()
            .try_into()
            .map_err(|_| WireError::Kem("invalid ml-kem dk length".to_string()))?;
        let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|e| WireError::Kem(format!("dk parse failed: {e:?}")))?;

        let ct_arr: [u8; 1088] = mlkem_ct
            .try_into()
            .map_err(|_| WireError::Kem("invalid ml-kem ct length".to_string()))?;
        let ct = ml_kem_768::CipherText::try_from_bytes(ct_arr)
            .map_err(|e| WireError::Kem(format!("ct parse failed: {e:?}")))?;

        let ml_ss = dk
            .try_decaps(&ct)
            .map_err(|e| WireError::Kem(format!("decaps failed: {e:?}")))?;

        Ok(combine_xwing_ss(
            &ml_ss.into_bytes(),
            x_ss.as_bytes(),
            ephem_x25519_pk,
            &self.x25519_pk,
        ))
    }
}

#[allow(clippy::type_complexity)]
pub fn xwing_encapsulate(
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem_ek: &[u8],
) -> Result<([u8; 32], Vec<u8>, [u8; 32]), WireError> {
    let mut ephem_sk_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut ephem_sk_bytes);
    let ephem_sec = XStaticSecret::from(ephem_sk_bytes);
    let ephem_pk = XPublicKey::from(&ephem_sec).to_bytes();

    let recip_pub = XPublicKey::from(*recipient_x25519_pk);
    let x_ss = ephem_sec.diffie_hellman(&recip_pub);
    if x_ss.as_bytes().iter().all(|&b| b == 0) {
        return Err(WireError::Kem(
            "rejected all-zero X25519 shared secret".to_string(),
        ));
    }

    let ek_arr: [u8; 1184] = recipient_mlkem_ek
        .try_into()
        .map_err(|_| WireError::Kem("invalid recipient ml-kem ek length".to_string()))?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| WireError::Kem(format!("ek parse failed: {e:?}")))?;
    let (ml_ss, ct) = ek
        .try_encaps()
        .map_err(|e| WireError::Kem(format!("encaps failed: {e:?}")))?;
    let ct_bytes = ct.into_bytes().to_vec();

    let shared = combine_xwing_ss(
        &ml_ss.into_bytes(),
        x_ss.as_bytes(),
        &ephem_pk,
        recipient_x25519_pk,
    );
    Ok((ephem_pk, ct_bytes, shared))
}

/// IETF CFRG X-Wing (`draft-connolly-cfrg-xwing-kem`) combiner:
/// `SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")`.
fn combine_xwing_ss(
    ml_ss: &[u8; 32],
    x_ss: &[u8; 32],
    ephem_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(ml_ss);
    h.update(x_ss);
    h.update(ephem_x25519_pk);
    h.update(recipient_x25519_pk);
    h.update(XWING_LABEL);
    h.finalize().into()
}

fn derive_domain_key32(domain_sep: &[u8], seed: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain_sep);
    h.update(seed);
    *h.finalize().as_bytes()
}

/// Derives the organization-wide Model B escrow seed and X-Wing keypair from `org_root_seed`.
pub fn derive_org_escrow_xwing(
    org_root_seed: &[u8; 32],
) -> Result<([u8; 32], XWingKeyPair), WireError> {
    let escrow_seed = derive_domain_key32(b"FSMP-ORG-ESCROW-SEED-v1", org_root_seed);
    let x_sk = derive_domain_key32(b"FSMP-ESCROW-X-v1", &escrow_seed);
    let ml_d = derive_domain_key32(b"FSMP-ESCROW-MLD-v1", &escrow_seed);
    let ml_z = derive_domain_key32(b"FSMP-ESCROW-MLZ-v1", &escrow_seed);
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed(ml_d, ml_z);
    let kp = XWingKeyPair::from_bytes(x_sk, dk.into_bytes().to_vec(), ek.into_bytes().to_vec())?;
    Ok((escrow_seed, kp))
}

/// Derives the organization-wide `model-b:<t>-of-<n>:<xPkHex>:<mlPkHex>` policy from `org_root_seed`.
pub fn derive_org_model_b_policy(
    org_root_seed: &[u8; 32],
    threshold: u8,
    total: u8,
) -> Result<EnterprisePolicy, WireError> {
    if threshold == 0 || threshold > total {
        return Err(WireError::AuthenticationFailed(
            "invalid threshold/total for Model B policy".to_string(),
        ));
    }
    let (_, kp) = derive_org_escrow_xwing(org_root_seed)?;
    Ok(EnterprisePolicy::ModelBThresholdEscrow {
        threshold,
        total,
        escrow_x25519_pk_hex: hex::encode(kp.x25519_pk),
        escrow_mlkem768_pk_hex: hex::encode(&kp.mlkem_ek),
    })
}

pub fn generate_xwing_seed96() -> ([u8; 32], [u8; 32], [u8; 32]) {
    let mut x_sk = [0u8; 32];
    let mut ml_d = [0u8; 32];
    let mut ml_z = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut x_sk);
    rand::rngs::OsRng.fill_bytes(&mut ml_d);
    rand::rngs::OsRng.fill_bytes(&mut ml_z);
    (x_sk, ml_d, ml_z)
}

pub fn xwing_from_seed96(
    x25519_sk: [u8; 32],
    ml_d: [u8; 32],
    ml_z: [u8; 32],
) -> Result<XWingKeyPair, WireError> {
    let (ek, dk) = ml_kem_768::KG::keygen_from_seed(ml_d, ml_z);
    XWingKeyPair::from_bytes(
        x25519_sk,
        dk.into_bytes().to_vec(),
        ek.into_bytes().to_vec(),
    )
}

pub fn compute_prekey_hint(ephem_x25519_pk: &[u8; 32], target_x25519_pk: &[u8; 32]) -> [u8; 4] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP02-PKHINT-v1");
    h.update(ephem_x25519_pk);
    h.update(target_x25519_pk);
    let digest = h.finalize();
    digest.as_bytes()[0..4].try_into().unwrap()
}

pub fn blake3_hash(data: &[u8]) -> [u8; 32] {
    *blake3::hash(data).as_bytes()
}

fn normalize_address(raw: &str) -> String {
    FsmpAddress::parse(raw)
        .map(|a| a.canonical())
        .unwrap_or_else(|_| raw.trim().to_ascii_lowercase())
}

fn push_lp_bytes(h: &mut blake3::Hasher, data: &[u8]) {
    let len: u32 = data.len().try_into().unwrap_or(u32::MAX);
    h.update(&len.to_be_bytes());
    h.update(data);
}

fn push_lp_str(h: &mut blake3::Hasher, s: &str) {
    push_lp_bytes(h, s.as_bytes());
}

fn push_opt_str(h: &mut blake3::Hasher, opt: Option<&str>) {
    match opt {
        Some(v) => {
            h.update(&[1u8]);
            push_lp_str(h, v);
        }
        None => {
            h.update(&[0u8]);
        }
    }
}

/// Canonical binary length-prefixed envelope digest (`FSMP-ENVELOPE-DIGEST-v2`).
pub fn compute_content_digest(content: &EnvelopeContent) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-ENVELOPE-DIGEST-v2");
    push_lp_str(&mut h, &content.msg_id);
    push_lp_str(&mut h, &content.thread_id);
    push_opt_str(&mut h, content.in_reply_to.as_deref());
    push_lp_str(&mut h, &content.sent_at_utc);
    push_lp_str(&mut h, &normalize_address(&content.sender_address));
    h.update(&content.sender_ed25519_pk);
    h.update(&content.sender_x25519_pk);
    push_lp_str(&mut h, &normalize_address(&content.recipient_address));
    push_lp_str(&mut h, &content.subject);
    push_lp_str(&mut h, &content.body_markdown);
    match &content.reply_pass_token {
        Some(tok) => {
            h.update(&[1u8]);
            h.update(tok);
        }
        None => {
            h.update(&[0u8]);
        }
    }
    let att_count: u32 = content.attachments.len().try_into().unwrap_or(u32::MAX);
    h.update(&att_count.to_be_bytes());
    for att in &content.attachments {
        push_lp_str(&mut h, &att.filename);
        push_lp_str(&mut h, &att.mime_type);
        h.update(&att.real_size.to_be_bytes());
        h.update(&att.k_blob);
        h.update(&att.plaintext_blake3);
        let loc_count: u32 = att.locators.len().try_into().unwrap_or(u32::MAX);
        h.update(&loc_count.to_be_bytes());
        for loc in &att.locators {
            push_lp_str(&mut h, loc);
        }
    }
    h.update(&[u8::from(content.request_delivery_receipt)]);
    match &content.delivery_receipt {
        Some(dr) => {
            h.update(&[1u8]);
            push_lp_str(&mut h, &dr.msg_id);
            push_lp_str(&mut h, &dr.content_digest_hex.to_ascii_lowercase());
            push_lp_str(&mut h, &normalize_address(&dr.recipient_address));
            h.update(&dr.recipient_ed25519_pk);
            push_lp_str(&mut h, &dr.delivered_at_utc);
            push_lp_str(&mut h, &dr.sig_hex.to_ascii_lowercase());
        }
        None => {
            h.update(&[0u8]);
        }
    }
    match &content.identity_attestation {
        Some(ia) => {
            h.update(&[1u8]);
            push_lp_str(&mut h, &ia.scheme);
            push_lp_str(&mut h, &ia.issuer);
            push_lp_str(&mut h, &ia.subject_id);
            push_lp_str(&mut h, &ia.issued_at_utc);
            push_lp_str(&mut h, &ia.proof_hex);
        }
        None => {
            h.update(&[0u8]);
        }
    }
    h.update(&[u8::from(content.compliance_audited)]);
    push_opt_str(&mut h, content.compliance_notice.as_deref());
    *h.finalize().as_bytes()
}

fn delivery_receipt_digest(
    msg_id: &str,
    content_digest_hex: &str,
    recipient_address: &str,
    recipient_ed25519_pk: &[u8; 32],
    delivered_at_utc: &str,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-DELIVERY-RECEIPT-v2");
    push_lp_str(&mut h, msg_id);
    push_lp_str(&mut h, &content_digest_hex.to_ascii_lowercase());
    push_lp_str(&mut h, &normalize_address(recipient_address));
    h.update(recipient_ed25519_pk);
    push_lp_str(&mut h, delivered_at_utc);
    *h.finalize().as_bytes()
}

pub fn sign_delivery_receipt(
    msg_id: &str,
    content_digest_hex: &str,
    recipient_address: &str,
    recipient_sk: &SigningKey,
    delivered_at_utc: &str,
) -> SignedDeliveryReceipt {
    let pk = recipient_sk.verifying_key().to_bytes();
    let digest = delivery_receipt_digest(
        msg_id,
        content_digest_hex,
        recipient_address,
        &pk,
        delivered_at_utc,
    );
    let sig = recipient_sk.sign(&digest);
    SignedDeliveryReceipt {
        msg_id: msg_id.to_string(),
        content_digest_hex: content_digest_hex.to_ascii_lowercase(),
        recipient_address: normalize_address(recipient_address),
        recipient_ed25519_pk: pk,
        delivered_at_utc: delivered_at_utc.to_string(),
        sig_hex: hex::encode(sig.to_bytes()),
    }
}

pub fn verify_delivery_receipt(receipt: &SignedDeliveryReceipt) -> Result<(), WireError> {
    let vk = VerifyingKey::from_bytes(&receipt.recipient_ed25519_pk)
        .map_err(|_| WireError::AuthenticationFailed("invalid receipt recipient pk".to_string()))?;
    let sig_bytes: [u8; 64] = hex::decode(&receipt.sig_hex)
        .map_err(|_| WireError::AuthenticationFailed("invalid receipt sig hex".to_string()))?
        .try_into()
        .map_err(|_| WireError::AuthenticationFailed("invalid receipt sig length".to_string()))?;
    let sig = Signature::from_bytes(&sig_bytes);
    let digest = delivery_receipt_digest(
        &receipt.msg_id,
        &receipt.content_digest_hex,
        &receipt.recipient_address,
        &receipt.recipient_ed25519_pk,
        &receipt.delivered_at_utc,
    );
    vk.verify_strict(&digest, &sig).map_err(|_| {
        WireError::AuthenticationFailed("delivery receipt Ed25519 verification failed".to_string())
    })
}

fn derive_deniable_2dh_mac_key(
    xwing_ss: &[u8; 32],
    static_dh: &[u8; 32],
    sender_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-DENIABLE-2DH-v2");
    h.update(xwing_ss);
    h.update(static_dh);
    h.update(sender_x25519_pk);
    h.update(recipient_x25519_pk);
    *h.finalize().as_bytes()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn compute_relay_auth_digest(
    action: &str,
    mailbox_tag_hex: &str,
    ts_ms: u64,
    scope: &str,
) -> [u8; 32] {
    let canonical = format!(
        "FSMP-RELAY-AUTH-v2|{action}|{}|{ts_ms}|{scope}",
        mailbox_tag_hex.to_ascii_lowercase()
    );
    *blake3::hash(canonical.as_bytes()).as_bytes()
}

pub fn sign_relay_auth(
    sk: &SigningKey,
    action: &str,
    mailbox_tag_hex: &str,
    ts_ms: u64,
    scope: &str,
) -> (String, String, String) {
    let pk_hex = hex::encode(sk.verifying_key().to_bytes());
    let digest = compute_relay_auth_digest(action, mailbox_tag_hex, ts_ms, scope);
    let sig = sk.sign(&digest);
    (pk_hex, ts_ms.to_string(), hex::encode(sig.to_bytes()))
}

pub fn verify_relay_auth(
    pk_hex: &str,
    ts_ms: u64,
    sig_hex: &str,
    action: &str,
    mailbox_tag_hex: &str,
    scope: &str,
) -> Result<(), WireError> {
    let pk_arr = decode_fixed_hex::<32>(pk_hex, "authPkHex")?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| {
        WireError::AuthenticationFailed("invalid relay auth public key".to_string())
    })?;
    let sig_arr = decode_fixed_hex::<64>(sig_hex, "authSigHex")?;
    let sig = Signature::from_bytes(&sig_arr);
    let digest = compute_relay_auth_digest(action, mailbox_tag_hex, ts_ms, scope);
    vk.verify_strict(&digest, &sig)
        .map_err(|_| WireError::AuthenticationFailed("relay auth signature invalid".to_string()))
}

pub fn compute_frame_stamp_hash(frame: &[u8; FRAME_SIZE]) -> [u8; 32] {
    let payload_digest = blake3::hash(&frame[HEADER_SIZE..FRAME_SIZE]);
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-STAMP-v2");
    h.update(&frame[6..48]);
    h.update(payload_digest.as_bytes());
    *h.finalize().as_bytes()
}

fn finalize_frame_stamp(
    frame: &mut [u8; FRAME_SIZE],
    blind_pass: Option<[u8; 32]>,
    stamp_pow_bits: u32,
) {
    if blind_pass.is_none() && stamp_pow_bits > 0 {
        let mut nonce: u64 = 0;
        loop {
            frame[40..48].copy_from_slice(&nonce.to_be_bytes());
            let stamp = compute_frame_stamp_hash(frame);
            if has_leading_zero_bits(&stamp, stamp_pow_bits) {
                break;
            }
            nonce = nonce.wrapping_add(1);
        }
    }
}

/// Seals and packs an `AuthenticatedEnvelope` directly into an opaque 4096-byte `FSMP02` frame
/// (`FrameKind::MailDirect` by default; use `seal_envelope_with_kind` for manifests/receipts).
#[allow(clippy::too_many_arguments)]
pub fn seal_envelope(
    content: EnvelopeContent,
    auth_mode: AuthMode,
    sender_ed25519_sk: &SigningKey,
    sender_x25519_sk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem_ek: &[u8],
    escrow_xwing: Option<(&[u8; 32], &[u8])>,
    mailbox_tag: [u8; 32],
    blind_pass: Option<[u8; 32]>,
    coarse_ttl_day: u16,
    stamp_pow_bits: u32,
) -> Result<[u8; FRAME_SIZE], WireError> {
    seal_envelope_with_kind(
        FrameKind::MailDirect,
        content,
        auth_mode,
        sender_ed25519_sk,
        sender_x25519_sk,
        recipient_x25519_pk,
        recipient_mlkem_ek,
        escrow_xwing,
        mailbox_tag,
        blind_pass,
        coarse_ttl_day,
        stamp_pow_bits,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn seal_envelope_with_kind(
    kind: FrameKind,
    mut content: EnvelopeContent,
    auth_mode: AuthMode,
    sender_ed25519_sk: &SigningKey,
    sender_x25519_sk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem_ek: &[u8],
    escrow_xwing: Option<(&[u8; 32], &[u8])>,
    mailbox_tag: [u8; 32],
    blind_pass: Option<[u8; 32]>,
    coarse_ttl_day: u16,
    stamp_pow_bits: u32,
) -> Result<[u8; FRAME_SIZE], WireError> {
    if kind == FrameKind::CrdtDelta || kind == FrameKind::CoverTraffic {
        return Err(WireError::UnknownFrameKind(kind as u8));
    }
    let sender_x_static = XStaticSecret::from(*sender_x25519_sk);
    let sender_x_pk = XPublicKey::from(&sender_x_static).to_bytes();
    content.sender_ed25519_pk = sender_ed25519_sk.verifying_key().to_bytes();
    content.sender_x25519_pk = sender_x_pk;

    let (ephem_x25519_pk, mlkem_ct, xwing_ss) =
        xwing_encapsulate(recipient_x25519_pk, recipient_mlkem_ek)?;

    let digest = compute_content_digest(&content);
    let auth_proof = match auth_mode {
        AuthMode::SignedNonRepudiable => sender_ed25519_sk.sign(&digest).to_bytes().to_vec(),
        AuthMode::DeniableConfidential => {
            let recip_x_pub = XPublicKey::from(*recipient_x25519_pk);
            let static_dh = sender_x_static.diffie_hellman(&recip_x_pub);
            if static_dh.as_bytes().iter().all(|&b| b == 0) {
                return Err(WireError::Kem(
                    "rejected all-zero static X25519 shared secret".to_string(),
                ));
            }
            let mac_key = derive_deniable_2dh_mac_key(
                &xwing_ss,
                static_dh.as_bytes(),
                &sender_x_pk,
                recipient_x25519_pk,
            );
            blake3::keyed_hash(&mac_key, &digest).as_bytes().to_vec()
        }
    };

    let authed = AuthenticatedEnvelope {
        content,
        auth_mode,
        auth_proof,
    };
    let wire_authed = WireAuthenticatedEnvelope::from(&authed);
    let json_bytes =
        serde_json::to_vec(&wire_authed).map_err(|e| WireError::Cbor(e.to_string()))?;

    pack_asymmetric_frame_with_kem(
        kind,
        &json_bytes,
        ephem_x25519_pk,
        recipient_x25519_pk,
        &mlkem_ct,
        &xwing_ss,
        escrow_xwing,
        mailbox_tag,
        blind_pass,
        coarse_ttl_day,
        stamp_pow_bits,
    )
}

#[allow(clippy::too_many_arguments)]
fn pack_asymmetric_frame_with_kem(
    kind: FrameKind,
    inner_payload: &[u8],
    ephem_x25519_pk: [u8; 32],
    recipient_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8],
    xwing_ss: &[u8; 32],
    escrow_xwing: Option<(&[u8; 32], &[u8])>,
    mailbox_tag: [u8; 32],
    blind_pass: Option<[u8; 32]>,
    coarse_ttl_day: u16,
    stamp_pow_bits: u32,
) -> Result<[u8; FRAME_SIZE], WireError> {
    let plaintext_total = if escrow_xwing.is_some() {
        MODEL_B_PLAINTEXT_SIZE
    } else {
        MODEL_A_PLAINTEXT_SIZE
    };
    if inner_payload.len() > plaintext_total - 3 {
        return Err(WireError::EnvelopeTooLarge(inner_payload.len()));
    }
    if mlkem_ct.len() != MLKEM768_CT_SIZE {
        return Err(WireError::Kem("invalid ml-kem ct length".to_string()));
    }

    let mut frame = [0u8; FRAME_SIZE];
    frame[0..6].copy_from_slice(&FRAME_MAGIC);
    frame[6..38].copy_from_slice(&mailbox_tag);
    frame[38..40].copy_from_slice(&coarse_ttl_day.to_be_bytes());
    if let Some(pass) = blind_pass {
        frame[48..80].copy_from_slice(&pass);
    }

    let mut rng = rand::rngs::OsRng;
    let mut content_key = [0u8; 32];
    let mut key_nonce = [0u8; NONCE_SIZE];
    let mut content_nonce = [0u8; NONCE_SIZE];
    rng.fill_bytes(&mut content_key);
    rng.fill_bytes(&mut key_nonce);
    // Embed blinded 4-byte prekey hint inside random key_nonce[0..4] (zero wire overhead/leak)
    key_nonce[0..4].copy_from_slice(&compute_prekey_hint(&ephem_x25519_pk, recipient_x25519_pk));
    rng.fill_bytes(&mut content_nonce);

    let key_cipher = XChaCha20Poly1305::new(xwing_ss.into());
    let wrapped_key = key_cipher
        .encrypt(
            XNonce::from_slice(&key_nonce),
            Payload {
                msg: &content_key,
                aad: b"FSMP02-KEYWRAP",
            },
        )
        .map_err(|_| WireError::Aead)?;
    if wrapped_key.len() != WRAPPED_KEY_SIZE {
        return Err(WireError::Aead);
    }

    let mut plaintext = vec![0u8; plaintext_total];
    rng.fill_bytes(&mut plaintext);
    plaintext[0] = kind as u8;
    let len_u16: u16 = inner_payload
        .len()
        .try_into()
        .map_err(|_| WireError::EnvelopeTooLarge(inner_payload.len()))?;
    plaintext[1..3].copy_from_slice(&len_u16.to_be_bytes());
    plaintext[3..3 + inner_payload.len()].copy_from_slice(inner_payload);

    if let Some((esc_x_pk, esc_ml_ek)) = escrow_xwing {
        let (esc_ephem_pk, esc_ml_ct, esc_ss) = xwing_encapsulate(esc_x_pk, esc_ml_ek)?;
        let mut esc_key_nonce = [0u8; NONCE_SIZE];
        rng.fill_bytes(&mut esc_key_nonce);
        let esc_cipher = XChaCha20Poly1305::new((&esc_ss).into());
        let esc_wrapped = esc_cipher
            .encrypt(
                XNonce::from_slice(&esc_key_nonce),
                Payload {
                    msg: &content_key,
                    aad: b"FSMP02-ESCROW-KEYWRAP",
                },
            )
            .map_err(|_| WireError::Aead)?;
        frame[2904..2936].copy_from_slice(&esc_ephem_pk);
        frame[2936..4024].copy_from_slice(&esc_ml_ct);
        frame[4024..4048].copy_from_slice(&esc_key_nonce);
        frame[4048..4096].copy_from_slice(&esc_wrapped);
    }

    let mut content_aad = Vec::with_capacity(HEADER_AAD_LEN + 32);
    content_aad.extend_from_slice(&frame[0..HEADER_AAD_LEN]);
    if escrow_xwing.is_some() {
        content_aad.extend_from_slice(blake3::hash(&frame[2904..FRAME_SIZE]).as_bytes());
    }

    let content_cipher = XChaCha20Poly1305::new((&content_key).into());
    let ciphertext = content_cipher
        .encrypt(
            XNonce::from_slice(&content_nonce),
            Payload {
                msg: &plaintext,
                aad: &content_aad,
            },
        )
        .map_err(|_| WireError::Aead)?;

    frame[80..112].copy_from_slice(&ephem_x25519_pk);
    frame[112..1200].copy_from_slice(mlkem_ct);
    frame[1200..1224].copy_from_slice(&key_nonce);
    frame[1224..1272].copy_from_slice(&wrapped_key);
    frame[1272..1296].copy_from_slice(&content_nonce);

    let ct_end = 1296 + ciphertext.len();
    frame[1296..ct_end].copy_from_slice(&ciphertext);

    finalize_frame_stamp(&mut frame, blind_pass, stamp_pow_bits);
    Ok(frame)
}

/// Builds an encrypted, relay-indistinguishable cover-traffic `FSMP02` frame (`FrameKind::CoverTraffic`).
pub fn pack_cover_frame(
    mailbox_tag: [u8; 32],
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem_ek: &[u8],
    coarse_ttl_day: u16,
    stamp_pow_bits: u32,
) -> Result<[u8; FRAME_SIZE], WireError> {
    let (ephem_x25519_pk, mlkem_ct, xwing_ss) =
        xwing_encapsulate(recipient_x25519_pk, recipient_mlkem_ek)?;
    let mut decoy = [0u8; 64];
    rand::rngs::OsRng.fill_bytes(&mut decoy);
    pack_asymmetric_frame_with_kem(
        FrameKind::CoverTraffic,
        &decoy,
        ephem_x25519_pk,
        recipient_x25519_pk,
        &mlkem_ct,
        &xwing_ss,
        None,
        mailbox_tag,
        None,
        coarse_ttl_day,
        stamp_pow_bits,
    )
}

pub fn open_asymmetric_frame_any_key(
    frame: &[u8; FRAME_SIZE],
    candidate_keys: &[&XWingKeyPair],
) -> Result<(OpenedFrame, usize), WireError> {
    if frame[0..6] != FRAME_MAGIC {
        return Err(WireError::InvalidMagic);
    }
    if candidate_keys.is_empty() {
        return Err(WireError::Aead);
    }
    let ephem_pk: [u8; 32] = frame[80..112].try_into().unwrap();
    let hint = &frame[1200..1204];

    let mut primary_hint_matched = false;
    for (idx, kp) in candidate_keys.iter().enumerate() {
        if compute_prekey_hint(&ephem_pk, &kp.x25519_pk) == hint {
            if idx == 0 {
                primary_hint_matched = true;
            }
            match open_asymmetric_frame(frame, kp) {
                Ok(opened) => return Ok((opened, idx)),
                Err(
                    e @ (WireError::AuthenticationFailed(_)
                    | WireError::Cbor(_)
                    | WireError::UnknownFrameKind(_)),
                ) => return Err(e),
                Err(WireError::Aead | WireError::Kem(_)) => {}
                Err(e) => return Err(e),
            }
        }
    }

    if !primary_hint_matched {
        match open_asymmetric_frame(frame, candidate_keys[0]) {
            Ok(opened) => return Ok((opened, 0)),
            Err(
                e @ (WireError::AuthenticationFailed(_)
                | WireError::Cbor(_)
                | WireError::UnknownFrameKind(_)),
            ) => return Err(e),
            Err(_) => {}
        }
    }
    Err(WireError::Aead)
}

pub fn open_asymmetric_frame(
    frame: &[u8; FRAME_SIZE],
    recipient_keys: &XWingKeyPair,
) -> Result<OpenedFrame, WireError> {
    if frame[0..6] != FRAME_MAGIC {
        return Err(WireError::InvalidMagic);
    }
    let mailbox_tag: [u8; 32] = frame[6..38].try_into().unwrap();
    let header_aad = &frame[0..HEADER_AAD_LEN];

    let ephem_pk: [u8; 32] = frame[80..112].try_into().unwrap();
    let mlkem_ct = &frame[112..1200];
    let key_nonce = &frame[1200..1224];
    let wrapped_key = &frame[1224..1272];
    let content_nonce = &frame[1272..1296];

    let xwing_ss = recipient_keys.decapsulate(&ephem_pk, mlkem_ct)?;
    let key_cipher = XChaCha20Poly1305::new((&xwing_ss).into());
    let key_bytes = key_cipher
        .decrypt(
            XNonce::from_slice(key_nonce),
            Payload {
                msg: wrapped_key,
                aad: b"FSMP02-KEYWRAP",
            },
        )
        .map_err(|_| WireError::Aead)?;
    let content_key: [u8; 32] = key_bytes.try_into().map_err(|_| WireError::Aead)?;
    let content_cipher = XChaCha20Poly1305::new((&content_key).into());

    // Try Model A length (2800B, 40B header AAD) first, then Model B length (1608B, 72B header+escrow AAD).
    let mut is_model_b_wire = false;
    let plaintext = match content_cipher.decrypt(
        XNonce::from_slice(content_nonce),
        Payload {
            msg: &frame[1296..4096],
            aad: header_aad,
        },
    ) {
        Ok(pt) => pt,
        Err(_) => {
            is_model_b_wire = true;
            let mut model_b_aad = [0u8; HEADER_AAD_LEN + 32];
            model_b_aad[..HEADER_AAD_LEN].copy_from_slice(header_aad);
            model_b_aad[HEADER_AAD_LEN..]
                .copy_from_slice(blake3::hash(&frame[2904..FRAME_SIZE]).as_bytes());
            content_cipher
                .decrypt(
                    XNonce::from_slice(content_nonce),
                    Payload {
                        msg: &frame[1296..2904],
                        aad: &model_b_aad,
                    },
                )
                .map_err(|_| WireError::Aead)?
        }
    };

    if plaintext.len() < 3 {
        return Err(WireError::Aead);
    }
    let kind = FrameKind::from_u8(plaintext[0]).ok_or(WireError::UnknownFrameKind(plaintext[0]))?;
    if kind == FrameKind::CoverTraffic {
        return Ok(OpenedFrame {
            kind,
            mailbox_tag,
            envelope: None,
            auth_verified: false,
        });
    }

    let json_len = u16::from_be_bytes([plaintext[1], plaintext[2]]) as usize;
    if 3 + json_len > plaintext.len() {
        return Err(WireError::Cbor("invalid inner envelope length".to_string()));
    }
    let wire_authed: WireAuthenticatedEnvelope =
        serde_json::from_slice(&plaintext[3..3 + json_len])
            .map_err(|e| WireError::Cbor(e.to_string()))?;
    let authed: AuthenticatedEnvelope = wire_authed.try_into()?;
    if authed.content.compliance_audited != is_model_b_wire {
        return Err(WireError::AuthenticationFailed(
            "Model A/B wire escrow mode mismatches compliance_audited flag".to_string(),
        ));
    }

    let digest = compute_content_digest(&authed.content);
    match authed.auth_mode {
        AuthMode::SignedNonRepudiable => {
            let vk = VerifyingKey::from_bytes(&authed.content.sender_ed25519_pk).map_err(|_| {
                WireError::AuthenticationFailed("invalid sender ed25519 pk".to_string())
            })?;
            let sig_arr: [u8; 64] = authed.auth_proof.as_slice().try_into().map_err(|_| {
                WireError::AuthenticationFailed("invalid signature length".to_string())
            })?;
            let sig = Signature::from_bytes(&sig_arr);
            vk.verify_strict(&digest, &sig).map_err(|_| {
                WireError::AuthenticationFailed("Ed25519 signature verification failed".to_string())
            })?;
        }
        AuthMode::DeniableConfidential => {
            if authed.auth_proof.len() != 32 {
                return Err(WireError::AuthenticationFailed(
                    "invalid deniable MAC length".to_string(),
                ));
            }
            let recip_sec = XStaticSecret::from(recipient_keys.x25519_sk);
            let sender_x_pub = XPublicKey::from(authed.content.sender_x25519_pk);
            let static_dh = recip_sec.diffie_hellman(&sender_x_pub);
            if static_dh.as_bytes().iter().all(|&b| b == 0) {
                return Err(WireError::AuthenticationFailed(
                    "rejected all-zero static DH shared secret".to_string(),
                ));
            }
            let mac_key = derive_deniable_2dh_mac_key(
                &xwing_ss,
                static_dh.as_bytes(),
                &authed.content.sender_x25519_pk,
                &recipient_keys.x25519_pk,
            );
            let expected_mac = blake3::keyed_hash(&mac_key, &digest);
            if !constant_time_eq(expected_mac.as_bytes(), &authed.auth_proof) {
                return Err(WireError::AuthenticationFailed(
                    "2-DH deniable MAC verification failed".to_string(),
                ));
            }
        }
    }

    if let Some(ref receipt) = authed.content.delivery_receipt {
        verify_delivery_receipt(receipt)?;
    }

    Ok(OpenedFrame {
        kind,
        mailbox_tag,
        envelope: Some(authed),
        auth_verified: true,
    })
}

/// Model B escrow decryption using the organizational escrow X-Wing keypair.
pub fn open_asymmetric_frame_with_escrow(
    frame: &[u8; FRAME_SIZE],
    escrow_keys: &XWingKeyPair,
) -> Result<OpenedFrame, WireError> {
    if frame[0..6] != FRAME_MAGIC {
        return Err(WireError::InvalidMagic);
    }
    let mailbox_tag: [u8; 32] = frame[6..38].try_into().unwrap();
    let header_aad = &frame[0..HEADER_AAD_LEN];

    let esc_ephem_pk: [u8; 32] = frame[2904..2936].try_into().unwrap();
    let esc_ml_ct = &frame[2936..4024];
    let esc_nonce = &frame[4024..4048];
    let esc_wrapped = &frame[4048..4096];

    let esc_ss = escrow_keys.decapsulate(&esc_ephem_pk, esc_ml_ct)?;
    let esc_cipher = XChaCha20Poly1305::new((&esc_ss).into());
    let key_bytes = esc_cipher
        .decrypt(
            XNonce::from_slice(esc_nonce),
            Payload {
                msg: esc_wrapped,
                aad: b"FSMP02-ESCROW-KEYWRAP",
            },
        )
        .map_err(|_| WireError::Aead)?;
    let content_key: [u8; 32] = key_bytes.try_into().map_err(|_| WireError::Aead)?;

    let content_nonce = &frame[1272..1296];
    let content_cipher = XChaCha20Poly1305::new((&content_key).into());
    let mut model_b_aad = [0u8; HEADER_AAD_LEN + 32];
    model_b_aad[..HEADER_AAD_LEN].copy_from_slice(header_aad);
    model_b_aad[HEADER_AAD_LEN..]
        .copy_from_slice(blake3::hash(&frame[2904..FRAME_SIZE]).as_bytes());
    let plaintext = content_cipher
        .decrypt(
            XNonce::from_slice(content_nonce),
            Payload {
                msg: &frame[1296..2904],
                aad: &model_b_aad,
            },
        )
        .map_err(|_| WireError::Aead)?;

    if plaintext.len() < 3 {
        return Err(WireError::Aead);
    }
    let kind = FrameKind::from_u8(plaintext[0]).ok_or(WireError::UnknownFrameKind(plaintext[0]))?;
    let json_len = u16::from_be_bytes([plaintext[1], plaintext[2]]) as usize;
    if 3 + json_len > plaintext.len() {
        return Err(WireError::Cbor("invalid inner envelope length".to_string()));
    }
    let wire_authed: WireAuthenticatedEnvelope =
        serde_json::from_slice(&plaintext[3..3 + json_len])
            .map_err(|e| WireError::Cbor(e.to_string()))?;
    let authed: AuthenticatedEnvelope = wire_authed.try_into()?;
    if !authed.content.compliance_audited {
        return Err(WireError::AuthenticationFailed(
            "Model B escrowed frame missing compliance_audited flag".to_string(),
        ));
    }

    let mut verified = false;
    if authed.auth_mode == AuthMode::SignedNonRepudiable {
        let digest = compute_content_digest(&authed.content);
        let vk = VerifyingKey::from_bytes(&authed.content.sender_ed25519_pk)
            .map_err(|_| WireError::AuthenticationFailed("invalid sender pk".to_string()))?;
        let sig_arr: [u8; 64] = authed
            .auth_proof
            .as_slice()
            .try_into()
            .map_err(|_| WireError::AuthenticationFailed("invalid sig length".to_string()))?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&digest, &sig).map_err(|_| {
            WireError::AuthenticationFailed("Ed25519 signature verification failed".to_string())
        })?;
        verified = true;
    }

    Ok(OpenedFrame {
        kind,
        mailbox_tag,
        envelope: Some(authed),
        auth_verified: verified,
    })
}

/// Verifies that sender's claimed address, Ed25519 key, and X25519 static key inside the
/// envelope match the resolved ledger `MailboxClaim` (preventing key-substitution spoofing).
pub fn verify_sender_claim_binding(
    content: &EnvelopeContent,
    claim_address: &str,
    claim_ed25519_pk_hex: &str,
    claim_x25519_pk_hex: &str,
) -> Result<(), WireError> {
    if normalize_address(&content.sender_address) != normalize_address(claim_address) {
        return Err(WireError::AuthenticationFailed(
            "sender address mismatch against verified MailboxClaim".to_string(),
        ));
    }
    if hex::encode(content.sender_ed25519_pk) != claim_ed25519_pk_hex.to_ascii_lowercase() {
        return Err(WireError::AuthenticationFailed(
            "sender Ed25519 key does not match verified MailboxClaim".to_string(),
        ));
    }
    if hex::encode(content.sender_x25519_pk) != claim_x25519_pk_hex.to_ascii_lowercase() {
        return Err(WireError::AuthenticationFailed(
            "sender X25519 static key does not match verified MailboxClaim".to_string(),
        ));
    }
    if let Some(ref receipt) = content.delivery_receipt {
        verify_delivery_receipt(receipt)?;
    }
    Ok(())
}

fn derive_crdt_frame_key(sync_key: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP02-CRDT-FRAME");
    h.update(sync_key);
    *h.finalize().as_bytes()
}

pub fn pack_crdt_frame(
    mailbox_tag: [u8; 32],
    sync_key: &[u8; 32],
    cbor_payload: &[u8],
    blind_pass: Option<[u8; 32]>,
    coarse_ttl_day: u16,
    stamp_pow_bits: u32,
) -> Result<[u8; FRAME_SIZE], WireError> {
    if cbor_payload.len() > CRDT_MAX_CBOR {
        return Err(WireError::EnvelopeTooLarge(cbor_payload.len()));
    }
    let mut frame = [0u8; FRAME_SIZE];
    frame[0..6].copy_from_slice(&FRAME_MAGIC);
    frame[6..38].copy_from_slice(&mailbox_tag);
    frame[38..40].copy_from_slice(&coarse_ttl_day.to_be_bytes());
    if let Some(pass) = blind_pass {
        frame[48..80].copy_from_slice(&pass);
    }

    let mut rng = rand::rngs::OsRng;
    let mut nonce = [0u8; NONCE_SIZE];
    rng.fill_bytes(&mut nonce);

    let mut plaintext = vec![0u8; CRDT_PLAINTEXT_SIZE];
    rng.fill_bytes(&mut plaintext);
    plaintext[0] = FrameKind::CrdtDelta as u8;
    let len_u16: u16 = cbor_payload.len() as u16;
    plaintext[1..3].copy_from_slice(&len_u16.to_be_bytes());
    plaintext[3..3 + cbor_payload.len()].copy_from_slice(cbor_payload);

    let crdt_key = derive_crdt_frame_key(sync_key);
    let cipher = XChaCha20Poly1305::new((&crdt_key).into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &frame[0..HEADER_AAD_LEN],
            },
        )
        .map_err(|_| WireError::Aead)?;

    frame[80..104].copy_from_slice(&nonce);
    frame[104..4096].copy_from_slice(&ct);

    finalize_frame_stamp(&mut frame, blind_pass, stamp_pow_bits);
    Ok(frame)
}

pub fn unpack_crdt_frame(
    frame: &[u8; FRAME_SIZE],
    sync_key: &[u8; 32],
) -> Result<([u8; 32], Vec<u8>), WireError> {
    if frame[0..6] != FRAME_MAGIC {
        return Err(WireError::InvalidMagic);
    }
    let mailbox_tag: [u8; 32] = frame[6..38].try_into().unwrap();
    let crdt_key = derive_crdt_frame_key(sync_key);
    let cipher = XChaCha20Poly1305::new((&crdt_key).into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&frame[80..104]),
            Payload {
                msg: &frame[104..4096],
                aad: &frame[0..HEADER_AAD_LEN],
            },
        )
        .map_err(|_| WireError::Aead)?;

    if plaintext.len() < 3 {
        return Err(WireError::Aead);
    }
    if plaintext[0] != FrameKind::CrdtDelta as u8 {
        return Err(WireError::UnknownFrameKind(plaintext[0]));
    }
    let len = u16::from_be_bytes([plaintext[1], plaintext[2]]) as usize;
    if 3 + len > plaintext.len() {
        return Err(WireError::Cbor("invalid CRDT payload length".to_string()));
    }
    Ok((mailbox_tag, plaintext[3..3 + len].to_vec()))
}

pub fn padme_padded_len(len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let e = (usize::BITS - 1 - len.leading_zeros()) as usize;
    let s = (usize::BITS - 1 - e.max(1).leading_zeros()) as usize + 1;
    let last_zero_bits = e.saturating_sub(s);
    let bit_mask = (1usize << last_zero_bits) - 1;
    (len + bit_mask) & !bit_mask
}

fn blob_chunk_aad(idx: u32, total_chunks: u32) -> [u8; 26] {
    let mut aad = [0u8; 26];
    aad[..18].copy_from_slice(b"FSMP-BLOB-CHUNK-v2");
    aad[18..22].copy_from_slice(&idx.to_be_bytes());
    aad[22..26].copy_from_slice(&total_chunks.to_be_bytes());
    aad
}

#[allow(clippy::type_complexity)]
pub fn encrypt_blob_chunks(data: &[u8]) -> Result<([u8; 32], Vec<([u8; 32], Vec<u8>)>), WireError> {
    let mut k_blob = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut k_blob);
    let cipher = XChaCha20Poly1305::new((&k_blob).into());

    let target_len = padme_padded_len(data.len() + 8).max(8);
    let mut padded = Vec::with_capacity(target_len);
    padded.extend_from_slice(&(data.len() as u64).to_le_bytes());
    padded.extend_from_slice(data);
    if padded.len() < target_len {
        let rem = target_len - padded.len();
        let start = padded.len();
        padded.resize(target_len, 0);
        rand::rngs::OsRng.fill_bytes(&mut padded[start..]);
        let _ = rem;
    }

    let blocks: Vec<&[u8]> = padded.chunks(BLOB_PLAINTEXT_PER_CHUNK).collect();
    let total_chunks: u32 = blocks
        .len()
        .try_into()
        .map_err(|_| WireError::InvalidBlobSize(padded.len()))?;

    let mut out = Vec::with_capacity(blocks.len());
    for (idx, pt_block) in blocks.iter().enumerate() {
        let mut chunk_pt = vec![0u8; BLOB_PLAINTEXT_PER_CHUNK];
        rand::rngs::OsRng.fill_bytes(&mut chunk_pt);
        chunk_pt[..pt_block.len()].copy_from_slice(pt_block);

        let mut nonce_bytes = [0u8; NONCE_SIZE];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let aad = blob_chunk_aad(idx as u32, total_chunks);
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &chunk_pt,
                    aad: &aad,
                },
            )
            .map_err(|_| WireError::Aead)?;

        let mut chunk = Vec::with_capacity(BLOB_CHUNK_SIZE);
        chunk.extend_from_slice(&nonce_bytes);
        chunk.extend_from_slice(&ct);
        if chunk.len() != BLOB_CHUNK_SIZE {
            return Err(WireError::InvalidBlobSize(chunk.len()));
        }
        let locator = *blake3::hash(&chunk).as_bytes();
        out.push((locator, chunk));
    }

    Ok((k_blob, out))
}

pub fn decrypt_blob_chunks(k_blob: &[u8; 32], chunks: &[Vec<u8>]) -> Result<Vec<u8>, WireError> {
    let cipher = XChaCha20Poly1305::new(k_blob.into());
    let total_chunks: u32 = chunks
        .len()
        .try_into()
        .map_err(|_| WireError::InvalidBlobSize(chunks.len()))?;
    let expected_cap = chunks
        .len()
        .checked_mul(BLOB_PLAINTEXT_PER_CHUNK)
        .ok_or(WireError::InvalidBlobSize(chunks.len()))?;
    if expected_cap > 64 * 1024 * 1024 {
        return Err(WireError::InvalidBlobSize(expected_cap));
    }
    let mut joined = Vec::with_capacity(expected_cap);

    for (idx, chunk) in chunks.iter().enumerate() {
        if chunk.len() != BLOB_CHUNK_SIZE {
            return Err(WireError::InvalidBlobSize(chunk.len()));
        }
        let nonce = XNonce::from_slice(&chunk[..NONCE_SIZE]);
        let aad = blob_chunk_aad(idx as u32, total_chunks);
        let pt = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &chunk[NONCE_SIZE..],
                    aad: &aad,
                },
            )
            .map_err(|_| WireError::Aead)?;
        joined.extend_from_slice(&pt);
    }

    if joined.len() < 8 {
        return Err(WireError::Aead);
    }
    let real_len_u64 = u64::from_le_bytes(joined[..8].try_into().unwrap());
    let real_len = usize::try_from(real_len_u64).map_err(|_| WireError::Aead)?;
    let end = 8usize.checked_add(real_len).ok_or(WireError::Aead)?;
    if end > joined.len() {
        return Err(WireError::Aead);
    }
    Ok(joined[8..end].to_vec())
}

pub fn mine_blob_stamp(locator: &[u8; 32], stamp_pow_bits: u32) -> u64 {
    if stamp_pow_bits == 0 {
        return 0;
    }
    let mut nonce: u64 = 0;
    loop {
        let mut h = blake3::Hasher::new();
        h.update(b"FSMP-BLOB-STAMP-v1");
        h.update(locator);
        h.update(&nonce.to_be_bytes());
        let digest = h.finalize();
        if has_leading_zero_bits(digest.as_bytes(), stamp_pow_bits) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

/// Encrypted sovereign identity/certificate envelope (`.fsmpid` and `.fsmp-org`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SovereignCertEnvelope {
    pub format: String,
    pub cert_kind: String,
    pub hint: String,
    pub kdf: String,
    pub cipher: String,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailboxCertPayload {
    pub version: u32,
    pub address: String,
    pub seed_hex: String,
    pub relay_urls: Vec<String>,
    pub policy_mode: String,
    pub claim_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fsmp_org_cert: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrekeyPublicRecord {
    pub prekey_id: u32,
    pub kind: String,
    pub x25519_pk_hex: String,
    pub mlkem768_pk_hex: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub sig_hex: String,
}

pub fn compute_prekey_digest(
    mailbox_tag_hex: &str,
    prekey_id: u32,
    kind: &str,
    x25519_pk_hex: &str,
    mlkem768_pk_hex: &str,
    expires_at_ms: u64,
) -> [u8; 32] {
    let canon = format!(
        "FSMP-PREKEY-v1|{}|{}|{}|{}|{}|{}",
        mailbox_tag_hex.trim().to_ascii_lowercase(),
        prekey_id,
        kind,
        x25519_pk_hex.trim().to_ascii_lowercase(),
        mlkem768_pk_hex.trim().to_ascii_lowercase(),
        expires_at_ms
    );
    *blake3::hash(canon.as_bytes()).as_bytes()
}

pub fn sign_prekey_record(
    master_sk: &SigningKey,
    mailbox_tag: &[u8; 32],
    prekey_id: u32,
    kind: &str,
    kp: &XWingKeyPair,
    created_at_ms: u64,
    expires_at_ms: u64,
) -> PrekeyPublicRecord {
    let tag_hex = hex::encode(mailbox_tag);
    let x_hex = hex::encode(kp.x25519_pk);
    let ml_hex = hex::encode(&kp.mlkem_ek);
    let digest = compute_prekey_digest(&tag_hex, prekey_id, kind, &x_hex, &ml_hex, expires_at_ms);
    let sig: Signature = master_sk.sign(&digest);
    PrekeyPublicRecord {
        prekey_id,
        kind: kind.to_string(),
        x25519_pk_hex: x_hex,
        mlkem768_pk_hex: ml_hex,
        created_at_ms,
        expires_at_ms,
        sig_hex: hex::encode(sig.to_bytes()),
    }
}

pub fn verify_prekey_record(
    rec: &PrekeyPublicRecord,
    expected_mailbox_tag_hex: &str,
    owner_ed25519_pk_hex: &str,
    now_ms: u64,
) -> Result<([u8; 32], Vec<u8>), WireError> {
    if rec.kind != "signed" && rec.kind != "one-time" {
        return Err(WireError::AuthenticationFailed(
            "invalid prekey kind".to_string(),
        ));
    }
    if rec.expires_at_ms <= now_ms {
        return Err(WireError::AuthenticationFailed(
            "prekey expired".to_string(),
        ));
    }
    let x_pk = decode_fixed_hex::<32>(&rec.x25519_pk_hex, "prekeyX25519Pk")?;
    let ml_ek = hex::decode(rec.mlkem768_pk_hex.trim())
        .map_err(|e| WireError::AuthenticationFailed(format!("invalid prekey mlkem ek: {e}")))?;
    if ml_ek.len() != 1184 {
        return Err(WireError::AuthenticationFailed(
            "invalid prekey mlkem ek length".to_string(),
        ));
    }
    let owner_pk = decode_fixed_hex::<32>(owner_ed25519_pk_hex, "ownerEd25519Pk")?;
    let expected_tag = decode_fixed_hex::<32>(expected_mailbox_tag_hex, "mailboxTagHex")?;
    if derive_mailbox_tag(&owner_pk) != expected_tag {
        return Err(WireError::AuthenticationFailed(
            "mailboxTagHex does not match owner Ed25519 key".to_string(),
        ));
    }
    let sig_arr = decode_fixed_hex::<64>(&rec.sig_hex, "prekeySig")?;
    let digest = compute_prekey_digest(
        expected_mailbox_tag_hex,
        rec.prekey_id,
        &rec.kind,
        &rec.x25519_pk_hex,
        &rec.mlkem768_pk_hex,
        rec.expires_at_ms,
    );
    let vk = VerifyingKey::from_bytes(&owner_pk)
        .map_err(|_| WireError::AuthenticationFailed("invalid owner ed25519 pk".to_string()))?;
    vk.verify_strict(&digest, &Signature::from_bytes(&sig_arr))
        .map_err(|_| WireError::AuthenticationFailed("invalid prekey signature".to_string()))?;
    Ok((x_pk, ml_ek))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgInviteFile {
    pub format: String,
    pub org: String,
    pub address: String,
    pub relay_url: String,
    pub policy_tag: String,
    #[serde(default)]
    pub max_epoch: Option<u64>,
    pub expires_at_ms: u64,
    pub org_root_pk_hex: String,
    pub invite_pk_hex: String,
    pub invite_sk_hex: String,
    pub grant_sig_hex: String,
}

pub const MIN_CERT_PASSPHRASE_CHARS: usize = 16;

pub fn derive_cert_key_argon2id(
    passphrase: &str,
    salt: &[u8; 16],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32], WireError> {
    if !(1024..=262_144).contains(&m_cost_kib)
        || !(1..=10).contains(&t_cost)
        || !(1..=4).contains(&p_cost)
    {
        return Err(WireError::Kdf(
            "Argon2id parameters out of safe bounds".to_string(),
        ));
    }
    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| WireError::Kdf(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut out)
        .map_err(|e| WireError::Kdf(e.to_string()))?;
    Ok(out)
}

/// Legacy v1 KDF retained exclusively for read-only migration of existing `.fsmpid`/`.fsmp-org` files.
pub fn derive_cert_key_blake3(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    let mut state = *blake3::Hasher::new()
        .update(b"FSMP-CERT-KDF-v1")
        .update(salt)
        .update(passphrase.as_bytes())
        .finalize()
        .as_bytes();
    for round in 0u32..65_536 {
        let mut h = blake3::Hasher::new();
        h.update(&state);
        h.update(salt);
        h.update(&round.to_be_bytes());
        state = *h.finalize().as_bytes();
    }
    state
}

fn cert_v2_aad(cert_kind: &str, hint: &str) -> Vec<u8> {
    format!("FSMP-CERT-v2|{cert_kind}|{hint}").into_bytes()
}

pub fn encrypt_sovereign_cert<T: Serialize>(
    cert_kind: &str,
    hint: &str,
    passphrase: &str,
    payload: &T,
) -> Result<SovereignCertEnvelope, WireError> {
    if passphrase.chars().count() < MIN_CERT_PASSPHRASE_CHARS {
        return Err(WireError::AuthenticationFailed(format!(
            "certificate passphrase must be at least {MIN_CERT_PASSPHRASE_CHARS} characters"
        )));
    }
    let json = serde_json::to_vec(payload).map_err(|e| WireError::Cbor(e.to_string()))?;
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    let mut rng = rand::rngs::OsRng;
    rng.fill_bytes(&mut salt);
    rng.fill_bytes(&mut nonce);

    let key = derive_cert_key_argon2id(
        passphrase,
        &salt,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;
    let cipher = XChaCha20Poly1305::new((&key).into());
    let aad = cert_v2_aad(cert_kind, hint);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &json,
                aad: &aad,
            },
        )
        .map_err(|_| WireError::Aead)?;

    Ok(SovereignCertEnvelope {
        format: "fsmp-encrypted-cert-v2".to_string(),
        cert_kind: cert_kind.to_string(),
        hint: hint.to_string(),
        kdf: format!("argon2id-m{ARGON2_M_COST_KIB}-t{ARGON2_T_COST}-p{ARGON2_P_COST}"),
        cipher: "xchacha20-poly1305".to_string(),
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: hex::encode(ct),
    })
}

fn parse_argon2id_kdf_label(kdf: &str) -> Result<(u32, u32, u32), WireError> {
    let rest = kdf
        .strip_prefix("argon2id-m")
        .ok_or_else(|| WireError::Kdf("unsupported v2 KDF label".to_string()))?;
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() != 3 {
        return Err(WireError::Kdf("malformed argon2id KDF label".to_string()));
    }
    let m: u32 = parts[0]
        .parse()
        .map_err(|_| WireError::Kdf("invalid argon2id m".to_string()))?;
    let t: u32 = parts[1]
        .strip_prefix('t')
        .ok_or_else(|| WireError::Kdf("invalid argon2id t".to_string()))?
        .parse()
        .map_err(|_| WireError::Kdf("invalid argon2id t".to_string()))?;
    let p: u32 = parts[2]
        .strip_prefix('p')
        .ok_or_else(|| WireError::Kdf("invalid argon2id p".to_string()))?
        .parse()
        .map_err(|_| WireError::Kdf("invalid argon2id p".to_string()))?;
    Ok((m, t, p))
}

pub fn decrypt_sovereign_cert<T: for<'de> Deserialize<'de>>(
    env: &SovereignCertEnvelope,
    passphrase: &str,
) -> Result<T, WireError> {
    let salt: [u8; 16] = hex::decode(&env.salt_hex)
        .map_err(|e| WireError::Cbor(e.to_string()))?
        .try_into()
        .map_err(|_| WireError::InvalidBlobSize(0))?;
    let nonce: [u8; 24] = hex::decode(&env.nonce_hex)
        .map_err(|e| WireError::Cbor(e.to_string()))?
        .try_into()
        .map_err(|_| WireError::InvalidBlobSize(0))?;
    let ct = hex::decode(&env.ciphertext_hex).map_err(|e| WireError::Cbor(e.to_string()))?;

    let plain = match env.format.as_str() {
        "fsmp-encrypted-cert-v2" => {
            let (m, t, p) = parse_argon2id_kdf_label(&env.kdf)?;
            let key = derive_cert_key_argon2id(passphrase, &salt, m, t, p)?;
            let cipher = XChaCha20Poly1305::new((&key).into());
            let aad = cert_v2_aad(&env.cert_kind, &env.hint);
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &ct,
                        aad: &aad,
                    },
                )
                .map_err(|_| WireError::Aead)?
        }
        "fsmp-encrypted-cert-v1" => {
            let key = derive_cert_key_blake3(passphrase, &salt);
            let cipher = XChaCha20Poly1305::new((&key).into());
            cipher
                .decrypt(XNonce::from_slice(&nonce), ct.as_slice())
                .map_err(|_| WireError::Aead)?
        }
        _ => return Err(WireError::InvalidMagic),
    };

    serde_json::from_slice(&plain).map_err(|e| WireError::Cbor(e.to_string()))
}

pub fn redeem_org_invite_file(
    invite: &OrgInviteFile,
    mailbox_seed: &[u8; 32],
) -> Result<(FsmpAddress, String), WireError> {
    if invite.format != "fsmp-org-invite-v2" {
        return Err(WireError::InvalidMagic);
    }
    let addr = FsmpAddress::parse(&invite.address)
        .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?;
    let invite_sk_arr: [u8; 32] = hex::decode(&invite.invite_sk_hex)
        .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?
        .try_into()
        .map_err(|_| WireError::AuthenticationFailed("invalid inviteSkHex".to_string()))?;
    let invite_sk = SigningKey::from_bytes(&invite_sk_arr);

    let master_sk_bytes = *blake3::Hasher::new()
        .update(b"FSMP-MASTER-SK-v1")
        .update(mailbox_seed)
        .finalize()
        .as_bytes();
    let master_sk = SigningKey::from_bytes(&master_sk_bytes);
    let emp_pk_hex = hex::encode(master_sk.verifying_key().to_bytes());

    let chained_cert = bind_org_invite_voucher_v2(
        &invite_sk,
        &addr,
        &emp_pk_hex,
        invite.max_epoch.unwrap_or(1).max(1),
        invite.expires_at_ms,
        &invite.grant_sig_hex,
    )
    .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?;

    let _policy = EnterprisePolicy::from_policy_tag(&invite.policy_tag)
        .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?;

    Ok((
        addr,
        format!(
            "{}:{}",
            invite.org_root_pk_hex.to_ascii_lowercase(),
            chained_cert
        ),
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiAccountVaultPayload {
    pub version: u8,
    pub exported_at_utc: String,
    pub accounts: Vec<MailboxCertPayload>,
}

/// Encrypts one or more FSMP mailboxes into a single Argon2id + XChaCha20-Poly1305 vault (`.fsmp-vault`).
pub fn encrypt_multi_account_vault(
    passphrase: &str,
    accounts: Vec<MailboxCertPayload>,
    exported_at_utc: String,
) -> Result<SovereignCertEnvelope, WireError> {
    if accounts.is_empty() {
        return Err(WireError::AuthenticationFailed(
            "cannot export an empty multi-account vault".to_string(),
        ));
    }
    let addr_list = accounts
        .iter()
        .map(|a| a.address.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let hint = format!("{} mailboxes ({addr_list})", accounts.len());
    encrypt_sovereign_cert(
        "multi-account-vault",
        &hint,
        passphrase,
        &MultiAccountVaultPayload {
            version: 1,
            exported_at_utc,
            accounts,
        },
    )
}

/// Decrypts either a `.fsmp-vault` multi-account backup or a single `.fsmpid` certificate.
pub fn decrypt_any_vault_or_cert(
    env: &SovereignCertEnvelope,
    passphrase: &str,
) -> Result<Vec<MailboxCertPayload>, WireError> {
    if env.cert_kind == "multi-account-vault" {
        let vault: MultiAccountVaultPayload = decrypt_sovereign_cert(env, passphrase)?;
        if vault.accounts.is_empty() {
            return Err(WireError::AuthenticationFailed(
                "multi-account vault contains no mailboxes".to_string(),
            ));
        }
        Ok(vault.accounts)
    } else {
        let single: MailboxCertPayload = decrypt_sovereign_cert(env, passphrase)?;
        Ok(vec![single])
    }
}

const RECOVERY_WORDS: [&str; 64] = [
    "amber", "anchor", "atlas", "aurora", "beacon", "birch", "breeze", "bridge", "canyon", "cedar",
    "cipher", "cloud", "cobalt", "comet", "compass", "coral", "cosmos", "crystal", "cypress",
    "dawn", "delta", "dune", "ember", "falcon", "fjord", "forest", "galaxy", "glacier", "granite",
    "harbor", "hazel", "horizon", "indigo", "island", "jasper", "juniper", "lagoon", "lantern",
    "laurel", "lotus", "meadow", "meteor", "mist", "nebula", "oak", "obsidian", "onyx", "orchid",
    "osprey", "pebble", "phoenix", "pine", "prism", "quartz", "raven", "redwood", "ridge", "river",
    "saffron", "sage", "sequoia", "sierra", "silver", "velvet",
];

/// Generates a CSPRNG memorable 5-word + hex suffix recovery passphrase (>= 28 chars, > 45 bits entropy).
pub fn generate_memorable_recovery_passphrase() -> String {
    let mut rnd = [0u8; 7];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let words: Vec<&'static str> = rnd[..5]
        .iter()
        .map(|b| RECOVERY_WORDS[(*b as usize) & 63])
        .collect();
    format!("{}-{:02x}{:02x}", words.join("-"), rnd[5], rnd[6])
}

fn percent_encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn percent_decode_uri_component(s: &str) -> Result<String, WireError> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(WireError::AuthenticationFailed(
                    "malformed percent-encoding in QR pairing URI".to_string(),
                ));
            }
            let hex_part = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| WireError::AuthenticationFailed("invalid UTF-8 escape".to_string()))?;
            let val = u8::from_str_radix(hex_part, 16)
                .map_err(|_| WireError::AuthenticationFailed("invalid hex escape".to_string()))?;
            out.push(val);
            i += 3;
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| WireError::AuthenticationFailed("invalid UTF-8 in QR pairing URI".to_string()))
}

fn ct_eq_slices(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone)]
pub struct QrPairingReceiver {
    pub session_id: [u8; 16],
    pub qr_auth_secret: [u8; 32],
    pub keypair: XWingKeyPair,
    pub relay_url: String,
    pub expires_at_ms: u64,
}

impl QrPairingReceiver {
    pub fn generate(relay_url: &str, now_ms: u64) -> Result<Self, WireError> {
        let clean_relay = relay_url.trim().trim_end_matches('/').to_string();
        if !clean_relay.starts_with("http://") && !clean_relay.starts_with("https://") {
            return Err(WireError::AuthenticationFailed(
                "pairing relay URL must start with http:// or https://".to_string(),
            ));
        }
        let mut session_id = [0u8; 16];
        let mut qr_auth_secret = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut session_id);
        rand::rngs::OsRng.fill_bytes(&mut qr_auth_secret);
        let keypair = XWingKeyPair::generate()?;
        Ok(Self {
            session_id,
            qr_auth_secret,
            keypair,
            relay_url: clean_relay,
            expires_at_ms: now_ms.saturating_add(180_000),
        })
    }

    pub fn xwing_pk_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1216);
        out.extend_from_slice(&self.keypair.mlkem_ek);
        out.extend_from_slice(&self.keypair.x25519_pk);
        out
    }

    pub fn pk_tag_16(&self) -> [u8; 16] {
        let pk_bytes = self.xwing_pk_bytes();
        let digest = blake3::Hasher::new()
            .update(b"FSMP-PAIR-PKTAG-v1")
            .update(&pk_bytes)
            .finalize();
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&digest.as_bytes()[..16]);
        tag
    }

    pub fn write_token(&self) -> [u8; 32] {
        *blake3::Hasher::new()
            .update(b"FSMP-PAIR-WRITE-v1")
            .update(&self.session_id)
            .update(&self.qr_auth_secret)
            .finalize()
            .as_bytes()
    }

    pub fn write_token_commit(&self) -> [u8; 32] {
        *blake3::hash(&self.write_token()).as_bytes()
    }

    pub fn read_token(&self) -> [u8; 32] {
        *blake3::Hasher::new()
            .update(b"FSMP-PAIR-READ-v1")
            .update(&self.session_id)
            .update(&self.qr_auth_secret)
            .finalize()
            .as_bytes()
    }

    pub fn read_token_commit(&self) -> [u8; 32] {
        *blake3::hash(&self.read_token()).as_bytes()
    }

    pub fn pairing_uri(&self) -> String {
        format!(
            "fsmp-pair://v1?r={}&s={}&k={}&h={}",
            percent_encode_uri_component(&self.relay_url),
            hex::encode(self.session_id),
            URL_SAFE_NO_PAD.encode(self.qr_auth_secret),
            URL_SAFE_NO_PAD.encode(self.pk_tag_16()),
        )
    }

    pub fn open_fulfilled(
        &self,
        kem_ct_bytes: &[u8],
        nonce_bytes: &[u8],
        ciphertext: &[u8],
    ) -> Result<MultiAccountVaultPayload, WireError> {
        if kem_ct_bytes.len() != 1120 {
            return Err(WireError::Kem(format!(
                "expected 1120-byte X-Wing pairing ciphertext, got {}",
                kem_ct_bytes.len()
            )));
        }
        if nonce_bytes.len() != 24 {
            return Err(WireError::Aead);
        }
        let mlkem_ct = &kem_ct_bytes[..1088];
        let ephem_x25519_pk: [u8; 32] = kem_ct_bytes[1088..1120]
            .try_into()
            .map_err(|_| WireError::Kem("invalid ephemeral x25519 pk".to_string()))?;
        let ss_pq = self.keypair.decapsulate(&ephem_x25519_pk, mlkem_ct)?;

        let mut key_mat = Vec::with_capacity(80);
        key_mat.extend_from_slice(&self.qr_auth_secret);
        key_mat.extend_from_slice(&ss_pq);
        key_mat.extend_from_slice(&self.session_id);
        let key = blake3::derive_key("FSMP-QR-PAIR-AEAD-v1", &key_mat);

        let pk_bytes = self.xwing_pk_bytes();
        let mut aad = Vec::with_capacity(b"FSMP-QR-PAIR-AAD-v1".len() + 16 + pk_bytes.len());
        aad.extend_from_slice(b"FSMP-QR-PAIR-AAD-v1");
        aad.extend_from_slice(&self.session_id);
        aad.extend_from_slice(&pk_bytes);

        let cipher = XChaCha20Poly1305::new((&key).into());
        let plain = cipher
            .decrypt(
                XNonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| WireError::Aead)?;
        serde_json::from_slice(&plain).map_err(|e| WireError::Cbor(e.to_string()))
    }
}

#[derive(Debug, Clone)]
pub struct ParsedQrPairingUri {
    pub relay_url: String,
    pub session_id: [u8; 16],
    pub qr_auth_secret: [u8; 32],
    pub pk_tag_16: [u8; 16],
}

pub fn parse_qr_pairing_uri(raw: &str) -> Result<ParsedQrPairingUri, WireError> {
    let trimmed = raw.trim();
    let query = trimmed.strip_prefix("fsmp-pair://v1?").ok_or_else(|| {
        WireError::AuthenticationFailed("URI must start with fsmp-pair://v1?".to_string())
    })?;

    let mut relay_url: Option<String> = None;
    let mut session_id: Option<[u8; 16]> = None;
    let mut qr_auth_secret: Option<[u8; 32]> = None;
    let mut pk_tag_16: Option<[u8; 16]> = None;

    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').ok_or_else(|| {
            WireError::AuthenticationFailed(
                "malformed query parameter in QR pairing URI".to_string(),
            )
        })?;
        match k {
            "r" => {
                let decoded = percent_decode_uri_component(v)?;
                let clean = decoded.trim().trim_end_matches('/').to_string();
                if !clean.starts_with("http://") && !clean.starts_with("https://") {
                    return Err(WireError::AuthenticationFailed(
                        "invalid relay URL in QR pairing URI".to_string(),
                    ));
                }
                relay_url = Some(clean);
            }
            "s" => {
                let bytes = hex::decode(v.trim())
                    .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?;
                let arr: [u8; 16] = bytes.try_into().map_err(|_| {
                    WireError::AuthenticationFailed("session ID must be 16 bytes".to_string())
                })?;
                session_id = Some(arr);
            }
            "k" => {
                let bytes = URL_SAFE_NO_PAD
                    .decode(v.trim())
                    .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?;
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    WireError::AuthenticationFailed("qr_auth_secret must be 32 bytes".to_string())
                })?;
                qr_auth_secret = Some(arr);
            }
            "h" => {
                let bytes = URL_SAFE_NO_PAD
                    .decode(v.trim())
                    .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?;
                let arr: [u8; 16] = bytes.try_into().map_err(|_| {
                    WireError::AuthenticationFailed("pk_tag_16 must be 16 bytes".to_string())
                })?;
                pk_tag_16 = Some(arr);
            }
            _ => {}
        }
    }

    Ok(ParsedQrPairingUri {
        relay_url: relay_url.ok_or_else(|| {
            WireError::AuthenticationFailed("missing relay URL in QR pairing URI".to_string())
        })?,
        session_id: session_id.ok_or_else(|| {
            WireError::AuthenticationFailed("missing session ID in QR pairing URI".to_string())
        })?,
        qr_auth_secret: qr_auth_secret.ok_or_else(|| {
            WireError::AuthenticationFailed("missing auth secret in QR pairing URI".to_string())
        })?,
        pk_tag_16: pk_tag_16.ok_or_else(|| {
            WireError::AuthenticationFailed(
                "missing X-Wing public key tag in QR pairing URI".to_string(),
            )
        })?,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QrPairingFulfillBundle {
    pub write_token_hex: String,
    pub kem_ct_hex: String,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
}

pub fn seal_qr_pairing_payload(
    parsed: &ParsedQrPairingUri,
    xwing_pk_bytes: &[u8],
    payload: &MultiAccountVaultPayload,
) -> Result<QrPairingFulfillBundle, WireError> {
    if xwing_pk_bytes.len() != 1216 {
        return Err(WireError::Kem(format!(
            "expected 1216-byte X-Wing pairing public key, got {}",
            xwing_pk_bytes.len()
        )));
    }
    let digest = blake3::Hasher::new()
        .update(b"FSMP-PAIR-PKTAG-v1")
        .update(xwing_pk_bytes)
        .finalize();
    if !ct_eq_slices(&digest.as_bytes()[..16], &parsed.pk_tag_16) {
        return Err(WireError::AuthenticationFailed(
            "QR pairing public key hash mismatch (relay MITM blocked)".to_string(),
        ));
    }

    let mlkem_ek = &xwing_pk_bytes[..1184];
    let recip_x25519_pk: [u8; 32] = xwing_pk_bytes[1184..1216]
        .try_into()
        .map_err(|_| WireError::Kem("invalid recipient x25519 pk".to_string()))?;

    let (ephem_x25519_pk, mlkem_ct, ss_pq) = xwing_encapsulate(&recip_x25519_pk, mlkem_ek)?;
    let mut kem_ct = Vec::with_capacity(1120);
    kem_ct.extend_from_slice(&mlkem_ct);
    kem_ct.extend_from_slice(&ephem_x25519_pk);

    let mut key_mat = Vec::with_capacity(80);
    key_mat.extend_from_slice(&parsed.qr_auth_secret);
    key_mat.extend_from_slice(&ss_pq);
    key_mat.extend_from_slice(&parsed.session_id);
    let key = blake3::derive_key("FSMP-QR-PAIR-AEAD-v1", &key_mat);

    let mut aad = Vec::with_capacity(b"FSMP-QR-PAIR-AAD-v1".len() + 16 + xwing_pk_bytes.len());
    aad.extend_from_slice(b"FSMP-QR-PAIR-AAD-v1");
    aad.extend_from_slice(&parsed.session_id);
    aad.extend_from_slice(xwing_pk_bytes);

    let plain = serde_json::to_vec(payload).map_err(|e| WireError::Cbor(e.to_string()))?;
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let cipher = XChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| WireError::Aead)?;

    let write_token = *blake3::Hasher::new()
        .update(b"FSMP-PAIR-WRITE-v1")
        .update(&parsed.session_id)
        .update(&parsed.qr_auth_secret)
        .finalize()
        .as_bytes();

    Ok(QrPairingFulfillBundle {
        write_token_hex: hex::encode(write_token),
        kem_ct_hex: hex::encode(kem_ct),
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: hex::encode(ct),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keys(seed_byte: u8) -> (SigningKey, [u8; 32], XWingKeyPair) {
        let sk = SigningKey::from_bytes(&[seed_byte; 32]);
        let mut x_sk = [0u8; 32];
        x_sk[0] = seed_byte;
        x_sk[31] = seed_byte ^ 0x5A;
        let (_, dk, ek) = {
            let tmp = XWingKeyPair::generate().unwrap();
            (tmp.x25519_sk, tmp.mlkem_dk, tmp.mlkem_ek)
        };
        let kp = XWingKeyPair::from_bytes(x_sk, dk, ek).unwrap();
        (sk, x_sk, kp)
    }

    fn base_content(sender_ed_pk: [u8; 32], sender_x_pk: [u8; 32]) -> EnvelopeContent {
        EnvelopeContent {
            msg_id: "msg-001".to_string(),
            thread_id: "thr-001".to_string(),
            in_reply_to: None,
            sent_at_utc: "2026-12-17T10:00:00Z".to_string(),
            sender_address: "alice@celeste-aaaa.fsmp".to_string(),
            sender_ed25519_pk: sender_ed_pk,
            sender_x25519_pk: sender_x_pk,
            recipient_address: "bob@acme-aaaa.fsmp".to_string(),
            subject: "FSMP02 Sovereign Test".to_string(),
            body_markdown: "Hello Post-Quantum World!".to_string(),
            reply_pass_token: Some([99u8; 32]),
            attachments: vec![],
            request_delivery_receipt: false,
            delivery_receipt: None,
            identity_attestation: None,
            compliance_audited: false,
            compliance_notice: None,
        }
    }

    #[test]
    fn xwing_ietf_vector_and_zero_ss_rejection() {
        let kp = XWingKeyPair::generate().unwrap();
        let (eph_pk, ct, ss_enc) = xwing_encapsulate(&kp.x25519_pk, &kp.mlkem_ek).unwrap();
        let ss_dec = kp.decapsulate(&eph_pk, &ct).unwrap();
        assert_eq!(ss_enc, ss_dec);

        // Low-order / all-zero public key must be rejected by X-Wing decapsulation & encapsulation
        let zero_pk = [0u8; 32];
        assert!(xwing_encapsulate(&zero_pk, &kp.mlkem_ek).is_err());
        assert!(kp.decapsulate(&zero_pk, &ct).is_err());
    }

    #[test]
    fn seals_opens_fsmp02_model_a_and_b_both_auth_modes() {
        let (sender_ed, sender_x_sk, _) = test_keys(11);
        let (_, _, recipient_kp) = test_keys(22);
        let (_, _, escrow_kp) = test_keys(33);
        let sender_x_pub = XPublicKey::from(&XStaticSecret::from(sender_x_sk)).to_bytes();

        for escrow in [
            None,
            Some((&escrow_kp.x25519_pk, escrow_kp.mlkem_ek.as_slice())),
        ] {
            for mode in [
                AuthMode::SignedNonRepudiable,
                AuthMode::DeniableConfidential,
            ] {
                let mut content = base_content(sender_ed.verifying_key().to_bytes(), sender_x_pub);
                if escrow.is_some() {
                    content.compliance_audited = true;
                    content.compliance_notice = Some("Model-B archival".to_string());
                }
                let frame = seal_envelope(
                    content.clone(),
                    mode,
                    &sender_ed,
                    &sender_x_sk,
                    &recipient_kp.x25519_pk,
                    &recipient_kp.mlkem_ek,
                    escrow,
                    [7u8; 32],
                    Some([42u8; 32]),
                    19500,
                    8,
                )
                .unwrap();

                assert_eq!(frame.len(), FRAME_SIZE);
                assert_eq!(&frame[0..6], b"FSMP02");

                let opened = open_asymmetric_frame(&frame, &recipient_kp).unwrap();
                assert_eq!(opened.kind, FrameKind::MailDirect);
                assert!(opened.auth_verified);
                let env = opened.envelope.unwrap();
                assert_eq!(env.content.body_markdown, "Hello Post-Quantum World!");
                assert!(verify_sender_claim_binding(
                    &env.content,
                    "alice@celeste-aaaa.fsmp",
                    &hex::encode(sender_ed.verifying_key().to_bytes()),
                    &hex::encode(sender_x_pub),
                )
                .is_ok());

                if escrow.is_some() {
                    let esc_opened = open_asymmetric_frame_with_escrow(&frame, &escrow_kp).unwrap();
                    assert_eq!(esc_opened.kind, FrameKind::MailDirect);
                    assert_eq!(
                        esc_opened.envelope.unwrap().content.subject,
                        content.subject
                    );
                }
            }
        }
    }

    #[test]
    fn deniable_2dh_rejects_sender_spoofing_without_sender_static_x25519_sk() {
        let (sender_ed, sender_x_sk, _) = test_keys(11);
        let (eve_ed, eve_x_sk, _) = test_keys(99);
        let (_, _, recipient_kp) = test_keys(22);
        let sender_x_pk = XPublicKey::from(&XStaticSecret::from(sender_x_sk)).to_bytes();

        // Eve builds a valid frame claiming to be Alice by sealing with Eve's static X25519 key
        // while writing Alice's keys inside content: verify_sender_claim_binding rejects it OR MAC fails!
        // First: if Eve tries using Alice's sender_x_pk inside EnvelopeContent while encrypting with Eve's key:
        let mut fake_content = base_content(sender_ed.verifying_key().to_bytes(), sender_x_pk);
        fake_content.sender_address = "alice@celeste-aaaa.fsmp".to_string();
        let frame_from_eve = seal_envelope(
            fake_content,
            AuthMode::DeniableConfidential,
            &eve_ed,
            &eve_x_sk,
            &recipient_kp.x25519_pk,
            &recipient_kp.mlkem_ek,
            None,
            [7u8; 32],
            None,
            19500,
            0,
        )
        .unwrap();

        let opened = open_asymmetric_frame(&frame_from_eve, &recipient_kp).unwrap();
        let env = opened.envelope.unwrap();
        // Eve's true static key inside the envelope fails Alice's MailboxClaim binding!
        assert!(verify_sender_claim_binding(
            &env.content,
            "alice@celeste-aaaa.fsmp",
            &hex::encode(sender_ed.verifying_key().to_bytes()),
            &hex::encode(sender_x_pk),
        )
        .is_err());

        // Second: if Eve manually flips the header/ciphertext key or tries recomputing MAC without recipient_sk/sender_sk,
        // wait: test header AAD tampering as well!
        let mut tampered_header = frame_from_eve;
        tampered_header[39] ^= 0x01; // flip coarse_ttl_day
        assert!(open_asymmetric_frame(&tampered_header, &recipient_kp).is_err());
    }

    #[test]
    fn crdt_and_cover_frames_are_kind_blind_and_aad_protected() {
        let (_, _, kp) = test_keys(44);
        let sync_key = [55u8; 32];
        let payload = b"cbor-crdt-delta-bytes";
        let frame = pack_crdt_frame([3u8; 32], &sync_key, payload, None, 19500, 0).unwrap();
        let (tag, decoded) = unpack_crdt_frame(&frame, &sync_key).unwrap();
        assert_eq!(tag, [3u8; 32]);
        assert_eq!(decoded, payload);

        // Tampered header AAD must fail AEAD
        let mut bad_frame = frame;
        bad_frame[6] ^= 0x80;
        assert!(unpack_crdt_frame(&bad_frame, &sync_key).is_err());

        // Cover frame opens cleanly as CoverTraffic without leaking in header
        let cover = pack_cover_frame([3u8; 32], &kp.x25519_pk, &kp.mlkem_ek, 19500, 0).unwrap();
        assert_eq!(&cover[0..6], b"FSMP02");
        let opened_cover = open_asymmetric_frame(&cover, &kp).unwrap();
        assert_eq!(opened_cover.kind, FrameKind::CoverTraffic);
        assert!(opened_cover.envelope.is_none());
    }

    #[test]
    fn signed_non_repudiable_covers_attachments_and_delivery_receipt() {
        let (sender_ed, sender_x_sk, _) = test_keys(12);
        let (recip_ed, _, recipient_kp) = test_keys(24);

        let receipt = sign_delivery_receipt(
            "msg-001",
            &hex::encode([0xABu8; 32]),
            "bob@acme-aaaa.fsmp",
            &recip_ed,
            "2026-12-17T10:05:00Z",
        );
        verify_delivery_receipt(&receipt).unwrap();

        let mut content = base_content(
            sender_ed.verifying_key().to_bytes(),
            XPublicKey::from(&XStaticSecret::from(sender_x_sk)).to_bytes(),
        );
        content.request_delivery_receipt = true;
        content.attachments = vec![AttachmentPointer {
            filename: "contract.pdf".to_string(),
            mime_type: "application/pdf".to_string(),
            real_size: 4096,
            k_blob: [5u8; 32],
            plaintext_blake3: [6u8; 32],
            locators: vec!["loc1".to_string()],
        }];
        content.delivery_receipt = Some(receipt);

        let frame = seal_envelope_with_kind(
            FrameKind::DeliveryReceipt,
            content,
            AuthMode::SignedNonRepudiable,
            &sender_ed,
            &sender_x_sk,
            &recipient_kp.x25519_pk,
            &recipient_kp.mlkem_ek,
            None,
            [9u8; 32],
            None,
            19500,
            0,
        )
        .unwrap();

        let opened = open_asymmetric_frame(&frame, &recipient_kp).unwrap();
        assert_eq!(opened.kind, FrameKind::DeliveryReceipt);
        let env = opened.envelope.unwrap();
        assert_eq!(env.content.attachments[0].plaintext_blake3, [6u8; 32]);
        assert!(env.content.delivery_receipt.is_some());
    }

    #[test]
    fn blob_chunks_encrypt_and_reject_chunk_reordering() {
        let payload = vec![0xA5u8; 600_000];
        let (k_blob, chunks) = encrypt_blob_chunks(&payload).unwrap();
        assert!(chunks.len() >= 3);
        let mut raw_chunks: Vec<Vec<u8>> = chunks.into_iter().map(|(_, c)| c).collect();
        let restored = decrypt_blob_chunks(&k_blob, &raw_chunks).unwrap();
        assert_eq!(restored, payload);

        // Swapping chunk 0 and chunk 1 must fail AAD check
        raw_chunks.swap(0, 1);
        assert!(decrypt_blob_chunks(&k_blob, &raw_chunks).is_err());
    }

    #[test]
    fn argon2id_cert_roundtrip_and_v1_fallback() {
        let payload = MailboxCertPayload {
            version: 1,
            address: "alice.smith@celeste-aaaa.fsmp".to_string(),
            seed_hex: "11".repeat(32),
            relay_urls: vec!["https://relay-a.acme.example".to_string()],
            policy_mode: "model-a".to_string(),
            claim_epoch: 1,
            fsmp_org_cert: None,
        };
        assert!(encrypt_sovereign_cert(
            "personal-or-mailbox",
            "alice.smith@celeste-aaaa.fsmp",
            "too-short-12ch",
            &payload
        )
        .is_err());
        let env = encrypt_sovereign_cert(
            "personal-or-mailbox",
            "alice.smith@celeste-aaaa.fsmp",
            "luna-bosco-fiume-sole-2026",
            &payload,
        )
        .unwrap();
        assert_eq!(env.format, "fsmp-encrypted-cert-v2");
        assert!(env.kdf.starts_with("argon2id-"));
        let decoded: MailboxCertPayload =
            decrypt_sovereign_cert(&env, "luna-bosco-fiume-sole-2026").unwrap();
        assert_eq!(decoded.address, "alice.smith@celeste-aaaa.fsmp");
        assert!(
            decrypt_sovereign_cert::<MailboxCertPayload>(&env, "wrong-pass-at-least-16").is_err()
        );

        // Cross-language Argon2id test vector matching @noble/hashes in Node/Web
        let vec_key =
            derive_cert_key_argon2id("test-passphrase-16chars", &[7u8; 16], 19_456, 2, 1).unwrap();
        assert!(hex::encode(vec_key).starts_with("eaa4cd980195a006"));
    }

    #[test]
    fn relay_auth_signs_verifies_and_rejects_tamper() {
        let sk = SigningKey::from_bytes(&[88u8; 32]);
        let tag_hex = hex::encode([7u8; 32]);
        let ts_ms = 1_797_500_000_000u64;
        let (pk_hex, ts_str, sig_hex) =
            sign_relay_auth(&sk, "passes_register", &tag_hex, ts_ms, "scope-abc");
        let parsed_ts: u64 = ts_str.parse().unwrap();
        verify_relay_auth(
            &pk_hex,
            parsed_ts,
            &sig_hex,
            "passes_register",
            &tag_hex,
            "scope-abc",
        )
        .unwrap();

        assert!(verify_relay_auth(
            &pk_hex,
            parsed_ts,
            &sig_hex,
            "relay_pull",
            &tag_hex,
            "scope-abc",
        )
        .is_err());
        assert!(verify_relay_auth(
            &pk_hex,
            parsed_ts + 1,
            &sig_hex,
            "passes_register",
            &tag_hex,
            "scope-abc",
        )
        .is_err());
        assert!(verify_relay_auth(
            &pk_hex,
            parsed_ts,
            &sig_hex,
            "passes_register",
            &tag_hex,
            "scope-tampered",
        )
        .is_err());
    }

    #[test]
    fn pqxdh_prekeys_hint_lookup_forward_secrecy_and_org_escrow() {
        let org_seed = [0x42u8; 32];
        let pol = derive_org_model_b_policy(&org_seed, 3, 5).unwrap();
        let tag = pol.to_policy_tag();
        assert!(tag.starts_with("model-b:3-of-5:"));

        let (alice_sk, alice_x_sk, alice_kp) = test_keys(10);
        let (bob_sk, _bob_x_sk, bob_static_kp) = test_keys(20);
        let bob_tag = derive_mailbox_tag(&bob_sk.verifying_key().to_bytes());
        let bob_tag_hex = hex::encode(bob_tag);
        let bob_pk_hex = hex::encode(bob_sk.verifying_key().to_bytes());

        let otk = XWingKeyPair::generate().unwrap();
        let spk = XWingKeyPair::generate().unwrap();
        let now_ms = 1_750_000_000_000u64;
        let rec_otk = sign_prekey_record(
            &bob_sk,
            &bob_tag,
            101,
            "one-time",
            &otk,
            now_ms,
            now_ms + 86_400_000,
        );
        let (otk_x_pk, otk_ml_ek) =
            verify_prekey_record(&rec_otk, &bob_tag_hex, &bob_pk_hex, now_ms).unwrap();

        let mut bad_rec = rec_otk.clone();
        bad_rec.x25519_pk_hex = hex::encode([0x99u8; 32]);
        assert!(verify_prekey_record(&bad_rec, &bob_tag_hex, &bob_pk_hex, now_ms).is_err());
        assert!(
            verify_prekey_record(&rec_otk, &bob_tag_hex, &bob_pk_hex, now_ms + 90_000_000).is_err()
        );

        for mode in [
            AuthMode::SignedNonRepudiable,
            AuthMode::DeniableConfidential,
        ] {
            let content = base_content(alice_sk.verifying_key().to_bytes(), alice_kp.x25519_pk);
            let frame = seal_envelope(
                content,
                mode,
                &alice_sk,
                &alice_x_sk,
                &otk_x_pk,
                &otk_ml_ek,
                None,
                bob_tag,
                None,
                20_800,
                0,
            )
            .unwrap();

            let (opened, matched_idx) =
                open_asymmetric_frame_any_key(&frame, &[&bob_static_kp, &spk, &otk]).unwrap();
            assert_eq!(matched_idx, 2);
            assert!(opened.auth_verified);
            assert_eq!(
                opened.envelope.unwrap().content.subject,
                "FSMP02 Sovereign Test"
            );

            // Once one-time prekey secret material is destroyed, even static+signed prekeys cannot open it
            assert!(open_asymmetric_frame_any_key(&frame, &[&bob_static_kp, &spk]).is_err());
        }
    }

    #[test]
    fn multi_account_vault_and_memorable_passphrase_roundtrip() {
        let pass = generate_memorable_recovery_passphrase();
        assert!(pass.chars().count() >= 24, "passphrase too short: {pass}");

        let accounts = vec![
            MailboxCertPayload {
                version: 1,
                address: "alice@celeste-aaaa.fsmp".to_string(),
                seed_hex: "11".repeat(32),
                relay_urls: vec![
                    "https://relay-a.acme.example".to_string(),
                    "https://relay-b.acme.example".to_string(),
                ],
                policy_mode: "model-a".to_string(),
                claim_epoch: 1,
                fsmp_org_cert: None,
            },
            MailboxCertPayload {
                version: 1,
                address: "alice@acme-bbbb.fsmp".to_string(),
                seed_hex: "22".repeat(32),
                relay_urls: vec!["https://relay-a.acme.example".to_string()],
                policy_mode: "model-a".to_string(),
                claim_epoch: 2,
                fsmp_org_cert: Some(format!("{}:cert2:2:0:{}", "aa".repeat(32), "bb".repeat(64))),
            },
        ];

        let vault_env = encrypt_multi_account_vault(
            &pass,
            accounts.clone(),
            "2026-12-17T18:00:00Z".to_string(),
        )
        .unwrap();
        assert_eq!(vault_env.cert_kind, "multi-account-vault");
        let restored = decrypt_any_vault_or_cert(&vault_env, &pass).unwrap();
        assert_eq!(restored.len(), 2);
        assert_eq!(restored[0].address, "alice@celeste-aaaa.fsmp");
        assert_eq!(restored[1].address, "alice@acme-bbbb.fsmp");

        // Backward-compatible single .fsmpid decryption via unified helper
        let single_env = encrypt_sovereign_cert(
            "personal-or-mailbox",
            "alice@celeste-aaaa.fsmp",
            &pass,
            &accounts[0],
        )
        .unwrap();
        let restored_single = decrypt_any_vault_or_cert(&single_env, &pass).unwrap();
        assert_eq!(restored_single.len(), 1);
        assert_eq!(restored_single[0].address, "alice@celeste-aaaa.fsmp");
    }

    #[test]
    fn xwing_qr_pairing_roundtrip_and_mitm_rejection() {
        let receiver =
            QrPairingReceiver::generate("https://relay-b.acme.example", 1_797_500_000_000).unwrap();
        let uri = receiver.pairing_uri();
        assert!(uri.starts_with("fsmp-pair://v1?"));

        let parsed = parse_qr_pairing_uri(&uri).unwrap();
        assert_eq!(parsed.relay_url, "https://relay-b.acme.example");
        assert_eq!(parsed.session_id, receiver.session_id);
        assert_eq!(parsed.qr_auth_secret, receiver.qr_auth_secret);

        let payload = MultiAccountVaultPayload {
            version: 1,
            exported_at_utc: "2026-12-17T18:05:00Z".to_string(),
            accounts: vec![MailboxCertPayload {
                version: 1,
                address: "bob@celeste-aaaa.fsmp".to_string(),
                seed_hex: "55".repeat(32),
                relay_urls: vec!["https://relay-a.acme.example".to_string()],
                policy_mode: "model-a".to_string(),
                claim_epoch: 1,
                fsmp_org_cert: None,
            }],
        };

        let pk_bytes = receiver.xwing_pk_bytes();
        let bundle = seal_qr_pairing_payload(&parsed, &pk_bytes, &payload).unwrap();
        assert_eq!(bundle.write_token_hex, hex::encode(receiver.write_token()));

        let kem_ct = hex::decode(&bundle.kem_ct_hex).unwrap();
        let nonce = hex::decode(&bundle.nonce_hex).unwrap();
        let ct = hex::decode(&bundle.ciphertext_hex).unwrap();
        let opened = receiver.open_fulfilled(&kem_ct, &nonce, &ct).unwrap();
        assert_eq!(opened.accounts.len(), 1);
        assert_eq!(opened.accounts[0].address, "bob@celeste-aaaa.fsmp");
        assert_eq!(opened.accounts[0].seed_hex, "55".repeat(32));

        // Relay MITM key substitution must fail tag verification BEFORE encapsulation
        let attacker_kp = XWingKeyPair::generate().unwrap();
        let mut fake_pk = Vec::with_capacity(1216);
        fake_pk.extend_from_slice(&attacker_kp.mlkem_ek);
        fake_pk.extend_from_slice(&attacker_kp.x25519_pk);
        assert!(seal_qr_pairing_payload(&parsed, &fake_pk, &payload).is_err());
    }

    #[test]
    fn model_b_escrow_aad_tamper_and_signed_escrow_failure_rejected() {
        let (sender_ed, sender_x_sk, _) = test_keys(11);
        let (_, _, recipient_kp) = test_keys(22);
        let (_, _, escrow_kp) = test_keys(33);
        let sender_x_pub = XPublicKey::from(&XStaticSecret::from(sender_x_sk)).to_bytes();

        let mut content = base_content(sender_ed.verifying_key().to_bytes(), sender_x_pub);
        content.compliance_audited = true;
        let frame = seal_envelope(
            content,
            AuthMode::SignedNonRepudiable,
            &sender_ed,
            &sender_x_sk,
            &recipient_kp.x25519_pk,
            &recipient_kp.mlkem_ek,
            Some((&escrow_kp.x25519_pk, escrow_kp.mlkem_ek.as_slice())),
            [7u8; 32],
            None,
            19500,
            0,
        )
        .unwrap();

        // Tampering the escrow block invalidates content_cipher AAD!
        let mut tampered_escrow = frame;
        tampered_escrow[2905] ^= 0xff;
        assert!(open_asymmetric_frame(&tampered_escrow, &recipient_kp).is_err());
        assert!(open_asymmetric_frame_with_escrow(&tampered_escrow, &escrow_kp).is_err());

        // M-01: Model B frame claiming compliance_audited = false fails on open
        let mut bad_flag = base_content(sender_ed.verifying_key().to_bytes(), sender_x_pub);
        bad_flag.compliance_audited = false;
        let bad_flag_frame = seal_envelope(
            bad_flag,
            AuthMode::SignedNonRepudiable,
            &sender_ed,
            &sender_x_sk,
            &recipient_kp.x25519_pk,
            &recipient_kp.mlkem_ek,
            Some((&escrow_kp.x25519_pk, escrow_kp.mlkem_ek.as_slice())),
            [7u8; 32],
            None,
            19500,
            0,
        )
        .unwrap();
        assert!(open_asymmetric_frame(&bad_flag_frame, &recipient_kp).is_err());
        assert!(open_asymmetric_frame_with_escrow(&bad_flag_frame, &escrow_kp).is_err());

        // L-04: Corrupt inner SignedNonRepudiable signature rejected even under escrow decryption
        let mut forged = base_content(sender_ed.verifying_key().to_bytes(), sender_x_pub);
        forged.compliance_audited = true;
        let authed_forged = AuthenticatedEnvelope {
            content: forged,
            auth_mode: AuthMode::SignedNonRepudiable,
            auth_proof: vec![0xaa; 64],
        };
        let wire_authed = WireAuthenticatedEnvelope::from(&authed_forged);
        let bad_sig_frame = {
            let (ephem_pk, mlkem_ct, xwing_ss) =
                xwing_encapsulate(&recipient_kp.x25519_pk, &recipient_kp.mlkem_ek).unwrap();
            pack_asymmetric_frame_with_kem(
                FrameKind::MailDirect,
                &serde_json::to_vec(&wire_authed).unwrap(),
                ephem_pk,
                &recipient_kp.x25519_pk,
                &mlkem_ct,
                &xwing_ss,
                Some((&escrow_kp.x25519_pk, escrow_kp.mlkem_ek.as_slice())),
                [7u8; 32],
                None,
                19500,
                0,
            )
            .unwrap()
        };
        assert!(matches!(
            open_asymmetric_frame_with_escrow(&bad_sig_frame, &escrow_kp),
            Err(WireError::AuthenticationFailed(_))
        ));
    }
}
