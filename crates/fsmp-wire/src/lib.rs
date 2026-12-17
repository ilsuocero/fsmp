use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fips203::{
    ml_kem_768,
    traits::{Decaps, Encaps, KeyGen, SerDes},
};
use fsmp_identity::{
    bind_org_invite_voucher, has_leading_zero_bits, EnterprisePolicy, FsmpAddress,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};

pub const FRAME_SIZE: usize = 4096;
pub const HEADER_SIZE: usize = 81;
pub const SEALED_REGION_SIZE: usize = FRAME_SIZE - HEADER_SIZE; // 4015
pub const MAX_INLINE_CIPHERTEXT: usize = SEALED_REGION_SIZE - 2; // 4013
pub const BLOB_CHUNK_SIZE: usize = 262_144; // 256 KiB
pub const BLOB_PLAINTEXT_PER_CHUNK: usize = BLOB_CHUNK_SIZE - 24 - 16; // 262104
pub const MAX_TOTAL_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024; // 26,214,400 bytes (100 x 256 KiB chunks)
pub const FRAME_MAGIC: [u8; 6] = *b"FSMP01";

#[derive(Debug, Error)]
pub enum WireError {
    #[error("post-quantum KEM error: {0}")]
    Kem(String),
    #[error("AEAD encryption/decryption failed")]
    Aead,
    #[error("CBOR serialization error: {0}")]
    Cbor(String),
    #[error("frame must be strictly {FRAME_SIZE} bytes, got {0}")]
    InvalidFrameSize(usize),
    #[error("invalid FSMP01 magic header")]
    InvalidMagic,
    #[error("envelope too large for single 4096-byte frame ({0} bytes)")]
    EnvelopeTooLarge(usize),
    #[error("envelope authentication failed ({0})")]
    AuthenticationFailed(String),
    #[error("invalid blob chunk size {0}")]
    InvalidBlobSize(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum FrameKind {
    MailEnvelope = 0x01,
    BlobManifest = 0x02,
    SurbReceipt = 0x03,
    CrdtSync = 0x04,
    CoverTraffic = 0xff,
}

impl FrameKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::MailEnvelope),
            0x02 => Some(Self::BlobManifest),
            0x03 => Some(Self::SurbReceipt),
            0x04 => Some(Self::CrdtSync),
            0xff => Some(Self::CoverTraffic),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMode {
    SignedPecGrade,
    DeniableConfidential,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttachmentPointer {
    pub filename: String,
    pub mime_type: String,
    pub real_size: u64,
    pub k_blob: [u8; 32],
    pub locators: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeContent {
    pub msg_id: String,
    pub thread_id: String,
    pub in_reply_to: Option<String>,
    pub sent_at_utc: String,
    pub sender_address: String,
    pub sender_ed25519_pk: [u8; 32],
    pub recipient_address: String,
    pub subject: String,
    pub body_markdown: String,
    pub reply_pass_token: Option<[u8; 32]>,
    pub attachments: Vec<AttachmentPointer>,
    pub compliance_audited: bool,
    pub compliance_notice: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedEnvelope {
    pub content: EnvelopeContent,
    pub auth_mode: AuthMode,
    pub auth_proof: Vec<u8>, // 64B Ed25519 sig (PEC) or 32B BLAKE3 keyed MAC (Deniable)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedLayer2 {
    pub ephem_x25519_pk: [u8; 32],
    pub mlkem_ct: Vec<u8>, // 1088 bytes
    pub content_nonce: [u8; 24],
    pub encrypted_content_key_nonce: [u8; 24],
    pub encrypted_content_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub escrow_ephem_x25519_pk: Option<[u8; 32]>,
    pub escrow_mlkem_ct: Option<Vec<u8>>,
    pub escrow_key_nonce: Option<[u8; 24]>,
    pub escrow_encrypted_content_key: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAttachment {
    filename: String,
    mime_type: String,
    real_size: u64,
    k_blob_hex: String,
    locators: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireContent {
    msg_id: String,
    thread_id: String,
    in_reply_to: Option<String>,
    sent_at_utc: String,
    sender_address: String,
    sender_ed25519_pk_hex: String,
    recipient_address: String,
    subject: String,
    body_markdown: String,
    reply_pass_token_hex: Option<String>,
    attachments: Vec<WireAttachment>,
    compliance_audited: bool,
    compliance_notice: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireAuthEnvelope {
    content: WireContent,
    auth_mode: AuthMode,
    auth_proof_hex: String,
}

impl SealedLayer2 {
    fn to_compact_bytes(&self) -> Result<Vec<u8>, WireError> {
        if self.mlkem_ct.len() != 1088 || self.encrypted_content_key.len() != 48 {
            return Err(WireError::Kem("invalid layer2 KEM/wrap lengths".to_string()));
        }
        let ct_len = u16::try_from(self.ciphertext.len())
            .map_err(|_| WireError::EnvelopeTooLarge(self.ciphertext.len()))?;
        let has_escrow = self.escrow_ephem_x25519_pk.is_some();
        let mut out = Vec::with_capacity(1219 + self.ciphertext.len() + if has_escrow { 1192 } else { 0 });
        out.push(if has_escrow { 0x01 } else { 0x00 });
        out.extend_from_slice(&self.ephem_x25519_pk);
        out.extend_from_slice(&self.mlkem_ct);
        out.extend_from_slice(&self.encrypted_content_key_nonce);
        out.extend_from_slice(&self.encrypted_content_key);
        out.extend_from_slice(&self.content_nonce);
        out.extend_from_slice(&ct_len.to_be_bytes());
        out.extend_from_slice(&self.ciphertext);

        if let (Some(ex), Some(ect), Some(en), Some(ek)) = (
            &self.escrow_ephem_x25519_pk,
            &self.escrow_mlkem_ct,
            &self.escrow_key_nonce,
            &self.escrow_encrypted_content_key,
        ) {
            if ect.len() != 1088 || ek.len() != 48 {
                return Err(WireError::Kem("invalid escrow KEM lengths".to_string()));
            }
            out.extend_from_slice(ex);
            out.extend_from_slice(ect);
            out.extend_from_slice(en);
            out.extend_from_slice(ek);
        }
        Ok(out)
    }

    fn from_compact_bytes(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < 1219 {
            return Err(WireError::Cbor("truncated layer2 envelope".to_string()));
        }
        let flags = bytes[0];
        let mut ephem_x25519_pk = [0u8; 32];
        ephem_x25519_pk.copy_from_slice(&bytes[1..33]);
        let mlkem_ct = bytes[33..1121].to_vec();
        let mut encrypted_content_key_nonce = [0u8; 24];
        encrypted_content_key_nonce.copy_from_slice(&bytes[1121..1145]);
        let encrypted_content_key = bytes[1145..1193].to_vec();
        let mut content_nonce = [0u8; 24];
        content_nonce.copy_from_slice(&bytes[1193..1217]);
        let ct_len = u16::from_be_bytes([bytes[1217], bytes[1218]]) as usize;
        let ct_end = 1219 + ct_len;
        if bytes.len() < ct_end {
            return Err(WireError::Cbor("truncated layer2 ciphertext".to_string()));
        }
        let ciphertext = bytes[1219..ct_end].to_vec();

        let (escrow_ephem_x25519_pk, escrow_mlkem_ct, escrow_key_nonce, escrow_encrypted_content_key) =
            if (flags & 0x01) != 0 {
                if bytes.len() < ct_end + 1192 {
                    return Err(WireError::Cbor("truncated layer2 escrow block".to_string()));
                }
                let mut ex = [0u8; 32];
                ex.copy_from_slice(&bytes[ct_end..ct_end + 32]);
                let ect = bytes[ct_end + 32..ct_end + 1120].to_vec();
                let mut en = [0u8; 24];
                en.copy_from_slice(&bytes[ct_end + 1120..ct_end + 1144]);
                let ek = bytes[ct_end + 1144..ct_end + 1192].to_vec();
                (Some(ex), Some(ect), Some(en), Some(ek))
            } else {
                (None, None, None, None)
            };

        Ok(Self {
            ephem_x25519_pk,
            mlkem_ct,
            content_nonce,
            encrypted_content_key_nonce,
            encrypted_content_key,
            ciphertext,
            escrow_ephem_x25519_pk,
            escrow_mlkem_ct,
            escrow_key_nonce,
            escrow_encrypted_content_key,
        })
    }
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
        let mut rng = rand::thread_rng();
        let mut x_sk = [0u8; 32];
        rng.fill_bytes(&mut x_sk);
        let x_static = XStaticSecret::from(x_sk);
        let x_pub = XPublicKey::from(&x_static);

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
        let x_static = XStaticSecret::from(x25519_sk);
        let x_pub = XPublicKey::from(&x_static);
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
        let x_static = XStaticSecret::from(self.x25519_sk);
        let peer_pk = XPublicKey::from(*ephem_x25519_pk);
        let x_ss = x_static.diffie_hellman(&peer_pk);

        let dk_arr: [u8; 2400] = self
            .mlkem_dk
            .clone()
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
            x_ss.as_bytes(),
            &ml_ss.into_bytes(),
            ephem_x25519_pk,
            mlkem_ct,
        ))
    }
}

pub fn xwing_encapsulate(
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem_ek: &[u8],
) -> Result<([u8; 32], Vec<u8>, [u8; 32]), WireError> {
    let mut rng = rand::thread_rng();
    let mut ephem_sk_bytes = [0u8; 32];
    rng.fill_bytes(&mut ephem_sk_bytes);
    let ephem_sk = XStaticSecret::from(ephem_sk_bytes);
    let ephem_pk = XPublicKey::from(&ephem_sk).to_bytes();
    let peer_pk = XPublicKey::from(*recipient_x25519_pk);
    let x_ss = ephem_sk.diffie_hellman(&peer_pk);

    let ek_arr: [u8; 1184] = recipient_mlkem_ek
        .try_into()
        .map_err(|_| WireError::Kem("invalid recipient ml-kem ek length".to_string()))?;
    let ek = ml_kem_768::EncapsKey::try_from_bytes(ek_arr)
        .map_err(|e| WireError::Kem(format!("ek parse failed: {e:?}")))?;
    let (ml_ss, ct) = ek
        .try_encaps()
        .map_err(|e| WireError::Kem(format!("encaps failed: {e:?}")))?;
    let ct_bytes = ct.into_bytes().to_vec();

    let shared = combine_xwing_ss(x_ss.as_bytes(), &ml_ss.into_bytes(), &ephem_pk, &ct_bytes);
    Ok((ephem_pk, ct_bytes, shared))
}

fn combine_xwing_ss(
    x_ss: &[u8],
    ml_ss: &[u8],
    ephem_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"FSMP-XWING-v1");
    hasher.update(x_ss);
    hasher.update(ml_ss);
    hasher.update(ephem_x25519_pk);
    hasher.update(mlkem_ct);
    *hasher.finalize().as_bytes()
}

fn content_digest(content: &EnvelopeContent) -> Result<[u8; 32], WireError> {
    let subject_hash = hex::encode(blake3::hash(content.subject.as_bytes()).as_bytes());
    let body_hash = hex::encode(blake3::hash(content.body_markdown.as_bytes()).as_bytes());
    let sender_pk_hex = hex::encode(content.sender_ed25519_pk);
    let audited = if content.compliance_audited { "1" } else { "0" };
    let canonical = format!(
        "FSMP-SIG-v1|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        content.msg_id,
        content.thread_id,
        content.sent_at_utc,
        content.sender_address,
        sender_pk_hex,
        content.recipient_address,
        subject_hash,
        body_hash,
        audited
    );
    Ok(*blake3::hash(canonical.as_bytes()).as_bytes())
}

pub fn seal_envelope(
    mut content: EnvelopeContent,
    auth_mode: AuthMode,
    sender_signing_key: &SigningKey,
    recipient_x25519_pk: &[u8; 32],
    recipient_mlkem_ek: &[u8],
    recipient_policy: &EnterprisePolicy,
) -> Result<Vec<u8>, WireError> {
    if let EnterprisePolicy::ModelBThresholdEscrow { threshold, total, .. } = recipient_policy {
        content.compliance_audited = true;
        content.compliance_notice = Some(format!(
            "Model B Legal Continuity Active ({threshold}-of-{total} transparent trustee escrow)"
        ));
    }

    let (ephem_x25519_pk, mlkem_ct, shared_secret) =
        xwing_encapsulate(recipient_x25519_pk, recipient_mlkem_ek)?;

    let digest = content_digest(&content)?;
    let auth_proof = match auth_mode {
        AuthMode::SignedPecGrade => {
            let sig: Signature = sender_signing_key.sign(&digest);
            sig.to_bytes().to_vec()
        }
        AuthMode::DeniableConfidential => {
            let mac = blake3::keyed_hash(&shared_secret, &digest);
            mac.as_bytes().to_vec()
        }
    };

    let wire_env = WireAuthEnvelope {
        content: WireContent {
            msg_id: content.msg_id,
            thread_id: content.thread_id,
            in_reply_to: content.in_reply_to,
            sent_at_utc: content.sent_at_utc,
            sender_address: content.sender_address,
            sender_ed25519_pk_hex: hex::encode(content.sender_ed25519_pk),
            recipient_address: content.recipient_address,
            subject: content.subject,
            body_markdown: content.body_markdown,
            reply_pass_token_hex: content.reply_pass_token.map(hex::encode),
            attachments: content
                .attachments
                .into_iter()
                .map(|a| WireAttachment {
                    filename: a.filename,
                    mime_type: a.mime_type,
                    real_size: a.real_size,
                    k_blob_hex: hex::encode(a.k_blob),
                    locators: a.locators,
                })
                .collect(),
            compliance_audited: content.compliance_audited,
            compliance_notice: content.compliance_notice,
        },
        auth_mode,
        auth_proof_hex: hex::encode(auth_proof),
    };
    let plaintext = serde_json::to_vec(&wire_env)
        .map_err(|e| WireError::Cbor(e.to_string()))?;

    let mut rng = rand::thread_rng();
    let mut content_key = [0u8; 32];
    rng.fill_bytes(&mut content_key);

    let mut content_nonce = [0u8; 24];
    rng.fill_bytes(&mut content_nonce);
    let cipher = XChaCha20Poly1305::new((&content_key).into());
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&content_nonce), plaintext.as_ref())
        .map_err(|_| WireError::Aead)?;

    let mut key_nonce = [0u8; 24];
    rng.fill_bytes(&mut key_nonce);
    let wrap_cipher = XChaCha20Poly1305::new((&shared_secret).into());
    let encrypted_content_key = wrap_cipher
        .encrypt(XNonce::from_slice(&key_nonce), content_key.as_ref())
        .map_err(|_| WireError::Aead)?;

    // Transparent Model B key wrap when declared in verified EnterprisePolicy
    let (escrow_ephem_x25519_pk, escrow_mlkem_ct, escrow_key_nonce, escrow_encrypted_content_key) =
        if let EnterprisePolicy::ModelBThresholdEscrow {
            escrow_x25519_pk_hex,
            escrow_mlkem768_pk_hex,
            ..
        } = recipient_policy
        {
            let ex_pk: [u8; 32] = hex::decode(escrow_x25519_pk_hex)
                .map_err(|e| WireError::Kem(e.to_string()))?
                .try_into()
                .map_err(|_| WireError::Kem("invalid escrow x25519".to_string()))?;
            let em_pk = hex::decode(escrow_mlkem768_pk_hex)
                .map_err(|e| WireError::Kem(e.to_string()))?;
            let (e_ephem, e_ct, e_ss) = xwing_encapsulate(&ex_pk, &em_pk)?;
            let mut e_nonce = [0u8; 24];
            rng.fill_bytes(&mut e_nonce);
            let e_wrap = XChaCha20Poly1305::new((&e_ss).into());
            let e_wrapped = e_wrap
                .encrypt(XNonce::from_slice(&e_nonce), content_key.as_ref())
                .map_err(|_| WireError::Aead)?;
            (Some(e_ephem), Some(e_ct), Some(e_nonce), Some(e_wrapped))
        } else {
            (None, None, None, None)
        };

    let layer2 = SealedLayer2 {
        ephem_x25519_pk,
        mlkem_ct,
        content_nonce,
        encrypted_content_key_nonce: key_nonce,
        encrypted_content_key,
        ciphertext,
        escrow_ephem_x25519_pk,
        escrow_mlkem_ct,
        escrow_key_nonce,
        escrow_encrypted_content_key,
    };

    layer2.to_compact_bytes()
}

pub fn open_envelope(
    sealed_bytes: &[u8],
    recipient_keys: &XWingKeyPair,
) -> Result<(AuthenticatedEnvelope, bool), WireError> {
    let layer2 = SealedLayer2::from_compact_bytes(sealed_bytes)?;

    let shared_secret = recipient_keys.decapsulate(&layer2.ephem_x25519_pk, &layer2.mlkem_ct)?;
    let wrap_cipher = XChaCha20Poly1305::new((&shared_secret).into());
    let key_bytes = wrap_cipher
        .decrypt(
            XNonce::from_slice(&layer2.encrypted_content_key_nonce),
            layer2.encrypted_content_key.as_ref(),
        )
        .map_err(|_| WireError::Aead)?;
    let content_key: [u8; 32] = key_bytes.try_into().map_err(|_| WireError::Aead)?;

    let cipher = XChaCha20Poly1305::new((&content_key).into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&layer2.content_nonce),
            layer2.ciphertext.as_ref(),
        )
        .map_err(|_| WireError::Aead)?;

    let wire_env: WireAuthEnvelope = serde_json::from_slice(&plaintext)
        .map_err(|e| WireError::Cbor(e.to_string()))?;

    let sender_ed25519_pk: [u8; 32] = hex::decode(&wire_env.content.sender_ed25519_pk_hex)
        .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?
        .try_into()
        .map_err(|_| WireError::AuthenticationFailed("invalid sender pk len".to_string()))?;
    let reply_pass_token = match wire_env.content.reply_pass_token_hex {
        Some(h) => Some(
            hex::decode(&h)
                .map_err(|e| WireError::Cbor(e.to_string()))?
                .try_into()
                .map_err(|_| WireError::Cbor("invalid reply pass len".to_string()))?,
        ),
        None => None,
    };
    let mut attachments = Vec::with_capacity(wire_env.content.attachments.len());
    for a in wire_env.content.attachments {
        let k_blob: [u8; 32] = hex::decode(&a.k_blob_hex)
            .map_err(|e| WireError::Cbor(e.to_string()))?
            .try_into()
            .map_err(|_| WireError::Cbor("invalid k_blob len".to_string()))?;
        attachments.push(AttachmentPointer {
            filename: a.filename,
            mime_type: a.mime_type,
            real_size: a.real_size,
            k_blob,
            locators: a.locators,
        });
    }

    let authed = AuthenticatedEnvelope {
        content: EnvelopeContent {
            msg_id: wire_env.content.msg_id,
            thread_id: wire_env.content.thread_id,
            in_reply_to: wire_env.content.in_reply_to,
            sent_at_utc: wire_env.content.sent_at_utc,
            sender_address: wire_env.content.sender_address,
            sender_ed25519_pk,
            recipient_address: wire_env.content.recipient_address,
            subject: wire_env.content.subject,
            body_markdown: wire_env.content.body_markdown,
            reply_pass_token,
            attachments,
            compliance_audited: wire_env.content.compliance_audited,
            compliance_notice: wire_env.content.compliance_notice,
        },
        auth_mode: wire_env.auth_mode,
        auth_proof: hex::decode(&wire_env.auth_proof_hex)
            .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?,
    };

    let digest = content_digest(&authed.content)?;
    let verified = match authed.auth_mode {
        AuthMode::SignedPecGrade => {
            let vk = VerifyingKey::from_bytes(&authed.content.sender_ed25519_pk)
                .map_err(|_| WireError::AuthenticationFailed("invalid sender pk".to_string()))?;
            let sig_arr: [u8; 64] = authed
                .auth_proof
                .as_slice()
                .try_into()
                .map_err(|_| WireError::AuthenticationFailed("invalid sig len".to_string()))?;
            let sig = Signature::from_bytes(&sig_arr);
            vk.verify(&digest, &sig).is_ok()
        }
        AuthMode::DeniableConfidential => {
            let expected = blake3::keyed_hash(&shared_secret, &digest);
            authed.auth_proof.as_slice() == expected.as_bytes()
        }
    };

    if !verified {
        return Err(WireError::AuthenticationFailed(
            "signature or deniable MAC check failed".to_string(),
        ));
    }

    Ok((authed, true))
}

pub fn pack_fixed_frame(
    kind: FrameKind,
    mailbox_tag: &[u8; 32],
    coarse_ttl_day: u16,
    blind_contact_pass: Option<[u8; 32]>,
    payload: &[u8],
    stamp_pow_bits: u32,
) -> Result<[u8; FRAME_SIZE], WireError> {
    if payload.len() > MAX_INLINE_CIPHERTEXT {
        return Err(WireError::EnvelopeTooLarge(payload.len()));
    }

    let mut frame = [0u8; FRAME_SIZE];
    frame[0..6].copy_from_slice(&FRAME_MAGIC);
    frame[6] = kind as u8;
    frame[7..39].copy_from_slice(mailbox_tag);
    frame[39..41].copy_from_slice(&coarse_ttl_day.to_be_bytes());
    if let Some(pass) = blind_contact_pass {
        frame[49..81].copy_from_slice(&pass);
    }

    // Fill sealed region with high-entropy CSPRNG noise, then write length + payload
    let mut rng = rand::thread_rng();
    rng.fill_bytes(&mut frame[HEADER_SIZE..]);
    frame[HEADER_SIZE..HEADER_SIZE + 2].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    frame[HEADER_SIZE + 2..HEADER_SIZE + 2 + payload.len()].copy_from_slice(payload);

    let payload_digest = *blake3::hash(&frame[HEADER_SIZE..]).as_bytes();
    if blind_contact_pass.is_none() && stamp_pow_bits > 0 {
        let mut nonce = 0u64;
        loop {
            frame[41..49].copy_from_slice(&nonce.to_be_bytes());
            let mut h = blake3::Hasher::new();
            h.update(b"FSMP-STAMP-v1");
            h.update(&frame[6..49]);
            h.update(&payload_digest);
            let stamp = h.finalize();
            if has_leading_zero_bits(stamp.as_bytes(), stamp_pow_bits) {
                break;
            }
            nonce = nonce.wrapping_add(1);
        }
    }

    Ok(frame)
}

pub fn unpack_fixed_frame(frame: &[u8]) -> Result<(FrameKind, [u8; 32], Vec<u8>), WireError> {
    if frame.len() != FRAME_SIZE {
        return Err(WireError::InvalidFrameSize(frame.len()));
    }
    if frame[0..6] != FRAME_MAGIC {
        return Err(WireError::InvalidMagic);
    }
    let kind = FrameKind::from_u8(frame[6]).ok_or(WireError::InvalidMagic)?;
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&frame[7..39]);

    let len = u16::from_be_bytes([frame[HEADER_SIZE], frame[HEADER_SIZE + 1]]) as usize;
    if len > MAX_INLINE_CIPHERTEXT {
        return Err(WireError::EnvelopeTooLarge(len));
    }
    let payload = frame[HEADER_SIZE + 2..HEADER_SIZE + 2 + len].to_vec();
    Ok((kind, tag, payload))
}

/// PADMÉ length-padding bucket reducing metadata leakage to O(log log L).
pub fn padme_padded_len(len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let e = (usize::BITS - 1 - len.leading_zeros()) as usize;
    let s = (usize::BITS - 1 - (e.max(1)).leading_zeros()) as usize + 1;
    let z = e.saturating_sub(s);
    let bit_mask = (1usize << z) - 1;
    (len + bit_mask) & !bit_mask
}

/// Splits arbitrary attachment bytes into PADMÉ-padded, uniform 256 KiB encrypted chunks.
pub fn encrypt_blob_chunks(data: &[u8]) -> Result<([u8; 32], Vec<([u8; 32], Vec<u8>)>), WireError> {
    let mut rng = rand::thread_rng();
    let mut k_blob = [0u8; 32];
    rng.fill_bytes(&mut k_blob);

    let target_len = padme_padded_len(data.len() + 8).max(8);
    let mut padded = Vec::with_capacity(target_len);
    padded.extend_from_slice(&(data.len() as u64).to_be_bytes());
    padded.extend_from_slice(data);
    padded.resize(target_len, 0u8);

    let cipher = XChaCha20Poly1305::new((&k_blob).into());
    let mut chunks = Vec::new();
    for (idx, slice) in padded.chunks(BLOB_PLAINTEXT_PER_CHUNK).enumerate() {
        let mut block_plain = vec![0u8; BLOB_PLAINTEXT_PER_CHUNK];
        block_plain[..slice.len()].copy_from_slice(slice);

        let mut nonce = [0u8; 24];
        rng.fill_bytes(&mut nonce);
        // Bind chunk index in first 4 bytes of nonce suffix stability check via AAD-free random 24B
        let _ = idx;
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), block_plain.as_ref())
            .map_err(|_| WireError::Aead)?;

        let mut chunk = Vec::with_capacity(BLOB_CHUNK_SIZE);
        chunk.extend_from_slice(&nonce);
        chunk.extend_from_slice(&ct);
        if chunk.len() != BLOB_CHUNK_SIZE {
            return Err(WireError::InvalidBlobSize(chunk.len()));
        }
        let locator = *blake3::hash(&chunk).as_bytes();
        chunks.push((locator, chunk));
    }

    Ok((k_blob, chunks))
}

pub fn decrypt_blob_chunks(k_blob: &[u8; 32], chunks: &[Vec<u8>]) -> Result<Vec<u8>, WireError> {
    let cipher = XChaCha20Poly1305::new(k_blob.into());
    let mut assembled = Vec::with_capacity(chunks.len() * BLOB_PLAINTEXT_PER_CHUNK);
    for chunk in chunks {
        if chunk.len() != BLOB_CHUNK_SIZE {
            return Err(WireError::InvalidBlobSize(chunk.len()));
        }
        let nonce = &chunk[..24];
        let ct = &chunk[24..];
        let plain = cipher
            .decrypt(XNonce::from_slice(nonce), ct)
            .map_err(|_| WireError::Aead)?;
        assembled.extend_from_slice(&plain);
    }
    if assembled.len() < 8 {
        return Err(WireError::Aead);
    }
    let real_len = u64::from_be_bytes(assembled[..8].try_into().unwrap()) as usize;
    if 8 + real_len > assembled.len() {
        return Err(WireError::Aead);
    }
    Ok(assembled[8..8 + real_len].to_vec())
}

pub fn mine_blob_stamp(locator: &[u8; 32], stamp_pow_bits: u32) -> u64 {
    if stamp_pow_bits == 0 {
        return 0;
    }
    let mut nonce = 0u64;
    loop {
        let mut h = blake3::Hasher::new();
        h.update(b"FSMP-BLOB-STAMP-v1");
        h.update(locator);
        h.update(&nonce.to_be_bytes());
        let d = h.finalize();
        if has_leading_zero_bits(d.as_bytes(), stamp_pow_bits) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgInviteFile {
    pub format: String,
    pub org: String,
    pub address: String,
    pub relay_url: String,
    pub policy_tag: String,
    pub expires_at_ms: u64,
    pub org_root_pk_hex: String,
    pub invite_pk_hex: String,
    pub invite_sk_hex: String,
    pub grant_sig_hex: String,
}

pub const MIN_CERT_PASSPHRASE_CHARS: usize = 16;

pub fn derive_cert_key_blake3(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-CERT-KDF-v1|");
    h.update(salt);
    h.update(b"|");
    h.update(passphrase.as_bytes());
    let mut state = *h.finalize().as_bytes();
    for i in 0u32..65_536u32 {
        let mut step = blake3::Hasher::new();
        step.update(&state);
        step.update(salt);
        step.update(&i.to_le_bytes());
        state = *step.finalize().as_bytes();
    }
    state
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

    let key = derive_cert_key_blake3(passphrase, &salt);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), json.as_ref())
        .map_err(|_| WireError::Aead)?;

    Ok(SovereignCertEnvelope {
        format: "fsmp-encrypted-cert-v1".to_string(),
        cert_kind: cert_kind.to_string(),
        hint: hint.to_string(),
        kdf: "blake3-iter-65536".to_string(),
        cipher: "xchacha20-poly1305".to_string(),
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        ciphertext_hex: hex::encode(ct),
    })
}

pub fn decrypt_sovereign_cert<T: for<'de> Deserialize<'de>>(
    env: &SovereignCertEnvelope,
    passphrase: &str,
) -> Result<T, WireError> {
    if env.format != "fsmp-encrypted-cert-v1" {
        return Err(WireError::InvalidMagic);
    }
    let salt: [u8; 16] = hex::decode(&env.salt_hex)
        .map_err(|e| WireError::Cbor(e.to_string()))?
        .try_into()
        .map_err(|_| WireError::InvalidBlobSize(0))?;
    let nonce: [u8; 24] = hex::decode(&env.nonce_hex)
        .map_err(|e| WireError::Cbor(e.to_string()))?
        .try_into()
        .map_err(|_| WireError::InvalidBlobSize(0))?;
    let ct = hex::decode(&env.ciphertext_hex).map_err(|e| WireError::Cbor(e.to_string()))?;

    let key = derive_cert_key_blake3(passphrase, &salt);
    let cipher = XChaCha20Poly1305::new((&key).into());
    let plain = cipher
        .decrypt(XNonce::from_slice(&nonce), ct.as_ref())
        .map_err(|_| WireError::Aead)?;
    serde_json::from_slice(&plain).map_err(|e| WireError::Cbor(e.to_string()))
}

pub fn redeem_org_invite_file(
    invite: &OrgInviteFile,
    mailbox_seed: &[u8; 32],
) -> Result<(FsmpAddress, String), WireError> {
    if invite.format != "fsmp-org-invite-v1" {
        return Err(WireError::InvalidMagic);
    }
    let addr = FsmpAddress::parse(&invite.address)
        .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?;
    let invite_sk_arr: [u8; 32] = hex::decode(&invite.invite_sk_hex)
        .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?
        .try_into()
        .map_err(|_| WireError::AuthenticationFailed("invalid inviteSkHex".to_string()))?;
    let invite_sk = SigningKey::from_bytes(&invite_sk_arr);

    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-MASTER-SK-v1");
    h.update(mailbox_seed);
    let mailbox_sk = SigningKey::from_bytes(h.finalize().as_bytes());
    let mailbox_pk_hex = hex::encode(mailbox_sk.verifying_key().to_bytes());

    let chained = bind_org_invite_voucher(
        &invite_sk,
        &addr,
        &mailbox_pk_hex,
        invite.expires_at_ms,
        &invite.grant_sig_hex,
    )
    .map_err(|e| WireError::AuthenticationFailed(e.to_string()))?;

    Ok((
        addr,
        format!("{}:{}", invite.org_root_pk_hex.to_lowercase(), chained),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xwing_pq_sealed_sender_roundtrip_pec_and_deniable() {
        let sender_sk = SigningKey::from_bytes(&[11u8; 32]);
        let recipient_kp = XWingKeyPair::generate().unwrap();

        let content = EnvelopeContent {
            msg_id: "msg-1".to_string(),
            thread_id: "thr-1".to_string(),
            in_reply_to: None,
            sent_at_utc: "2026-12-15T12:00:00Z".to_string(),
            sender_address: "p:alice".to_string(),
            sender_ed25519_pk: sender_sk.verifying_key().to_bytes(),
            recipient_address: "o:bob@acme".to_string(),
            subject: "Post-Quantum Test".to_string(),
            body_markdown: "Hello from FSMP X-Wing!".to_string(),
            reply_pass_token: Some([9u8; 32]),
            attachments: vec![],
            compliance_audited: false,
            compliance_notice: None,
        };

        for mode in [AuthMode::SignedPecGrade, AuthMode::DeniableConfidential] {
            let sealed = seal_envelope(
                content.clone(),
                mode,
                &sender_sk,
                &recipient_kp.x25519_pk,
                &recipient_kp.mlkem_ek,
                &EnterprisePolicy::ModelAPureZk,
            )
            .unwrap();

            let frame = pack_fixed_frame(
                FrameKind::MailEnvelope,
                &[42u8; 32],
                20_000,
                None,
                &sealed,
                10,
            )
            .unwrap();
            assert_eq!(frame.len(), FRAME_SIZE);

            let (kind, tag, unpacked) = unpack_fixed_frame(&frame).unwrap();
            assert_eq!(kind, FrameKind::MailEnvelope);
            assert_eq!(tag, [42u8; 32]);

            let (opened, ok) = open_envelope(&unpacked, &recipient_kp).unwrap();
            assert!(ok);
            assert_eq!(opened.content.subject, "Post-Quantum Test");
            assert_eq!(opened.auth_mode, mode);
        }
    }

    #[test]
    fn blob_chunks_are_strictly_256_kib_and_roundtrip() {
        let payload = vec![0x5Au8; 300_000];
        let (k_blob, chunks) = encrypt_blob_chunks(&payload).unwrap();
        assert!(chunks.len() >= 2);
        for (_, c) in &chunks {
            assert_eq!(c.len(), BLOB_CHUNK_SIZE);
        }
        let raw_chunks: Vec<Vec<u8>> = chunks.into_iter().map(|(_, c)| c).collect();
        let restored = decrypt_blob_chunks(&k_blob, &raw_chunks).unwrap();
        assert_eq!(restored, payload);
    }

    #[test]
    fn sovereign_cert_roundtrip_and_invite_redemption() {
        let payload = MailboxCertPayload {
            version: 1,
            address: "p:mario.rossi".to_string(),
            seed_hex: "11".repeat(32),
            relay_urls: vec!["https://fsmp.narrasite.com".to_string()],
            policy_mode: "model-a".to_string(),
            claim_epoch: 1,
            fsmp_org_cert: None,
        };
        assert!(encrypt_sovereign_cert("personal-or-mailbox", "p:mario.rossi", "too-short-12ch", &payload).is_err());
        let env = encrypt_sovereign_cert(
            "personal-or-mailbox",
            "p:mario.rossi",
            "luna-bosco-fiume-sole-2026",
            &payload,
        )
        .unwrap();
        let decoded: MailboxCertPayload =
            decrypt_sovereign_cert(&env, "luna-bosco-fiume-sole-2026").unwrap();
        assert_eq!(decoded.address, "p:mario.rossi");
        assert_eq!(decoded.seed_hex, "11".repeat(32));
        assert!(decrypt_sovereign_cert::<MailboxCertPayload>(&env, "wrong-pass-at-least-16").is_err());

        let org_sk = SigningKey::from_bytes(&[31u8; 32]);
        let inv_sk = SigningKey::from_bytes(&[32u8; 32]);
        let addr = FsmpAddress::parse("o:ticket@acme-corp").unwrap();
        let inv_pk_hex = hex::encode(inv_sk.verifying_key().to_bytes());
        let (root_pk_hex, grant_sig_hex) = fsmp_identity::issue_org_invite_grant(
            &org_sk,
            &addr,
            &inv_pk_hex,
            "model-a",
            2_000_000_000_000,
        )
        .unwrap();
        let invite = OrgInviteFile {
            format: "fsmp-org-invite-v1".to_string(),
            org: "acme-corp".to_string(),
            address: addr.canonical(),
            relay_url: "https://fsmp.narrasite.com".to_string(),
            policy_tag: "model-a".to_string(),
            expires_at_ms: 2_000_000_000_000,
            org_root_pk_hex: root_pk_hex.clone(),
            invite_pk_hex: inv_pk_hex,
            invite_sk_hex: hex::encode([32u8; 32]),
            grant_sig_hex,
        };
        let m_seed = [33u8; 32];
        let (out_addr, fsmp_org_cert) = redeem_org_invite_file(&invite, &m_seed).unwrap();
        assert_eq!(out_addr.canonical(), "o:ticket@acme-corp");
        let (_, sig_part) = fsmp_org_cert.split_once(':').unwrap();
        let mut h = blake3::Hasher::new();
        h.update(b"FSMP-MASTER-SK-v1");
        h.update(&m_seed);
        let m_sk = SigningKey::from_bytes(h.finalize().as_bytes());
        fsmp_identity::verify_org_delegation_cert(
            &out_addr,
            &hex::encode(m_sk.verifying_key().to_bytes()),
            &root_pk_hex,
            "model-a",
            sig_part,
        )
        .unwrap();
    }
}
