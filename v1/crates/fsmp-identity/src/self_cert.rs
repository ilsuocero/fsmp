//! Self-certifying `.key.fsmp.alt` identity, signed QR ContactCard,
//! DropboxUpdate, and local Petname records.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use data_encoding::BASE32_NOPAD;
use fsmp_crypto::{cbor_encode, derive_key, Ed25519Keypair, Ed25519PublicKey, Ed25519Signature};
use serde::{Deserialize, Serialize};

use crate::{DeviceGrant, FsmpAddress, IdentityError};

pub const CARD_URI_PREFIX: &str = "fsmp1://card/";

/// Derives the 128-bit self-certifying key ID from `user_root_pk`.
pub fn derive_self_key_id(user_root_pk: &Ed25519PublicKey) -> [u8; 16] {
    let full = derive_key("FSMP-V1-SELF-KEYID", user_root_pk.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

pub fn format_self_key_id(user_root_pk: &Ed25519PublicKey) -> String {
    let id = derive_self_key_id(user_root_pk);
    BASE32_NOPAD.encode(&id).to_ascii_lowercase()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContactCard {
    pub address: String,
    pub user_root_pk: Ed25519PublicKey,
    pub devices: Vec<DeviceGrant>,
    pub dropbox_urls: Vec<String>,
    pub issued_at_s: u64,
    pub expires_at_s: u64,
    pub sig_by_user_root: Ed25519Signature,
}

impl ContactCard {
    fn signing_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        #[derive(Serialize)]
        struct Body<'a> {
            tag: &'static str,
            address: &'a str,
            user_root_pk: &'a Ed25519PublicKey,
            devices: &'a [DeviceGrant],
            dropbox_urls: &'a [String],
            issued_at_s: u64,
            expires_at_s: u64,
        }
        Ok(cbor_encode(&Body {
            tag: "FSMP-V1-CONTACT-CARD",
            address: &self.address,
            user_root_pk: &self.user_root_pk,
            devices: &self.devices,
            dropbox_urls: &self.dropbox_urls,
            issued_at_s: self.issued_at_s,
            expires_at_s: self.expires_at_s,
        })?)
    }

    pub fn issue(
        user_root_kp: &Ed25519Keypair,
        local: &str,
        hint: Option<&str>,
        devices: Vec<DeviceGrant>,
        dropbox_urls: Vec<String>,
        issued_at_s: u64,
        expires_at_s: u64,
    ) -> Result<Self, IdentityError> {
        let key_id = format_self_key_id(&user_root_kp.public_key());
        let addr = FsmpAddress::SelfCertifying {
            local: local.to_ascii_lowercase(),
            hint: hint.map(str::to_ascii_lowercase),
            key_id,
        };
        // Validate grammar strictly.
        let canonical = FsmpAddress::parse(&addr.canonical())?.canonical();
        let mut card = Self {
            address: canonical,
            user_root_pk: user_root_kp.public_key(),
            devices,
            dropbox_urls,
            issued_at_s,
            expires_at_s,
            sig_by_user_root: Ed25519Signature([0u8; 64]),
        };
        let msg = card.signing_bytes()?;
        card.sig_by_user_root = user_root_kp.sign(&msg);
        Ok(card)
    }

    pub fn verify(&self, now_s: u64) -> Result<(), IdentityError> {
        let parsed = FsmpAddress::parse(&self.address)?;
        let expected_key_id = format_self_key_id(&self.user_root_pk);
        match parsed {
            FsmpAddress::SelfCertifying { key_id, .. } if key_id == expected_key_id => {}
            _ => {
                return Err(IdentityError::InvalidCard(
                    "address key_id does not match user_root_pk".to_string(),
                ))
            }
        }
        if now_s > self.expires_at_s {
            return Err(IdentityError::InvalidCard(
                "contact card expired".to_string(),
            ));
        }
        let msg = self.signing_bytes()?;
        self.user_root_pk
            .verify(&msg, &self.sig_by_user_root)
            .map_err(|_| IdentityError::InvalidSignature)?;
        for dev in &self.devices {
            dev.verify(&self.user_root_pk, now_s)?;
        }
        Ok(())
    }

    pub fn to_uri(&self) -> Result<String, IdentityError> {
        let bytes = cbor_encode(self)?;
        Ok(format!(
            "{CARD_URI_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(bytes)
        ))
    }

    pub fn from_uri(uri: &str) -> Result<Self, IdentityError> {
        let b64 = uri.trim().strip_prefix(CARD_URI_PREFIX).ok_or_else(|| {
            IdentityError::InvalidCard("missing fsmp1://card/ prefix".to_string())
        })?;
        let bytes = URL_SAFE_NO_PAD
            .decode(b64)
            .map_err(|e| IdentityError::Encoding(e.to_string()))?;
        ciborium::from_reader(bytes.as_slice()).map_err(|e| IdentityError::Encoding(e.to_string()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DropboxUpdate {
    pub user_root_pk: Ed25519PublicKey,
    pub seq: u64,
    pub dropbox_urls: Vec<String>,
    pub updated_at_s: u64,
    pub sig_by_user_root: Ed25519Signature,
}

impl DropboxUpdate {
    fn signing_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        #[derive(Serialize)]
        struct Body<'a> {
            tag: &'static str,
            user_root_pk: &'a Ed25519PublicKey,
            seq: u64,
            dropbox_urls: &'a [String],
            updated_at_s: u64,
        }
        Ok(cbor_encode(&Body {
            tag: "FSMP-V1-DROPBOX-UPDATE",
            user_root_pk: &self.user_root_pk,
            seq: self.seq,
            dropbox_urls: &self.dropbox_urls,
            updated_at_s: self.updated_at_s,
        })?)
    }

    pub fn issue(
        user_root_kp: &Ed25519Keypair,
        seq: u64,
        dropbox_urls: Vec<String>,
        updated_at_s: u64,
    ) -> Result<Self, IdentityError> {
        let mut u = Self {
            user_root_pk: user_root_kp.public_key(),
            seq,
            dropbox_urls,
            updated_at_s,
            sig_by_user_root: Ed25519Signature([0u8; 64]),
        };
        let msg = u.signing_bytes()?;
        u.sig_by_user_root = user_root_kp.sign(&msg);
        Ok(u)
    }

    pub fn verify(&self, expected_pk: &Ed25519PublicKey) -> Result<(), IdentityError> {
        if self.user_root_pk != *expected_pk {
            return Err(IdentityError::InvalidSignature);
        }
        let msg = self.signing_bytes()?;
        expected_pk
            .verify(&msg, &self.sig_by_user_root)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PetnameEntry {
    pub key_id: String,
    pub local_alias: String,
    pub address: String,
    pub added_at_s: u64,
}
