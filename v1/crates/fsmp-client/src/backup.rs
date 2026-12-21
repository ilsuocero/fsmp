//! Sovereign encrypted backup exporters (password-protected & passwordless 3-of-5 Shamir).

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_crypto::{
    cbor_encode, derive_password_key, random_bytes, seal_xchacha, split_secret_32, Argon2Params,
    Ed25519Keypair, NONCE_SIZE,
};
use fsmp_identity::DomainPolicy;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{config::BridgeProfile, types::ShamirBackupBundle};

#[derive(Debug, Serialize, Deserialize)]
struct BackupPayload {
    address: String,
    user_root_seed_hex: String,
    dropbox_url: String,
    ohttp_url: String,
    directory_url: Option<String>,
    domain_policy: Option<DomainPolicy>,
}

pub fn export_password_backup(
    prof: &BridgeProfile,
    root_kp: &Ed25519Keypair,
    password: &str,
) -> Result<String, String> {
    if password.len() < 8 {
        return Err("backup password must be at least 8 characters".to_string());
    }
    let payload = BackupPayload {
        address: prof.address.clone(),
        user_root_seed_hex: hex::encode(root_kp.seed_bytes()),
        dropbox_url: prof.dropbox_url.clone(),
        ohttp_url: prof.ohttp_relay_url.clone(),
        directory_url: prof.directory_url.clone(),
        domain_policy: prof.domain_policy,
    };
    let plain = Zeroizing::new(serde_json::to_vec(&payload).map_err(|e| e.to_string())?);
    let salt = random_bytes::<16>();
    let params = Argon2Params::production();
    let key = derive_password_key(password.as_bytes(), &salt, params).map_err(|e| e.to_string())?;
    let nonce = random_bytes::<NONCE_SIZE>();
    let ct = seal_xchacha(&key, &nonce, &plain, b"FSMP-BACKUP-V1").map_err(|e| e.to_string())?;
    serde_json::to_string(&serde_json::json!({
        "format": "fsmp-backup-password-v1",
        "address": prof.address,
        "salt_b64": STANDARD.encode(salt),
        "nonce_b64": STANDARD.encode(nonce),
        "ct_b64": STANDARD.encode(ct),
    }))
    .map_err(|e| e.to_string())
}

pub fn export_shamir_3of5_backup(
    prof: &BridgeProfile,
    root_kp: &Ed25519Keypair,
) -> Result<ShamirBackupBundle, String> {
    let (shares, commitment) =
        split_secret_32(root_kp.seed_bytes(), 3, 5).map_err(|e| e.to_string())?;
    let commitment_hex = hex::encode(cbor_encode(&commitment).map_err(|e| e.to_string())?);
    let shares_json = shares
        .into_iter()
        .map(|sh| {
            serde_json::to_string(&serde_json::json!({
                "format": "fsmp-backup-shamir-share-v1",
                "address": prof.address,
                "threshold": 3,
                "total": 5,
                "commitment_hex": commitment_hex,
                "share": sh,
            }))
            .map_err(|e| e.to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ShamirBackupBundle {
        address: prof.address.clone(),
        threshold: 3,
        total: 5,
        commitment_hex,
        shares_json,
    })
}
