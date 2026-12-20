//! Shared crypto, OHTTP blob transport, directory device updates, and profile installer
//! for bidirectional QR device pairing and sovereign account recovery.

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_crypto::{
    cbor_encode, derive_key, derive_password_key, open_xchacha, random_bytes, seal_xchacha,
    Argon2Params, Ed25519Keypair, NONCE_SIZE,
};
use fsmp_identity::{DeviceGrant, MembershipAttestation, RevokeDevice};
use fsmp_transport::{OhttpTransport, SsrfPolicy, TransportAdapter};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{app_state::AppRuntime, config::BridgeProfile};

pub const DIRECTORY_USER_NOT_FOUND: &str = "directory user not found";

/// Generates a uniform 6-digit pairing PIN from OS CSPRNG.
pub fn generate_pin_6() -> String {
    let raw = random_bytes::<4>();
    let num = u32::from_le_bytes(raw) % 1_000_000;
    format!("{num:06}")
}

/// Exact CBOR signing bytes matching `fsmp-directory::handlers_users::device_update_signing_bytes`.
pub fn device_update_signing_bytes(
    fqdn: &str,
    canonical_address: &str,
    devices: &[DeviceGrant],
    revocations: &[RevokeDevice],
    logical_time_s: u64,
) -> Result<Vec<u8>, String> {
    #[derive(Serialize)]
    struct Body<'a> {
        tag: &'static str,
        fqdn: &'a str,
        address: &'a str,
        devices: &'a [DeviceGrant],
        revocations: &'a [RevokeDevice],
        logical_time_s: u64,
    }
    cbor_encode(&Body {
        tag: "FSMP-V1-DEVICE-UPDATE",
        fqdn,
        address: canonical_address,
        devices,
        revocations,
        logical_time_s,
    })
    .map_err(|e| e.to_string())
}

/// Registers an additional `DeviceGrant` under the user's `user_root` on the Key Directory.
pub async fn register_device_on_directory(
    dir_url: &str,
    fqdn: &str,
    canonical: &str,
    user_root: &Ed25519Keypair,
    grant: &DeviceGrant,
    now: u64,
) -> Result<usize, String> {
    let devices = [grant.clone()];
    let revocations: [RevokeDevice; 0] = [];
    let msg = device_update_signing_bytes(fqdn, canonical, &devices, &revocations, now)?;
    let sig = user_root.sign(&msg);
    let client = fsmp_transport::build_http_client(15).map_err(|e| e.to_string())?;
    let resp = client
        .post(format!(
            "{}/v1/devices/update",
            dir_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({
            "address": canonical,
            "devices": devices,
            "revocations": revocations,
            "logical_time_s": now,
            "sig_by_user_root": sig,
        }))
        .send()
        .await
        .map_err(|e| format!("directory update failed: {e}"))?;
    if resp.status().as_u16() == 404 {
        return Err(DIRECTORY_USER_NOT_FOUND.to_string());
    }
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("directory device update rejected ({code}): {body}"));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("invalid directory response: {e}"))?;
    Ok(val["active_devices"].as_u64().unwrap_or(1) as usize)
}

/// Requests a fresh 72h `MembershipAttestation` for an `org_only` account via `user_root`.
pub async fn fetch_org_attestation_self_renew(
    dir_url: &str,
    fqdn: &str,
    canonical: &str,
    user_root: &Ed25519Keypair,
    now: u64,
) -> Result<MembershipAttestation, String> {
    #[derive(Serialize)]
    struct RenewBody<'a> {
        tag: &'static str,
        fqdn: &'a str,
        address: &'a str,
        timestamp_s: u64,
    }
    let msg = cbor_encode(&RenewBody {
        tag: "FSMP-V1-ATTEST-SELF-RENEW",
        fqdn,
        address: canonical,
        timestamp_s: now,
    })
    .map_err(|e| e.to_string())?;
    let sig = user_root.sign(&msg);
    let client = fsmp_transport::build_http_client(15).map_err(|e| e.to_string())?;
    let resp = client
        .post(format!(
            "{}/v1/attest/self-renew",
            dir_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({
            "address": canonical,
            "timestamp_s": now,
            "sig_by_user_root": sig,
        }))
        .send()
        .await
        .map_err(|e| format!("attestation self-renew failed: {e}"))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("attestation self-renew rejected ({code}): {body}"));
    }
    resp.json::<MembershipAttestation>()
        .await
        .map_err(|e| format!("invalid attestation json: {e}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PinBlobEnvelope {
    v: u8,
    params: Argon2Params,
    salt_hex: String,
    nonce_hex: String,
    ct_b64: String,
}

fn pin_pw(qr_secret: &[u8; 32], pin: &str) -> Zeroizing<Vec<u8>> {
    let mut pw = Vec::with_capacity(32 + 1 + pin.trim().len());
    pw.extend_from_slice(qr_secret);
    pw.push(b':');
    pw.extend_from_slice(pin.trim().as_bytes());
    Zeroizing::new(pw)
}

/// Seals a pairing bundle using Argon2id(qr_secret || ":" || pin) + XChaCha20-Poly1305.
pub fn seal_pin_blob(
    qr_secret: &[u8; 32],
    pin: &str,
    aad_tag: &str,
    blob_id: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let params = Argon2Params::production();
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<NONCE_SIZE>();
    let pw = pin_pw(qr_secret, pin);
    let key = derive_password_key(&pw, &salt, params).map_err(|e| e.to_string())?;
    let aad = format!("{aad_tag}:{}", hex::encode(blob_id));
    let ct = seal_xchacha(&key, &nonce, plaintext, aad.as_bytes()).map_err(|e| e.to_string())?;
    let env = PinBlobEnvelope {
        v: 1,
        params,
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        ct_b64: STANDARD.encode(ct),
    };
    serde_json::to_vec(&env).map_err(|e| e.to_string())
}

/// Opens a pairing bundle sealed with `seal_pin_blob`.
pub fn open_pin_blob(
    qr_secret: &[u8; 32],
    pin: &str,
    aad_tag: &str,
    blob_id: &[u8; 32],
    raw: &[u8],
) -> Result<Zeroizing<Vec<u8>>, String> {
    let env: PinBlobEnvelope =
        serde_json::from_slice(raw).map_err(|e| format!("invalid pairing envelope: {e}"))?;
    if env.v != 1 {
        return Err("unsupported pairing envelope version".to_string());
    }
    let salt_v = hex::decode(env.salt_hex.trim()).map_err(|e| e.to_string())?;
    let salt: [u8; 16] = salt_v.as_slice().try_into().map_err(|_| "invalid salt")?;
    let nonce_v = hex::decode(env.nonce_hex.trim()).map_err(|e| e.to_string())?;
    let nonce: [u8; NONCE_SIZE] = nonce_v.as_slice().try_into().map_err(|_| "invalid nonce")?;
    let ct = STANDARD
        .decode(env.ct_b64.trim())
        .map_err(|e| e.to_string())?;
    let pw = pin_pw(qr_secret, pin);
    let key = derive_password_key(&pw, &salt, env.params).map_err(|e| e.to_string())?;
    let aad = format!("{aad_tag}:{}", hex::encode(blob_id));
    open_xchacha(&key, &nonce, &ct, aad.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| "invalid PIN or corrupted pairing bundle".to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecretBlobEnvelope {
    v: u8,
    nonce_hex: String,
    ct_b64: String,
}

/// Seals a pairing request blob under `qr_secret` (XChaCha20-Poly1305).
pub fn seal_secret_blob(
    qr_secret: &[u8; 32],
    aad_tag: &str,
    blob_id: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let key = derive_key("FSMP-V1-PAIR-REQ-KEY", qr_secret);
    let nonce = random_bytes::<NONCE_SIZE>();
    let aad = format!("{aad_tag}:{}", hex::encode(blob_id));
    let ct = seal_xchacha(&key, &nonce, plaintext, aad.as_bytes()).map_err(|e| e.to_string())?;
    serde_json::to_vec(&SecretBlobEnvelope {
        v: 1,
        nonce_hex: hex::encode(nonce),
        ct_b64: STANDARD.encode(ct),
    })
    .map_err(|e| e.to_string())
}

/// Opens a pairing request blob sealed with `seal_secret_blob`.
pub fn open_secret_blob(
    qr_secret: &[u8; 32],
    aad_tag: &str,
    blob_id: &[u8; 32],
    raw: &[u8],
) -> Result<Vec<u8>, String> {
    let env: SecretBlobEnvelope =
        serde_json::from_slice(raw).map_err(|e| format!("invalid request envelope: {e}"))?;
    if env.v != 1 {
        return Err("unsupported request envelope version".to_string());
    }
    let nonce_v = hex::decode(env.nonce_hex.trim()).map_err(|e| e.to_string())?;
    let nonce: [u8; NONCE_SIZE] = nonce_v.as_slice().try_into().map_err(|_| "invalid nonce")?;
    let ct = STANDARD
        .decode(env.ct_b64.trim())
        .map_err(|e| e.to_string())?;
    let key = derive_key("FSMP-V1-PAIR-REQ-KEY", qr_secret);
    let aad = format!("{aad_tag}:{}", hex::encode(blob_id));
    open_xchacha(&key, &nonce, &ct, aad.as_bytes())
        .map_err(|_| "invalid pairing secret or corrupted request".to_string())
}

/// Uploads an opaque pairing blob to Blind Dropbox via OHTTP.
pub async fn upload_blob_ohttp(
    ohttp_url: &str,
    dbx_url: &str,
    blob_id: &[u8; 32],
    data: &[u8],
    allow_local: bool,
) -> Result<(), String> {
    let ssrf = if allow_local {
        SsrfPolicy::for_local_tests()
    } else {
        SsrfPolicy::default()
    };
    let cfg = OhttpTransport::fetch_config(ohttp_url, ssrf)
        .await
        .map_err(|e| format!("ohttp config failed: {e}"))?;
    let transport =
        OhttpTransport::new(ohttp_url.to_string(), cfg, ssrf).map_err(|e| e.to_string())?;
    let body = serde_json::to_vec(&serde_json::json!({
        "blob_id_hex": hex::encode(blob_id),
        "data_b64": STANDARD.encode(data),
    }))
    .map_err(|e| e.to_string())?;
    let url = format!("{}/v1/blobs", dbx_url.trim_end_matches('/'));
    let resp = transport
        .post_json(&url, &body)
        .await
        .map_err(|e| format!("ohttp blob upload failed: {e}"))?;
    if resp.status != 200 {
        return Err(format!("dropbox blob upload returned HTTP {}", resp.status));
    }
    Ok(())
}

/// Fetches an opaque pairing blob from Blind Dropbox via OHTTP (`Ok(None)` on HTTP 404).
pub async fn fetch_blob_ohttp(
    ohttp_url: &str,
    dbx_url: &str,
    blob_id: &[u8; 32],
    allow_local: bool,
) -> Result<Option<Vec<u8>>, String> {
    let ssrf = if allow_local {
        SsrfPolicy::for_local_tests()
    } else {
        SsrfPolicy::default()
    };
    let cfg = OhttpTransport::fetch_config(ohttp_url, ssrf)
        .await
        .map_err(|e| format!("ohttp config failed: {e}"))?;
    let transport =
        OhttpTransport::new(ohttp_url.to_string(), cfg, ssrf).map_err(|e| e.to_string())?;
    let url = format!(
        "{}/v1/blobs/{}",
        dbx_url.trim_end_matches('/'),
        hex::encode(blob_id)
    );
    let resp = transport
        .get_bytes(&url)
        .await
        .map_err(|e| format!("ohttp blob fetch failed: {e}"))?;
    if resp.status == 404 {
        return Ok(None);
    }
    if resp.status != 200 {
        return Err(format!("dropbox blob fetch returned HTTP {}", resp.status));
    }
    let val: serde_json::Value =
        serde_json::from_slice(&resp.body).map_err(|e| format!("invalid blob json: {e}"))?;
    let b64 = val["data_b64"].as_str().ok_or("missing data_b64 field")?;
    STANDARD
        .decode(b64.trim())
        .map(Some)
        .map_err(|e| format!("invalid data_b64: {e}"))
}

/// Saves `user_root` and persists a newly paired/recovered `BridgeProfile`.
pub fn install_account_profile(
    rt: &AppRuntime,
    user_root: &Ed25519Keypair,
    prof: BridgeProfile,
    self_card_uri: Option<String>,
) -> Result<(), String> {
    if rt.find_account(&prof.address).is_some() {
        return Err("account already exists on this device".to_string());
    }
    rt.save_user_root_vault(&prof.address, user_root)?;
    {
        let mut g = rt
            .accounts
            .lock()
            .map_err(|_| "lock poisoned".to_string())?;
        if let Some(uri) = self_card_uri {
            g.self_card_uris.insert(prof.address.clone(), uri);
        }
        g.accounts.push(prof);
        rt.save_accounts(&g)?;
    }
    rt.poll_notify.notify_one();
    Ok(())
}

/// Parses a 32-byte Ed25519 seed encoded as hex.
pub fn decode_seed_32(seed_hex: &str) -> Result<Ed25519Keypair, String> {
    let raw = Zeroizing::new(hex::decode(seed_hex.trim()).map_err(|e| e.to_string())?);
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "invalid user_root seed length".to_string())?;
    Ok(Ed25519Keypair::from_seed(arr))
}

/// Parses a 32-byte blob id encoded as hex.
pub fn decode_hex_32(raw_hex: &str, name: &str) -> Result<[u8; 32], String> {
    let raw = hex::decode(raw_hex.trim()).map_err(|_| format!("invalid {name}"))?;
    raw.as_slice()
        .try_into()
        .map_err(|_| format!("{name} must be 32 bytes"))
}
