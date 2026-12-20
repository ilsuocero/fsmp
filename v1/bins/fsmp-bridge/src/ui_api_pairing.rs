//! Option A bidirectional QR device pairing — Direction 1 (Desktop -> Phone)
//! and shared pairing helpers. Direction 2 lives in `ui_api_pairing_rx`.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fsmp_crypto::{random_bytes, Ed25519Keypair, XWingKeypair};
use fsmp_identity::{ContactCard, DeviceGrant, DomainPolicy, FsmpAddress, MembershipAttestation};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    app_state::{render_qr_svg, AppRuntime},
    config::BridgeProfile,
    pairing_crypto::{
        decode_hex_32, decode_seed_32, fetch_blob_ohttp, generate_pin_6, install_account_profile,
        open_pin_blob, register_device_on_directory, seal_pin_blob, upload_blob_ohttp,
    },
    ui_api::{err_json, now_s, require_auth},
};

pub(crate) const PAIRING_TTL_S: u64 = 300;
pub(crate) const DEFAULT_DBX_URL: &str = "https://dbx.fsmpmail.me";
pub(crate) const DEFAULT_OHTTP_URL: &str = "https://ohttp.fsmpmail.me";

#[derive(Debug, Serialize, Deserialize)]
struct PairInUri {
    v: u8,
    dbx: String,
    ohttp: String,
    id: String,
    k: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct PairingExportBundle {
    version: u8,
    address: String,
    domain_policy: Option<DomainPolicy>,
    directory_url: Option<String>,
    dropbox_url: String,
    ohttp_relay_url: String,
    device_id: [u8; 16],
    device_sign_seed_hex: String,
    device_spk_sk_hex: String,
    device_grant: DeviceGrant,
    membership_attestation: Option<MembershipAttestation>,
    user_root_seed_hex: String,
    self_card_uri: Option<String>,
}

pub(crate) fn update_self_cert_card(
    rt: &AppRuntime,
    prof: &BridgeProfile,
    user_root: &Ed25519Keypair,
    new_grant: &DeviceGrant,
    now: u64,
) -> Result<Option<String>, String> {
    let parsed = FsmpAddress::parse(&prof.address).map_err(|e| e.to_string())?;
    let FsmpAddress::SelfCertifying { local, hint, .. } = parsed else {
        return Ok(None);
    };
    let card = ContactCard::issue(
        user_root,
        &local,
        hint.as_deref(),
        vec![prof.device_grant.clone(), new_grant.clone()],
        vec![prof.dropbox_url.clone()],
        now,
        now + 365 * 86_400,
    )
    .map_err(|e| e.to_string())?;
    let uri = card.to_uri().map_err(|e| e.to_string())?;
    let mut g = rt
        .accounts
        .lock()
        .map_err(|_| "lock poisoned".to_string())?;
    g.self_card_uris.insert(prof.address.clone(), uri.clone());
    rt.save_accounts(&g)?;
    Ok(Some(uri))
}

pub(crate) fn decode_qr_secret(b64: &str) -> Result<[u8; 32], String> {
    let raw = URL_SAFE_NO_PAD
        .decode(b64.trim())
        .map_err(|_| "invalid pairing key".to_string())?;
    raw.as_slice()
        .try_into()
        .map_err(|_| "pairing key must be 32 bytes".to_string())
}

#[derive(Debug, Deserialize)]
pub struct ExportStartReq {
    pub address: String,
}

/// Direction 1 (Desktop -> Phone): creates a fresh device grant, registers it on the
/// directory, uploads a PIN-encrypted bundle via OHTTP, and emits QR + 6-digit PIN.
pub async fn export_start(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<ExportStartReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let prof = rt
        .find_account(&req.address)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "account not found"))?;
    let user_root = rt
        .load_user_root_kp(&prof.address)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let now = now_s();
    let new_dev_id = random_bytes::<16>();
    let new_dev_sign = Ed25519Keypair::generate();
    let new_dev_spk = XWingKeypair::generate()
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let new_grant = DeviceGrant::issue(
        &user_root,
        new_dev_id,
        new_dev_sign.public_key(),
        new_dev_spk.public_key(),
        prof.dropbox_url.clone(),
        now,
        now + 365 * 86_400,
    )
    .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;

    let self_card_uri = if let Some(dir_url) = &prof.directory_url {
        let parsed = FsmpAddress::parse(&prof.address)
            .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
        let fqdn = parsed
            .fqdn()
            .ok_or_else(|| err_json(StatusCode::BAD_REQUEST, "missing domain fqdn"))?;
        register_device_on_directory(dir_url, fqdn, &prof.address, &user_root, &new_grant, now)
            .await
            .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e))?;
        None
    } else {
        update_self_cert_card(&rt, &prof, &user_root, &new_grant, now)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?
    };

    let bundle = PairingExportBundle {
        version: 1,
        address: prof.address.clone(),
        domain_policy: prof.domain_policy,
        directory_url: prof.directory_url.clone(),
        dropbox_url: prof.dropbox_url.clone(),
        ohttp_relay_url: prof.ohttp_relay_url.clone(),
        device_id: new_dev_id,
        device_sign_seed_hex: hex::encode(new_dev_sign.seed_bytes()),
        device_spk_sk_hex: hex::encode(&*new_dev_spk.to_secret_bytes()),
        device_grant: new_grant,
        membership_attestation: prof.membership_attestation.clone(),
        user_root_seed_hex: hex::encode(user_root.seed_bytes()),
        self_card_uri,
    };
    let bundle_bytes = Zeroizing::new(
        serde_json::to_vec(&bundle)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?,
    );
    let blob_id = random_bytes::<32>();
    let qr_secret = random_bytes::<32>();
    let pin = generate_pin_6();
    let sealed = seal_pin_blob(
        &qr_secret,
        &pin,
        "FSMP-V1-PAIR-EXPORT",
        &blob_id,
        &bundle_bytes,
    )
    .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    upload_blob_ohttp(
        &prof.ohttp_relay_url,
        &prof.dropbox_url,
        &blob_id,
        &sealed,
        rt.allow_local,
    )
    .await
    .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e))?;

    let uri_payload = PairInUri {
        v: 1,
        dbx: prof.dropbox_url.clone(),
        ohttp: prof.ohttp_relay_url.clone(),
        id: hex::encode(blob_id),
        k: URL_SAFE_NO_PAD.encode(qr_secret),
    };
    let uri_json = serde_json::to_vec(&uri_payload)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let pairing_uri = format!("fsmp1://pair-in/{}", URL_SAFE_NO_PAD.encode(uri_json));
    let qr_svg = render_qr_svg(&pairing_uri).ok();
    Ok(Json(serde_json::json!({
        "ok": true,
        "address": prof.address,
        "pairing_uri": pairing_uri,
        "qr_svg": qr_svg,
        "pin": pin,
        "expires_in_s": PAIRING_TTL_S,
    })))
}

#[derive(Debug, Deserialize)]
pub struct ImportPairingReq {
    pub pairing_uri: String,
    pub pin: String,
}

/// Direction 1 receiver (Phone): imports a `fsmp1://pair-in/...` bundle using the 6-digit PIN.
pub async fn import_pairing(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<ImportPairingReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let pin = req.pin.trim();
    if pin.is_empty() {
        return Err(err_json(StatusCode::BAD_REQUEST, "pairing PIN is required"));
    }
    let b64 = req
        .pairing_uri
        .trim()
        .strip_prefix("fsmp1://pair-in/")
        .ok_or_else(|| err_json(StatusCode::BAD_REQUEST, "invalid fsmp1://pair-in/ URI"))?;
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let info: PairInUri = serde_json::from_slice(&raw)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let blob_id =
        decode_hex_32(&info.id, "blob_id").map_err(|e| err_json(StatusCode::BAD_REQUEST, &e))?;
    let qr_secret = decode_qr_secret(&info.k).map_err(|e| err_json(StatusCode::BAD_REQUEST, &e))?;

    let ct = fetch_blob_ohttp(&info.ohttp, &info.dbx, &blob_id, rt.allow_local)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e))?
        .ok_or_else(|| {
            err_json(
                StatusCode::BAD_GATEWAY,
                "pairing bundle not found or expired",
            )
        })?;
    let plain = open_pin_blob(&qr_secret, pin, "FSMP-V1-PAIR-EXPORT", &blob_id, &ct)
        .map_err(|e| err_json(StatusCode::UNAUTHORIZED, &e))?;
    let bundle: PairingExportBundle = serde_json::from_slice(&plain)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let user_root = decode_seed_32(&bundle.user_root_seed_hex)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e))?;
    let now = now_s();
    bundle
        .device_grant
        .verify(&user_root.public_key(), now)
        .map_err(|e| {
            err_json(
                StatusCode::BAD_REQUEST,
                &format!("invalid device grant: {e}"),
            )
        })?;

    let prof = BridgeProfile {
        address: bundle.address.clone(),
        device_id: bundle.device_id,
        user_root_pk: user_root.public_key(),
        device_sign_seed_hex: bundle.device_sign_seed_hex,
        device_spk_sk_hex: bundle.device_spk_sk_hex,
        device_grant: bundle.device_grant,
        membership_attestation: bundle.membership_attestation,
        dropbox_url: bundle.dropbox_url,
        ohttp_relay_url: bundle.ohttp_relay_url,
        directory_url: bundle.directory_url,
        domain_policy: bundle.domain_policy,
        local_password: hex::encode(random_bytes::<12>()),
        vault_master_key_hex: hex::encode(random_bytes::<32>()),
        next_otk_id: 1,
    };
    install_account_profile(&rt, &user_root, prof, bundle.self_card_uri)
        .map_err(|e| err_json(StatusCode::CONFLICT, &e))?;
    Ok(Json(
        serde_json::json!({ "ok": true, "address": bundle.address }),
    ))
}
