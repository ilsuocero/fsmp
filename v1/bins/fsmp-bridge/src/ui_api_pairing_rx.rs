//! Option A bidirectional QR device pairing — Direction 2 (Phone -> Desktop).
//! Desktop ALWAYS emits the QR code; Phone scans it and authorizes Desktop's own public keys.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fsmp_crypto::{random_bytes, Ed25519Keypair, Ed25519PublicKey, XWingKeypair, XWingPublicKey};
use fsmp_identity::{DeviceGrant, DomainPolicy, FsmpAddress, MembershipAttestation};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{
    app_state::{render_qr_svg, AppRuntime, PendingReceiveSession},
    config::BridgeProfile,
    pairing_crypto::{
        decode_hex_32, decode_seed_32, fetch_blob_ohttp, generate_pin_6, install_account_profile,
        open_pin_blob, open_secret_blob, register_device_on_directory, seal_pin_blob,
        seal_secret_blob, upload_blob_ohttp,
    },
    ui_api::{err_json, now_s, require_auth},
    ui_api_pairing::{
        decode_qr_secret, update_self_cert_card, DEFAULT_DBX_URL, DEFAULT_OHTTP_URL, PAIRING_TTL_S,
    },
};

#[derive(Debug, Serialize, Deserialize)]
struct PairDesktopUri {
    v: u8,
    dbx: String,
    ohttp: String,
    req: String,
    resp: String,
    k: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct DesktopPubRequest {
    v: u8,
    device_id: [u8; 16],
    device_sign_pk: Ed25519PublicKey,
    device_spk_pk: XWingPublicKey,
}

#[derive(Debug, Serialize, Deserialize)]
struct DesktopPairingReply {
    version: u8,
    address: String,
    domain_policy: Option<DomainPolicy>,
    directory_url: Option<String>,
    dropbox_url: String,
    ohttp_relay_url: String,
    device_grant: DeviceGrant,
    membership_attestation: Option<MembershipAttestation>,
    user_root_seed_hex: String,
    self_card_uri: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ReceiveStartReq {
    pub dropbox_url: Option<String>,
    pub ohttp_url: Option<String>,
}

/// Direction 2 emitter (Desktop): generates Desktop's OWN fresh device keys, uploads only
/// public keys via OHTTP, and emits the QR + 6-digit PIN for the Phone to scan.
pub async fn receive_start(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<ReceiveStartReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let dropbox_url = req
        .dropbox_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_DBX_URL.to_string())
        .trim_end_matches('/')
        .to_string();
    let ohttp_url = req
        .ohttp_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_OHTTP_URL.to_string())
        .trim_end_matches('/')
        .to_string();

    let dev_id = random_bytes::<16>();
    let dev_sign = Ed25519Keypair::generate();
    let dev_spk = XWingKeypair::generate()
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let pub_req = DesktopPubRequest {
        v: 1,
        device_id: dev_id,
        device_sign_pk: dev_sign.public_key(),
        device_spk_pk: dev_spk.public_key(),
    };
    let pub_bytes = serde_json::to_vec(&pub_req)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let req_blob_id = random_bytes::<32>();
    let resp_blob_id = random_bytes::<32>();
    let qr_secret = random_bytes::<32>();
    let pin = generate_pin_6();
    let sealed_req = seal_secret_blob(&qr_secret, "FSMP-V1-PAIR-REQ", &req_blob_id, &pub_bytes)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    upload_blob_ohttp(
        &ohttp_url,
        &dropbox_url,
        &req_blob_id,
        &sealed_req,
        rt.allow_local,
    )
    .await
    .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e))?;

    let now = now_s();
    let session = PendingReceiveSession {
        created_at_s: now,
        expires_at_s: now + PAIRING_TTL_S,
        dropbox_url: dropbox_url.clone(),
        ohttp_url: ohttp_url.clone(),
        resp_blob_id,
        qr_secret,
        pin: pin.clone(),
        device_id: dev_id,
        device_sign_seed: Zeroizing::new(*dev_sign.seed_bytes()),
        device_spk_sk: Zeroizing::new(dev_spk.to_secret_bytes().to_vec()),
        device_spk_pk: dev_spk.public_key(),
    };
    {
        let mut g = rt
            .pending_receive
            .lock()
            .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
        *g = Some(session);
    }

    let uri_payload = PairDesktopUri {
        v: 1,
        dbx: dropbox_url,
        ohttp: ohttp_url,
        req: hex::encode(req_blob_id),
        resp: hex::encode(resp_blob_id),
        k: URL_SAFE_NO_PAD.encode(qr_secret),
    };
    let uri_json = serde_json::to_vec(&uri_payload)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let pairing_uri = format!("fsmp1://pair-desktop/{}", URL_SAFE_NO_PAD.encode(uri_json));
    let qr_svg = render_qr_svg(&pairing_uri).ok();
    Ok(Json(serde_json::json!({
        "ok": true,
        "pairing_uri": pairing_uri,
        "qr_svg": qr_svg,
        "pin": pin,
        "expires_in_s": PAIRING_TTL_S,
    })))
}

#[derive(Debug, Deserialize)]
pub struct FulfillDesktopReq {
    pub address: String,
    pub pairing_uri: String,
    pub pin: String,
}

/// Direction 2 authorizer (Phone): scans Desktop's QR + PIN, signs a `DeviceGrant` for
/// Desktop's own public keys, registers it on the directory, and posts the encrypted reply.
pub async fn fulfill_desktop(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<FulfillDesktopReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let pin = req.pin.trim();
    if pin.is_empty() {
        return Err(err_json(StatusCode::BAD_REQUEST, "pairing PIN is required"));
    }
    let prof = rt
        .find_account(&req.address)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "account not found"))?;
    let user_root = rt
        .load_user_root_kp(&prof.address)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let b64 = req
        .pairing_uri
        .trim()
        .strip_prefix("fsmp1://pair-desktop/")
        .ok_or_else(|| err_json(StatusCode::BAD_REQUEST, "invalid fsmp1://pair-desktop/ URI"))?;
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let info: PairDesktopUri = serde_json::from_slice(&raw)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let req_blob_id = decode_hex_32(&info.req, "req_blob_id")
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e))?;
    let resp_blob_id = decode_hex_32(&info.resp, "resp_blob_id")
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e))?;
    let qr_secret = decode_qr_secret(&info.k).map_err(|e| err_json(StatusCode::BAD_REQUEST, &e))?;

    let req_ct = fetch_blob_ohttp(&info.ohttp, &info.dbx, &req_blob_id, rt.allow_local)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e))?
        .ok_or_else(|| err_json(StatusCode::BAD_GATEWAY, "desktop pairing request not found"))?;
    let pub_raw = open_secret_blob(&qr_secret, "FSMP-V1-PAIR-REQ", &req_blob_id, &req_ct)
        .map_err(|e| err_json(StatusCode::UNAUTHORIZED, &e))?;
    let pub_req: DesktopPubRequest = serde_json::from_slice(&pub_raw)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;

    let now = now_s();
    let grant = DeviceGrant::issue(
        &user_root,
        pub_req.device_id,
        pub_req.device_sign_pk,
        pub_req.device_spk_pk,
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
        register_device_on_directory(dir_url, fqdn, &prof.address, &user_root, &grant, now)
            .await
            .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e))?;
        None
    } else {
        update_self_cert_card(&rt, &prof, &user_root, &grant, now)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?
    };

    let reply = DesktopPairingReply {
        version: 1,
        address: prof.address.clone(),
        domain_policy: prof.domain_policy,
        directory_url: prof.directory_url.clone(),
        dropbox_url: prof.dropbox_url.clone(),
        ohttp_relay_url: prof.ohttp_relay_url.clone(),
        device_grant: grant,
        membership_attestation: prof.membership_attestation.clone(),
        user_root_seed_hex: hex::encode(user_root.seed_bytes()),
        self_card_uri,
    };
    let reply_bytes = Zeroizing::new(
        serde_json::to_vec(&reply)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?,
    );
    let sealed_reply = seal_pin_blob(
        &qr_secret,
        pin,
        "FSMP-V1-PAIR-RESP",
        &resp_blob_id,
        &reply_bytes,
    )
    .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    upload_blob_ohttp(
        &info.ohttp,
        &info.dbx,
        &resp_blob_id,
        &sealed_reply,
        rt.allow_local,
    )
    .await
    .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e))?;
    Ok(Json(
        serde_json::json!({ "ok": true, "address": prof.address }),
    ))
}

/// Direction 2 poller (Desktop): checks Blind Dropbox for Phone's encrypted reply.
pub async fn receive_poll(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let now = now_s();
    let snap = {
        let mut g = rt
            .pending_receive
            .lock()
            .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
        match g.as_ref() {
            None => return Ok(Json(serde_json::json!({ "status": "idle" }))),
            Some(s) if now > s.expires_at_s => {
                *g = None;
                return Ok(Json(serde_json::json!({ "status": "expired" })));
            }
            Some(s) => (
                s.expires_at_s,
                s.dropbox_url.clone(),
                s.ohttp_url.clone(),
                s.resp_blob_id,
                s.qr_secret,
                s.pin.clone(),
                s.device_id,
                s.device_sign_seed.clone(),
                s.device_spk_sk.clone(),
                s.device_spk_pk.clone(),
            ),
        }
    };
    let (exp, dbx, ohttp, resp_id, qr_secret, pin, dev_id, sign_seed, spk_sk, spk_pk) = snap;
    let Some(ct) = fetch_blob_ohttp(&ohttp, &dbx, &resp_id, rt.allow_local)
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e))?
    else {
        return Ok(Json(serde_json::json!({
            "status": "waiting",
            "remaining_s": exp.saturating_sub(now),
        })));
    };
    let plain = open_pin_blob(&qr_secret, &pin, "FSMP-V1-PAIR-RESP", &resp_id, &ct)
        .map_err(|e| err_json(StatusCode::UNAUTHORIZED, &e))?;
    let reply: DesktopPairingReply = serde_json::from_slice(&plain)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let user_root = decode_seed_32(&reply.user_root_seed_hex)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e))?;
    reply
        .device_grant
        .verify(&user_root.public_key(), now)
        .map_err(|e| {
            err_json(
                StatusCode::BAD_REQUEST,
                &format!("invalid device grant: {e}"),
            )
        })?;
    if reply.device_grant.device_id != dev_id || reply.device_grant.device_xwing_pk != spk_pk {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            "reply grant does not match desktop keys",
        ));
    }
    let prof = BridgeProfile {
        address: reply.address.clone(),
        device_id: dev_id,
        user_root_pk: user_root.public_key(),
        device_sign_seed_hex: hex::encode(*sign_seed),
        device_spk_sk_hex: hex::encode(spk_sk.as_slice()),
        device_grant: reply.device_grant,
        membership_attestation: reply.membership_attestation,
        dropbox_url: reply.dropbox_url,
        ohttp_relay_url: reply.ohttp_relay_url,
        directory_url: reply.directory_url,
        domain_policy: reply.domain_policy,
        local_password: hex::encode(random_bytes::<12>()),
        vault_master_key_hex: hex::encode(random_bytes::<32>()),
        next_otk_id: 1,
    };
    install_account_profile(&rt, &user_root, prof, reply.self_card_uri)
        .map_err(|e| err_json(StatusCode::CONFLICT, &e))?;
    if let Ok(mut g) = rt.pending_receive.lock() {
        *g = None;
    }
    Ok(Json(
        serde_json::json!({ "status": "completed", "address": reply.address }),
    ))
}

/// Cancels any active Desktop pairing receive session.
pub async fn receive_cancel(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let mut g = rt
        .pending_receive
        .lock()
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    *g = None;
    Ok(Json(serde_json::json!({ "ok": true })))
}
