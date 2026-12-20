//! Authenticated loopback REST API for accounts, messages, onboarding, and QR cards.

use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use fsmp_crypto::{cbor_encode, random_bytes, Ed25519Keypair, XWingKeypair};
use fsmp_identity::{ContactCard, DeviceGrant, DomainPolicy, FsmpAddress, MembershipAttestation};
use serde::{Deserialize, Serialize};

use crate::{
    app_state::{render_qr_svg, AppRuntime},
    config::BridgeProfile,
};

pub(crate) fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) fn err_json(code: StatusCode, msg: &str) -> (StatusCode, Json<serde_json::Value>) {
    (code, Json(serde_json::json!({ "error": msg })))
}

pub(crate) fn require_auth(
    headers: &HeaderMap,
    expected: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let ok = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(|tok| fsmp_crypto::ct_eq(tok.as_bytes(), expected.as_bytes()))
        .unwrap_or(false);
    if ok {
        Ok(())
    } else {
        Err(err_json(StatusCode::UNAUTHORIZED, "unauthorized"))
    }
}

pub(crate) fn sign_register(
    user_root: &Ed25519Keypair,
    fqdn: &str,
    canonical_address: &str,
    logical_time_s: u64,
) -> Result<fsmp_crypto::Ed25519Signature, String> {
    #[derive(Serialize)]
    struct Body<'a> {
        tag: &'static str,
        fqdn: &'a str,
        address: &'a str,
        user_root_pk: &'a fsmp_crypto::Ed25519PublicKey,
        logical_time_s: u64,
    }
    let pk = user_root.public_key();
    let msg = cbor_encode(&Body {
        tag: "FSMP-V1-OPEN-REGISTER",
        fqdn,
        address: canonical_address,
        user_root_pk: &pk,
        logical_time_s,
    })
    .map_err(|e| e.to_string())?;
    Ok(user_root.sign(&msg))
}

pub async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "ok": true, "version": env!("CARGO_PKG_VERSION") }))
}

pub async fn get_status(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let (profiles, cards) = {
        let g = rt
            .accounts
            .lock()
            .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
        (g.accounts.clone(), g.self_card_uris.clone())
    };
    let mut accounts_json = Vec::with_capacity(profiles.len());
    for p in &profiles {
        let (
            inbox_count,
            unread_count,
            outbox_count,
            outbox_sending_count,
            outbox_failed_count,
            sent_count,
            archive_count,
            trash_count,
        ) = match rt.open_account_db(p) {
            Ok(db) => {
                let inbox = db.list_folder("INBOX").unwrap_or_default();
                let unread = inbox.iter().filter(|(_, m)| !m.read).count();
                let ob = db.list_folder("Outbox").unwrap_or_default();
                let failed = ob
                    .iter()
                    .filter(|(_, m)| matches!(&m.trust_status, fsmp_identity::SenderTrustStatus::Unverified { reason } if reason.starts_with("outbox-failed")))
                    .count();
                let sent = db.count_folder("Sent").unwrap_or(0) as usize;
                let archive = db.count_folder("Archive").unwrap_or(0) as usize;
                let trash = db.count_folder("Trash").unwrap_or(0) as usize;
                (
                    inbox.len(),
                    unread,
                    ob.len(),
                    ob.len() - failed,
                    failed,
                    sent,
                    archive,
                    trash,
                )
            }
            Err(_) => (0, 0, 0, 0, 0, 0, 0, 0),
        };
        let card_uri = cards.get(&p.address).cloned();
        let card_qr = card_uri.as_deref().and_then(|u| render_qr_svg(u).ok());
        let policy = match p.domain_policy {
            Some(DomainPolicy::OrgOnly) => "org_only",
            Some(DomainPolicy::OpenProvider) => "open_provider",
            None => "self_cert",
        };
        accounts_json.push(serde_json::json!({
            "address": p.address,
            "policy": policy,
            "directory_url": p.directory_url,
            "dropbox_url": p.dropbox_url,
            "ohttp_relay_url": p.ohttp_relay_url,
            "local_password": p.local_password,
            "attestation_expires_at_s": p.membership_attestation.as_ref().map(|a| a.expires_at_s),
            "inbox_count": inbox_count,
            "unread_count": unread_count,
            "outbox_count": outbox_count,
            "outbox_sending_count": outbox_sending_count,
            "outbox_failed_count": outbox_failed_count,
            "sent_count": sent_count,
            "archive_count": archive_count,
            "trash_count": trash_count,
            "self_card_uri": card_uri,
            "self_card_qr_svg": card_qr,
        }));
    }
    Ok(Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "shell": rt.shell_kind,
        "imap_addr": rt.imap_addr.to_string(),
        "smtp_addr": rt.smtp_addr.to_string(),
        "accounts": accounts_json
    })))
}

#[derive(Debug, Deserialize)]
pub struct CreateOpenReq {
    pub local: String,
    pub domain: String,
    pub dropbox_url: Option<String>,
    pub ohttp_url: Option<String>,
}

pub async fn create_open_account(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<CreateOpenReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let domain = req.domain.trim().to_ascii_lowercase();
    let local = req.local.trim().to_ascii_lowercase();
    let raw_addr = format!("{local}@{domain}.fsmp.alt");
    let parsed = FsmpAddress::parse(&raw_addr)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let canonical = parsed.canonical();
    if rt.find_account(&canonical).is_some() {
        return Err(err_json(StatusCode::CONFLICT, "account already exists"));
    }
    let dir_url = format!("https://dir.{domain}");
    let dbx_url = req
        .dropbox_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("https://dbx.{domain}"));
    let ohttp_url = req
        .ohttp_url
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("https://ohttp.{domain}"));

    let now = now_s();
    let user_root = Ed25519Keypair::generate();
    let dev_sign = Ed25519Keypair::generate();
    let dev_spk = XWingKeypair::generate()
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let dev_id = random_bytes::<16>();
    let grant = DeviceGrant::issue(
        &user_root,
        dev_id,
        dev_sign.public_key(),
        dev_spk.public_key(),
        dbx_url.clone(),
        now,
        now + 365 * 86_400,
    )
    .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let reg_sig = sign_register(&user_root, &domain, &canonical, now)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e))?;
    let client = fsmp_transport::build_http_client(15)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let resp = client
        .post(format!("{}/v1/register", dir_url.trim_end_matches('/')))
        .json(&serde_json::json!({
            "address": canonical,
            "user_root_pk": user_root.public_key(),
            "devices": [grant],
            "logical_time_s": now,
            "register_sig": reg_sig
        }))
        .send()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(err_json(
            StatusCode::BAD_GATEWAY,
            &format!("directory rejected ({code}): {body}"),
        ));
    }

    rt.save_user_root_vault(&canonical, &user_root)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let local_pw = hex::encode(random_bytes::<12>());
    let prof = BridgeProfile {
        address: canonical.clone(),
        device_id: dev_id,
        user_root_pk: user_root.public_key(),
        device_sign_seed_hex: hex::encode(dev_sign.seed_bytes()),
        device_spk_sk_hex: hex::encode(&*dev_spk.to_secret_bytes()),
        device_grant: grant,
        membership_attestation: None,
        dropbox_url: dbx_url,
        ohttp_relay_url: ohttp_url,
        directory_url: Some(dir_url),
        domain_policy: Some(DomainPolicy::OpenProvider),
        local_password: local_pw,
        vault_master_key_hex: hex::encode(random_bytes::<32>()),
        next_otk_id: 1,
    };
    {
        let mut g = rt
            .accounts
            .lock()
            .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
        g.accounts.push(prof);
        rt.save_accounts(&g)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    }
    rt.poll_notify.notify_one();
    Ok(Json(
        serde_json::json!({ "ok": true, "address": canonical }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct ActivateInviteReq {
    pub invite_uri: String,
}

#[derive(Debug, Deserialize)]
struct InvitePayload {
    fqdn: String,
    address: String,
    dir_url: String,
    dbx_url: String,
    ohttp_url: String,
    code: String,
}

pub async fn activate_invite_account(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<ActivateInviteReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let b64 = req
        .invite_uri
        .trim()
        .strip_prefix("fsmp1://invite/")
        .ok_or_else(|| err_json(StatusCode::BAD_REQUEST, "invalid fsmp1://invite/ URI"))?;
    let raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let inv: InvitePayload = serde_json::from_slice(&raw)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let parsed = FsmpAddress::parse(&inv.address)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let canonical = parsed.canonical();
    if rt.find_account(&canonical).is_some() {
        return Err(err_json(StatusCode::CONFLICT, "account already exists"));
    }

    let now = now_s();
    let user_root = Ed25519Keypair::generate();
    let dev_sign = Ed25519Keypair::generate();
    let dev_spk = XWingKeypair::generate()
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let dev_id = random_bytes::<16>();
    let grant = DeviceGrant::issue(
        &user_root,
        dev_id,
        dev_sign.public_key(),
        dev_spk.public_key(),
        inv.dbx_url.clone(),
        now,
        now + 365 * 86_400,
    )
    .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let reg_sig = sign_register(&user_root, &inv.fqdn, &canonical, now)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e))?;

    let client = fsmp_transport::build_http_client(15)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let resp = client
        .post(format!(
            "{}/v1/register-invited",
            inv.dir_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({
            "invite_code": inv.code,
            "address": canonical,
            "user_root_pk": user_root.public_key(),
            "devices": [grant],
            "logical_time_s": now,
            "register_sig": reg_sig
        }))
        .send()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    if !resp.status().is_success() {
        let code = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(err_json(
            StatusCode::BAD_GATEWAY,
            &format!("invite activation rejected ({code}): {body}"),
        ));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;
    let att: MembershipAttestation = serde_json::from_value(val["attestation"].clone())
        .map_err(|e| err_json(StatusCode::BAD_GATEWAY, &e.to_string()))?;

    rt.save_user_root_vault(&canonical, &user_root)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let prof = BridgeProfile {
        address: canonical.clone(),
        device_id: dev_id,
        user_root_pk: user_root.public_key(),
        device_sign_seed_hex: hex::encode(dev_sign.seed_bytes()),
        device_spk_sk_hex: hex::encode(&*dev_spk.to_secret_bytes()),
        device_grant: grant,
        membership_attestation: Some(att),
        dropbox_url: inv.dbx_url,
        ohttp_relay_url: inv.ohttp_url,
        directory_url: Some(inv.dir_url),
        domain_policy: Some(DomainPolicy::OrgOnly),
        local_password: hex::encode(random_bytes::<12>()),
        vault_master_key_hex: hex::encode(random_bytes::<32>()),
        next_otk_id: 1,
    };
    {
        let mut g = rt
            .accounts
            .lock()
            .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
        g.accounts.push(prof);
        rt.save_accounts(&g)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    }
    rt.poll_notify.notify_one();
    Ok(Json(
        serde_json::json!({ "ok": true, "address": canonical }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CreateSelfCertReq {
    pub local: String,
    pub hint: Option<String>,
    pub dropbox_url: String,
    pub ohttp_url: String,
}

pub async fn create_self_cert_account(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<CreateSelfCertReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let now = now_s();
    let user_root = Ed25519Keypair::generate();
    let dev_sign = Ed25519Keypair::generate();
    let dev_spk = XWingKeypair::generate()
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let dev_id = random_bytes::<16>();
    let dbx_url = req.dropbox_url.trim().trim_end_matches('/').to_string();
    let ohttp_url = req.ohttp_url.trim().trim_end_matches('/').to_string();
    let grant = DeviceGrant::issue(
        &user_root,
        dev_id,
        dev_sign.public_key(),
        dev_spk.public_key(),
        dbx_url.clone(),
        now,
        now + 365 * 86_400,
    )
    .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let hint_ref = req.hint.as_deref().filter(|s| !s.trim().is_empty());
    let card = ContactCard::issue(
        &user_root,
        req.local.trim(),
        hint_ref,
        vec![grant.clone()],
        vec![dbx_url.clone()],
        now,
        now + 365 * 86_400,
    )
    .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let uri = card
        .to_uri()
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let qr_svg = render_qr_svg(&uri).ok();

    rt.save_user_root_vault(&card.address, &user_root)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let prof = BridgeProfile {
        address: card.address.clone(),
        device_id: dev_id,
        user_root_pk: user_root.public_key(),
        device_sign_seed_hex: hex::encode(dev_sign.seed_bytes()),
        device_spk_sk_hex: hex::encode(&*dev_spk.to_secret_bytes()),
        device_grant: grant,
        membership_attestation: None,
        dropbox_url: dbx_url,
        ohttp_relay_url: ohttp_url,
        directory_url: None,
        domain_policy: None,
        local_password: hex::encode(random_bytes::<12>()),
        vault_master_key_hex: hex::encode(random_bytes::<32>()),
        next_otk_id: 1,
    };
    {
        let mut g = rt
            .accounts
            .lock()
            .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
        g.accounts.push(prof);
        g.self_card_uris.insert(card.address.clone(), uri.clone());
        rt.save_accounts(&g)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    }
    rt.poll_notify.notify_one();
    Ok(Json(serde_json::json!({
        "ok": true,
        "address": card.address,
        "card_uri": uri,
        "qr_svg": qr_svg
    })))
}

#[derive(Debug, Deserialize)]
pub struct DeleteAccountReq {
    pub address: String,
}

pub async fn delete_account(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<DeleteAccountReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let target = req.address.trim().to_ascii_lowercase();
    let mut g = rt
        .accounts
        .lock()
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    g.accounts
        .retain(|a| !a.address.eq_ignore_ascii_case(&target));
    g.self_card_uris.remove(&target);
    rt.save_accounts(&g)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    Ok(Json(serde_json::json!({ "ok": true })))
}
