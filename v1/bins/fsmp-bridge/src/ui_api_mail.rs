//! Authenticated loopback REST API for messages, outbound send, polling, and contacts.

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_identity::{ContactCard, DohResolver, FsmpAddress};
use fsmp_transport::{OhttpTransport, SsrfPolicy};
use serde::Deserialize;

use crate::{
    app_state::AppRuntime,
    imap::trust_status_header,
    outbound::{send_mail, OutboundMailRequest},
    serve::DEFAULT_DOH_ENDPOINTS,
    ui_api::{err_json, now_s, require_auth},
};

#[derive(Debug, Deserialize)]
pub struct ListMessagesQuery {
    pub account: String,
    pub folder: Option<String>,
}

pub async fn list_messages(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Query(q): Query<ListMessagesQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let prof = rt
        .find_account(&q.account)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "account not found"))?;
    let folder = q.folder.unwrap_or_else(|| "INBOX".to_string());
    let db = rt
        .open_account_db(&prof)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let mut items = db
        .list_folder(&folder)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    items.sort_by_key(|a| std::cmp::Reverse(a.0));
    let out: Vec<serde_json::Value> = items
        .into_iter()
        .map(|(uid, m)| {
            serde_json::json!({
                "imap_uid": uid,
                "from": m.from,
                "to": m.to,
                "cc": m.cc,
                "subject": m.subject,
                "body_text": m.body_text,
                "sent_at_s": m.sent_at_s,
                "trust_header": trust_status_header(&m.trust_status),
                "read": m.read,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "messages": out })))
}

#[derive(Debug, Deserialize)]
pub struct SendMessageReq {
    pub account: String,
    pub to: String,
    pub cc: Option<String>,
    pub subject: String,
    pub body: String,
}

pub async fn send_message_api(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<SendMessageReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let prof = rt
        .find_account(&req.account)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "account not found"))?;
    let to_list: Vec<String> = req
        .to
        .split([',', ';'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let cc_list: Vec<String> = req
        .cc
        .unwrap_or_default()
        .split([',', ';'])
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let out_req = OutboundMailRequest {
        to: to_list,
        cc: cc_list,
        bcc: Vec::new(),
        subject: req.subject,
        in_reply_to: None,
        references: Vec::new(),
        text_plain: req.body,
        text_html: None,
        blind_pass: None,
        pow_m_kib: 16_384,
        pow_t_cost: 2,
        pow_bits: 10,
    };
    let rt_clone = rt.clone();
    let res = tokio::task::spawn_blocking(move || {
        let local_rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        local_rt.block_on(async move {
            let ssrf = if rt_clone.allow_local {
                SsrfPolicy::for_local_tests()
            } else {
                SsrfPolicy::default()
            };
            let doh_list: Vec<String> = DEFAULT_DOH_ENDPOINTS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            let resolver =
                DohResolver::new(doh_list, rt_clone.strict_dnssec).map_err(|e| e.to_string())?;
            let ohttp_cfg = OhttpTransport::fetch_config(&prof.ohttp_relay_url, ssrf)
                .await
                .map_err(|e| e.to_string())?;
            let transport = OhttpTransport::new(prof.ohttp_relay_url.clone(), ohttp_cfg, ssrf)
                .map_err(|e| e.to_string())?;
            let dev = prof.device_state().map_err(|e| e.to_string())?;
            let db = rt_clone.open_account_db(&prof)?;
            send_mail(&prof, &dev, &db, &resolver, &transport, &out_req).await
        })
    })
    .await
    .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    match res {
        Ok((uid, frames)) => Ok(Json(
            serde_json::json!({ "ok": true, "uid": uid, "frames": frames }),
        )),
        Err(e) => Err(err_json(StatusCode::BAD_REQUEST, &e)),
    }
}

pub async fn trigger_poll(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    rt.poll_notify.notify_one();
    Ok(Json(serde_json::json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
pub struct MarkReadReq {
    pub account: String,
    pub uid: i64,
    pub read: bool,
}

pub async fn mark_read(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<MarkReadReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let prof = rt
        .find_account(&req.account)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "account not found"))?;
    let db = rt
        .open_account_db(&prof)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let changed = db
        .set_read_flag(req.uid, req.read)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(serde_json::json!({ "ok": changed })))
}

#[derive(Debug, Deserialize)]
pub struct ContactsQuery {
    pub account: String,
}

pub async fn list_contacts(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Query(q): Query<ContactsQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let prof = rt
        .find_account(&q.account)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "account not found"))?;
    let db = rt
        .open_account_db(&prof)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let cards: Vec<serde_json::Value> = db
        .list_contact_cards()
        .unwrap_or_default()
        .into_iter()
        .map(|c| serde_json::json!({ "address": c.address, "expires_at_s": c.expires_at_s }))
        .collect();
    let anchors: Vec<serde_json::Value> = db
        .list_pinned_anchors()
        .unwrap_or_default()
        .into_iter()
        .map(|a| {
            serde_json::json!({
                "fqdn": a.fqdn,
                "dnssec_verified": a.dnssec_verified,
                "pinned_at_s": a.pinned_at_s,
            })
        })
        .collect();
    Ok(Json(
        serde_json::json!({ "contacts": cards, "pinned_domains": anchors }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct ImportCardReq {
    pub account: String,
    pub uri: String,
}

pub async fn import_card(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<ImportCardReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let prof = rt
        .find_account(&req.account)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "account not found"))?;
    let db = rt
        .open_account_db(&prof)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let card = ContactCard::from_uri(&req.uri)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    card.verify(now_s())
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?;
    if let FsmpAddress::SelfCertifying { key_id, .. } = FsmpAddress::parse(&card.address)
        .map_err(|e| err_json(StatusCode::BAD_REQUEST, &e.to_string()))?
    {
        db.put_contact_card(&key_id, &card)
            .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    }
    Ok(Json(
        serde_json::json!({ "ok": true, "address": card.address }),
    ))
}
