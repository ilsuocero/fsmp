//! Authenticated loopback REST API for messages, outbound send, polling, and contacts.

use std::collections::HashSet;

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_crypto::MAX_ATTACHMENT_BYTES;
use fsmp_identity::{ContactCard, DohResolver, FsmpAddress};
use fsmp_transport::{OhttpTransport, SsrfPolicy};
use serde::Deserialize;

use crate::{
    app_state::AppRuntime,
    attachments::{delete_cached_blob, save_cached_blob, OVERFLOW_MANIFEST_MIME},
    imap::trust_status_header,
    outbound::{send_mail, OutboundMailRequest},
    serve::DEFAULT_DOH_ENDPOINTS,
    ui_api::{err_json, now_s, require_auth},
    ui_api_attachments::{load_and_consume_staged, resolve_attachment_bytes},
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
            let atts: Vec<serde_json::Value> = m
                .attachments
                .iter()
                .filter(|a| a.mime_type != OVERFLOW_MANIFEST_MIME)
                .map(|a| {
                    serde_json::json!({
                        "blob_id_hex": hex::encode(a.blob_id),
                        "filename": a.filename,
                        "mime_type": a.mime_type,
                        "plain_size": a.plain_size,
                        "total_chunks": a.total_chunks,
                    })
                })
                .collect();
            serde_json::json!({
                "imap_uid": uid,
                "msg_id_hex": hex::encode(m.msg_id),
                "from": m.from,
                "to": m.to,
                "cc": m.cc,
                "subject": m.subject,
                "in_reply_to": m.in_reply_to,
                "body_text": m.body_text,
                "attachments": atts,
                "sent_at_s": m.sent_at_s,
                "trust_header": trust_status_header(&m.trust_status),
                "read": m.read,
            })
        })
        .collect();
    Ok(Json(serde_json::json!({ "messages": out })))
}

#[derive(Debug, Deserialize)]
pub struct ForwardAttRef {
    pub account: String,
    pub uid: i64,
    pub blob_id_hex: String,
}

#[derive(Debug, Deserialize)]
pub struct SendMessageReq {
    pub account: String,
    pub to: String,
    pub cc: Option<String>,
    pub subject: String,
    pub body: String,
    pub in_reply_to: Option<String>,
    pub references: Option<Vec<String>>,
    pub staged_attachment_ids: Option<Vec<String>>,
    pub forward_attachments: Option<Vec<ForwardAttRef>>,
}

pub async fn send_message_api(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<SendMessageReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let req_account = req.account.clone();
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

    let mut all_atts = load_and_consume_staged(&rt, req.staged_attachment_ids.as_deref().unwrap_or(&[]))
        .map_err(|e| {
            tracing::warn!(account = %req_account, error = %e, "send_message_api staged attachment error");
            err_json(StatusCode::BAD_REQUEST, &e)
        })?;
    if let Some(fwd_list) = req.forward_attachments {
        for f in fwd_list {
            let src_prof = rt
                .find_account(&f.account)
                .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "source account not found"))?;
            let (att_meta, bytes) =
                resolve_attachment_bytes(&rt, &src_prof, f.uid, &f.blob_id_hex)
                    .await
                    .map_err(|e| {
                        tracing::warn!(account = %req_account, error = %e, "send_message_api forward att error");
                        err_json(StatusCode::BAD_GATEWAY, &e)
                    })?;
            all_atts.push(crate::attachments::OutboundAttachment {
                filename: att_meta.filename,
                mime_type: att_meta.mime_type,
                bytes,
            });
        }
    }
    let total_bytes: usize = all_atts.iter().map(|a| a.bytes.len()).sum();
    if total_bytes > MAX_ATTACHMENT_BYTES {
        return Err(err_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            "total attachments exceed 25 MiB limit",
        ));
    }

    let plain_att_bytes: Vec<Vec<u8>> = all_atts.iter().map(|a| a.bytes.clone()).collect();
    let out_req = OutboundMailRequest {
        to: to_list,
        cc: cc_list,
        bcc: Vec::new(),
        subject: req.subject,
        in_reply_to: req.in_reply_to.filter(|s| !s.trim().is_empty()),
        references: req.references.unwrap_or_default(),
        text_plain: req.body,
        text_html: None,
        attachments: all_atts,
        blind_pass: None,
        pow_m_kib: 16_384,
        pow_t_cost: 2,
        pow_bits: 10,
    };
    let rt_clone = rt.clone();
    let prof_for_cache = prof.clone();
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
        Ok((uid, frames)) => {
            if !plain_att_bytes.is_empty() {
                if let (Ok(db), Ok(mk)) = (
                    rt.open_account_db(&prof_for_cache),
                    prof_for_cache.vault_master_key(),
                ) {
                    if let Ok(Some((msg, _))) = db.get_message_by_uid(uid) {
                        for (att, bytes) in msg.attachments.iter().zip(plain_att_bytes.iter()) {
                            let _ = save_cached_blob(&rt.data_dir, &mk, &att.blob_id, bytes);
                        }
                    }
                }
            }
            Ok(Json(
                serde_json::json!({ "ok": true, "uid": uid, "frames": frames }),
            ))
        }
        Err(e) => {
            tracing::warn!(account = %req_account, error = %e, "send_message_api failed");
            Err(err_json(StatusCode::BAD_REQUEST, &e))
        }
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
pub struct DeleteMessageReq {
    pub account: String,
    pub uid: i64,
}

pub async fn delete_message(
    State(rt): State<AppRuntime>,
    headers: HeaderMap,
    Json(req): Json<DeleteMessageReq>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    require_auth(&headers, &rt.admin_token)?;
    let prof = rt
        .find_account(&req.account)
        .ok_or_else(|| err_json(StatusCode::NOT_FOUND, "account not found"))?;
    let db = rt
        .open_account_db(&prof)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e))?;
    let candidate_blobs: Vec<[u8; 32]> = db
        .get_message_by_uid(req.uid)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .map(|(m, _)| m.attachments.into_iter().map(|a| a.blob_id).collect())
        .unwrap_or_default();
    let deleted = db
        .delete_by_uid(req.uid)
        .map_err(|e| err_json(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    if !deleted {
        return Err(err_json(StatusCode::NOT_FOUND, "message not found"));
    }
    if !candidate_blobs.is_empty() {
        let mut still_referenced: HashSet<[u8; 32]> = HashSet::new();
        for folder in ["INBOX", "Sent"] {
            if let Ok(items) = db.list_folder(folder) {
                for (_, m) in items {
                    for a in m.attachments {
                        still_referenced.insert(a.blob_id);
                    }
                }
            }
        }
        for bid in candidate_blobs {
            if !still_referenced.contains(&bid) {
                delete_cached_blob(&rt.data_dir, &bid);
            }
        }
    }
    Ok(Json(
        serde_json::json!({ "ok": true, "deleted": true, "uid": req.uid }),
    ))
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
