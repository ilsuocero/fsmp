use crate::state::AppState;
use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{Html, IntoResponse},
    routing::{get, post},
    Json, Router,
};
use fsmp_crdt::{CrdtMutation, Folder, StoredMessage};
use fsmp_identity::EnterprisePolicy;
use fsmp_recovery::{recover_secret, split_secret, VerifiableShare};
use fsmp_wire::{encrypt_sovereign_cert, AuthMode, MailboxCertPayload};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusResponse {
    protocol: &'static str,
    address: String,
    bridge_email: String,
    mnemonic_tag: String,
    device_id_hex: String,
    policy: String,
    merkle_root: Option<String>,
    crdt_ops_count: usize,
    message_count: usize,
    shredded_count: usize,
    imap_addr: String,
    smtp_addr: String,
    relays: Vec<String>,
    cached_contacts_count: usize,
    model_b_trustee_shares: Vec<VerifiableShare>,
    identity_error: Option<String>,
    local_auth_enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CertExportRequest {
    passphrase: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SendRequest {
    to: String,
    subject: String,
    body: String,
    auth_mode: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FlagRequest {
    read: Option<bool>,
    starred: Option<bool>,
    folder: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShamirSplitRequest {
    threshold: u8,
    total: u8,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ShamirRecoverRequest {
    shares: Vec<VerifiableShare>,
}

pub fn build_router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/", get(index_html))
        .route("/api/status", get(get_status))
        .route("/api/messages", get(get_messages))
        .route("/api/messages/:msg_id/attachments/:idx", get(get_attachment))
        .route("/api/send", post(post_send))
        .route("/api/messages/:msg_id/flag", post(post_flag))
        .route("/api/messages/:msg_id/shred", post(post_shred))
        .route("/api/crdt/ops", get(get_crdt_ops))
        .route("/api/shamir/split", post(post_shamir_split))
        .route("/api/shamir/recover", post(post_shamir_recover))
        .route("/api/cert/export", post(post_cert_export))
        .with_state(state)
}

async fn index_html() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn get_status(State(state): State<Arc<AppState>>) -> Json<StatusResponse> {
    let crdt = state.crdt.read().await;
    let merkle_root = state.merkle_root.read().await.clone();
    let relays = state.active_relays().await;
    let cached_contacts_count = state.verified_claims.read().await.len();
    let identity_error = state.identity_error.read().await.clone();
    let policy_str = match &state.policy {
        EnterprisePolicy::ModelAPureZk => "Model A (Pure Zero-Knowledge)".to_string(),
        EnterprisePolicy::ModelBThresholdEscrow { threshold, total, .. } => {
            format!("Model B (Transparent {threshold}-of-{total} Legal Escrow)")
        }
    };
    Json(StatusResponse {
        protocol: "FSMP v0.4",
        address: state.config.address.canonical(),
        bridge_email: state.config.address.to_bridge_email(),
        mnemonic_tag: format!("#{}", state.mnemonic_tag),
        device_id_hex: hex::encode(state.device_id),
        policy: policy_str,
        merkle_root,
        crdt_ops_count: crdt.ops_log.len(),
        message_count: crdt.messages.len(),
        shredded_count: crdt.shredded_ids.len(),
        imap_addr: state.config.imap_addr.clone(),
        smtp_addr: state.config.smtp_addr.clone(),
        relays,
        cached_contacts_count,
        model_b_trustee_shares: state.model_b_trustee_shares.clone(),
        identity_error,
        local_auth_enabled: state.config.local_password.is_some(),
    })
}

async fn get_messages(State(state): State<Arc<AppState>>) -> Json<Vec<StoredMessage>> {
    let crdt = state.crdt.read().await;
    let mut list: Vec<StoredMessage> = crdt.messages.values().cloned().collect();
    list.sort_by(|a, b| b.sent_at_utc.cmp(&a.sent_at_utc));
    Json(list)
}

async fn post_send(
    State(state): State<Arc<AppState>>,
    Json(req): Json<SendRequest>,
) -> Result<Json<StoredMessage>, (StatusCode, Json<serde_json::Value>)> {
    let mode = match req.auth_mode.as_deref() {
        Some("deniable") | Some("DeniableConfidential") => AuthMode::DeniableConfidential,
        _ => AuthMode::SignedPecGrade,
    };
    state
        .send_message(&req.to, &req.subject, &req.body, mode)
        .await
        .map(Json)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))
}

async fn post_flag(
    State(state): State<Arc<AppState>>,
    Path(msg_id): Path<String>,
    Json(req): Json<FlagRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if let Some(read) = req.read {
        state
            .apply_and_broadcast_mutation(CrdtMutation::SetReadFlag {
                msg_id: msg_id.clone(),
                read,
            })
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    }
    if let Some(starred) = req.starred {
        state
            .apply_and_broadcast_mutation(CrdtMutation::SetStarredFlag {
                msg_id: msg_id.clone(),
                starred,
            })
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    }
    if let Some(folder_str) = req.folder {
        let folder = match folder_str.to_ascii_lowercase().as_str() {
            "archive" => Folder::Archive,
            "trash" => Folder::Trash,
            "sent" => Folder::Sent,
            _ => Folder::Inbox,
        };
        state
            .apply_and_broadcast_mutation(CrdtMutation::MoveFolder { msg_id, folder })
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))?;
    }
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn get_attachment(
    State(state): State<Arc<AppState>>,
    Path((msg_id, idx)): Path<(String, usize)>,
) -> impl IntoResponse {
    let meta = {
        let crdt = state.crdt.read().await;
        crdt.messages
            .get(&msg_id)
            .and_then(|m| m.attachments.get(idx))
            .cloned()
    };
    let Some(att) = meta else {
        return (StatusCode::NOT_FOUND, "Attachment not found").into_response();
    };
    match state.load_attachment_bytes(&att).await {
        Ok(bytes) => {
            let safe_name = att.filename.replace(['"', '\r', '\n'], "_");
            (
                StatusCode::OK,
                [
                    (header::CONTENT_TYPE, att.mime_type),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{safe_name}\""),
                    ),
                ],
                bytes,
            )
                .into_response()
        }
        Err(e) => (StatusCode::BAD_GATEWAY, e).into_response(),
    }
}

async fn post_shred(
    State(state): State<Arc<AppState>>,
    Path(msg_id): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    state
        .shred_message_and_attachments(msg_id)
        .await
        .map(|_| Json(serde_json::json!({ "shredded": true })))
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e }))))
}

async fn get_crdt_ops(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    let crdt = state.crdt.read().await;
    let ops: Vec<serde_json::Value> = crdt
        .ops_log
        .iter()
        .map(|op| {
            serde_json::json!({
                "opId": hex::encode(op.op_id),
                "hlcWallMs": op.hlc.wall_ms,
                "hlcCounter": op.hlc.counter,
                "deviceId": hex::encode(op.hlc.device_id),
                "parentsCount": op.parents.len(),
            })
        })
        .collect();
    Json(serde_json::json!({ "ops": ops }))
}

async fn post_shamir_split(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ShamirSplitRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let shares = split_secret(&state.config.self_sync_seed, req.threshold, req.total)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
    Ok(Json(serde_json::json!({ "shares": shares })))
}

async fn post_shamir_recover(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ShamirRecoverRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let recovered = recover_secret(&req.shares)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
    Ok(Json(serde_json::json!({
        "recoveredHex": hex::encode(&recovered),
        "matchesLocalMasterSeed": recovered.as_slice() == state.config.self_sync_seed,
    })))
}

async fn post_cert_export(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CertExportRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let fsmp_org_cert = state
        .config
        .org_cert
        .as_ref()
        .map(|(pk, sig)| format!("{pk}:{sig}"));
    let payload = MailboxCertPayload {
        version: 1,
        address: state.config.address.canonical(),
        seed_hex: hex::encode(state.config.self_sync_seed),
        relay_urls: state.active_relays().await,
        policy_mode: state.config.org_policy_mode.clone(),
        claim_epoch: state.config.claim_epoch,
        fsmp_org_cert,
    };
    let env = encrypt_sovereign_cert(
        "personal-or-mailbox",
        &payload.address,
        req.passphrase.trim(),
        &payload,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, Json(serde_json::json!({ "error": e.to_string() }))))?;
    let file_name = format!(
        "{}.fsmpid",
        payload
            .address
            .replace("p:", "")
            .replace("o:", "")
            .replace(['@', '#'], "_")
    );
    Ok(Json(serde_json::json!({
        "fileName": file_name,
        "certificate": env,
    })))
}

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>FSMP — Free Sovereign Mail Protocol</title>
<style>
  :root { color-scheme: dark; --bg:#0b1020; --card:#131b33; --border:#253156; --accent:#38bdf8; --ok:#34d399; --warn:#fbbf24; --danger:#f87171; --text:#e2e8f0; --muted:#94a3b8; }
  body { margin:0; font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); }
  header { padding:16px 24px; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; }
  .brand { font-weight:700; font-size:18px; color:var(--accent); }
  .pill { font-size:12px; padding:4px 10px; border-radius:999px; border:1px solid var(--border); background:#0f172a; }
  .pill.ok { border-color:var(--ok); color:var(--ok); }
  main { max-width:1100px; margin:20px auto; padding:0 16px; display:grid; grid-template-columns:1fr 1.5fr; gap:16px; }
  @media (max-width:850px){ main { grid-template-columns:1fr; } }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:16px; }
  h2 { margin:0 0 12px; font-size:15px; color:var(--accent); text-transform:uppercase; letter-spacing:0.05em; }
  label { display:block; font-size:12px; color:var(--muted); margin:8px 0 4px; }
  input, textarea, select { width:100%; box-sizing:border-box; padding:8px 10px; border-radius:8px; border:1px solid var(--border); background:#0b1224; color:var(--text); font-size:14px; }
  button { margin-top:10px; padding:8px 14px; border:0; border-radius:8px; background:var(--accent); color:#04101f; font-weight:600; cursor:pointer; }
  button.secondary { background:#1e293b; color:var(--text); border:1px solid var(--border); }
  button.danger { background:var(--danger); color:#1a0505; }
  .msg { border:1px solid var(--border); border-radius:10px; padding:12px; margin-bottom:10px; background:#0d1428; }
  .msg.unread { border-left:4px solid var(--accent); }
  .meta { font-size:12px; color:var(--muted); display:flex; justify-content:space-between; flex-wrap:wrap; gap:8px; }
  .badge { font-size:11px; padding:2px 7px; border-radius:6px; background:#1e293b; }
  .badge.pec { color:var(--ok); }
  .badge.deniable { color:#c084fc; }
  .badge.warn { color:var(--warn); }
  pre { background:#060a14; padding:10px; border-radius:8px; overflow:auto; font-size:11px; color:#93c5fd; }
</style>
</head>
<body>
<header>
  <div>
    <div class="brand">FSMP — Free Sovereign Mail Protocol</div>
    <div id="identityLine" style="font-size:13px;color:var(--muted)">Loading identity...</div>
  </div>
  <div style="display:flex;gap:8px;flex-wrap:wrap;">
    <span class="pill ok">X-Wing PQ-Hybrid</span>
    <span class="pill ok">4096B FSMP01 Frames</span>
    <span id="policyPill" class="pill">Policy</span>
  </div>
</header>

<main>
  <section>
    <div class="card">
      <h2>Compose Sovereign Mail</h2>
      <label>Recipient (native p:/o: or Thunderbird @p.fsmp / .o.fsmp)</label>
      <input id="toInput" placeholder="o:bob@acme" value="o:bob@acme" />
      <label>Subject</label>
      <input id="subjectInput" placeholder="Subject" />
      <label>Message (Markdown, zero HTML tracking)</label>
      <textarea id="bodyInput" rows="4" placeholder="Write sovereign message..."></textarea>
      <label>Authentication Mode</label>
      <select id="modeInput">
        <option value="pec">SignedPecGrade (Non-Repudiable Default)</option>
        <option value="deniable">DeniableConfidential (Off-the-Record MAC)</option>
      </select>
      <button onclick="sendMsg()">Seal 4096B Frame & Send</button>
      <div id="sendStatus" style="font-size:12px;margin-top:8px;color:var(--muted)"></div>
    </div>

    <div class="card">
      <h2>Export Encrypted .fsmpid Certificate</h2>
      <p style="font-size:12px;color:var(--muted);margin-top:0">Back up this identity (<code>p:</code> or <code>o:</code>) encrypted with XChaCha20-Poly1305 for multi-device pairing or fire recovery.</p>
      <input id="certPassInput" type="password" minlength="16" placeholder="Strong passphrase (min 16 chars, e.g. 4 words)" />
      <button class="secondary" onclick="exportFsmpId()">Download Encrypted .fsmpid</button>
      <div id="certStatus" style="font-size:12px;margin-top:6px;color:var(--muted)"></div>
    </div>

    <div class="card">
      <h2>Offline Shamir Recovery (M-of-N)</h2>
      <p style="font-size:12px;color:var(--muted);margin-top:0">Split your 256-bit Master Seed into verifiable GF(2^8) shares or verify offline recovery.</p>
      <div style="display:flex;gap:8px">
        <button class="secondary" onclick="splitShamir()">Split 3-of-5 Shares</button>
        <button class="secondary" onclick="recoverShamir()">Test Recover (3 shares)</button>
      </div>
      <pre id="shamirOut" style="display:none;margin-top:10px"></pre>
    </div>

    <div class="card">
      <h2>CRDT Multi-Device Merkle-DAG</h2>
      <div id="crdtStats" style="font-size:12px;color:var(--muted)">Loading...</div>
    </div>
  </section>

  <section>
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
        <h2 style="margin:0">Mailbox (Encrypted CRDT State)</h2>
        <button class="secondary" style="margin:0" onclick="refresh()">Refresh</button>
      </div>
      <div id="messagesList"></div>
    </div>
  </section>
</main>

<script>
let lastShares = [];
async function refresh() {
  const st = await (await fetch('/api/status')).json();
  document.getElementById('identityLine').textContent =
    `${st.address} (${st.mnemonicTag}) | Thunderbird: ${st.bridgeEmail} | Device: ${st.deviceIdHex.slice(0,8)}`;
  document.getElementById('policyPill').textContent = st.policy;
  document.getElementById('crdtStats').textContent =
    `Ops in DAG: ${st.crdtOpsCount} | Active messages: ${st.messageCount} | Shredded: ${st.shreddedCount} | Relays: ${(st.relays || []).length} | Pinned keys: ${st.cachedContactsCount || 0}`;

  const msgs = await (await fetch('/api/messages')).json();
  const root = document.getElementById('messagesList');
  if (!msgs.length) {
    root.innerHTML = '<div style="color:var(--muted);font-size:13px">No messages yet.</div>';
    return;
  }
  root.innerHTML = msgs.map(m => `
    <div class="msg ${m.read ? '' : 'unread'}">
      <div class="meta">
        <span><strong>${m.folder}</strong> | From: <code>${m.from}</code> &rarr; <code>${m.to}</code></span>
        <span>${m.sent_at_utc}</span>
      </div>
      <div style="margin:6px 0;font-weight:600">${escapeHtml(m.subject)}</div>
      <div style="font-size:13px;white-space:pre-wrap">${escapeHtml(m.body_markdown)}</div>
      ${(m.attachments && m.attachments.length) ? `<div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap">${m.attachments.map((a, idx) => `<a class="badge" style="color:var(--accent);text-decoration:none" href="/api/messages/${encodeURIComponent(m.msg_id)}/attachments/${idx}">&#128206; ${escapeHtml(a.filename)} (${Math.max(1, Math.round(a.real_size / 1024))} KB)</a>`).join('')}</div>` : ''}
      <div style="margin-top:8px;display:flex;gap:6px;flex-wrap:wrap;align-items:center">
        <span class="badge ${m.auth_mode === 'SignedPecGrade' ? 'pec' : 'deniable'}">${m.auth_mode}</span>
        ${m.compliance_audited ? `<span class="badge warn">${escapeHtml(m.compliance_notice || 'Model B Escrow')}</span>` : ''}
        ${m.legacy_downgraded ? `<span class="badge warn">Legacy SMTP Downgrade</span>` : ''}
        <button class="secondary" style="margin:0;padding:4px 8px;font-size:12px" onclick="toggleRead('${m.msg_id}', ${!m.read})">${m.read ? 'Mark Unread' : 'Mark Read'}</button>
        <button class="danger" style="margin:0;padding:4px 8px;font-size:12px" onclick="shredMsg('${m.msg_id}')">Right-to-Shred</button>
      </div>
    </div>
  `).join('');
}
function escapeHtml(s){ return String(s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
async function sendMsg() {
  const status = document.getElementById('sendStatus');
  status.textContent = 'Sealing X-Wing PQ envelope & mining anti-spam stamp...';
  const res = await fetch('/api/send', {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({
      to: document.getElementById('toInput').value,
      subject: document.getElementById('subjectInput').value,
      body: document.getElementById('bodyInput').value,
      authMode: document.getElementById('modeInput').value
    })
  });
  const data = await res.json();
  status.textContent = res.ok ? `Sent ${data.msg_id} via 4096B blind frame!` : `Error: ${data.error}`;
  refresh();
}
async function toggleRead(id, read) {
  await fetch(`/api/messages/${encodeURIComponent(id)}/flag`, {
    method: 'POST',
    headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ read })
  });
  refresh();
}
async function shredMsg(id) {
  await fetch(`/api/messages/${encodeURIComponent(id)}/shred`, { method: 'POST' });
  refresh();
}
async function splitShamir() {
  const data = await (await fetch('/api/shamir/split', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ threshold: 3, total: 5 })
  })).json();
  lastShares = data.shares || [];
  const el = document.getElementById('shamirOut');
  el.style.display = 'block';
  el.textContent = JSON.stringify(lastShares.map(s => ({ index: s.index, threshold: s.threshold, dataHexLen: s.data.length })), null, 2);
}
async function recoverShamir() {
  if (lastShares.length < 3) await splitShamir();
  const subset = [lastShares[0], lastShares[2], lastShares[4]];
  const data = await (await fetch('/api/shamir/recover', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ shares: subset })
  })).json();
  const el = document.getElementById('shamirOut');
  el.style.display = 'block';
  el.textContent = JSON.stringify(data, null, 2);
}
async function exportFsmpId() {
  const pass = document.getElementById('certPassInput').value.trim();
  const st = document.getElementById('certStatus');
  if ([...pass].length < 16) { st.textContent = 'Enter a strong passphrase (>= 16 chars, e.g. 4 words).'; return; }
  const res = await fetch('/api/cert/export', {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({ passphrase: pass })
  });
  const data = await res.json();
  if (!res.ok) { st.textContent = 'Error: ' + data.error; return; }
  const blob = new Blob([JSON.stringify(data.certificate, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = data.fileName;
  a.click();
  st.textContent = 'Downloaded ' + data.fileName;
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"#;
