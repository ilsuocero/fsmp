use crate::registry::AccountRegistry;
use crate::smtp::parse_rfc5322_full_bytes;
use crate::state::AppState;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Utc};
use fsmp_crdt::{CrdtMutation, Folder, StoredMessage};
use fsmp_identity::{parse_bridge_recipient, FsmpAddress, RouteTarget};
use fsmp_wire::AuthMode;
use std::collections::BTreeSet;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};
use uuid::Uuid;

const CAPABILITY_STR: &str =
    "IMAP4rev1 LITERAL+ AUTH=PLAIN NAMESPACE UIDPLUS SPECIAL-USE MOVE IDLE";

pub async fn run_imap_server(registry: Arc<AccountRegistry>) {
    let listener = match TcpListener::bind(&registry.imap_addr).await {
        Ok(l) => l,
        Err(e) => {
            warn!("IMAP loopback bind failed on {}: {e}", registry.imap_addr);
            return;
        }
    };
    info!(
        "IMAP multi-account loopback bridge listening on {}",
        registry.imap_addr
    );

    loop {
        if let Ok((stream, _)) = listener.accept().await {
            let reg = registry.clone();
            tokio::spawn(async move {
                handle_imap_conn(stream, reg).await;
            });
        }
    }
}

fn parse_folder(name: &str) -> Folder {
    let clean = name.trim().trim_matches('"').to_ascii_lowercase();
    if clean == "sent" || clean == "posta inviata" || clean.ends_with("/sent") {
        Folder::Sent
    } else if clean == "requests" || clean == "richieste" || clean.ends_with("/requests") {
        Folder::Requests
    } else if clean == "archive" || clean == "archivio" || clean.ends_with("/archive") {
        Folder::Archive
    } else if clean == "trash" || clean == "cestino" || clean.ends_with("/trash") {
        Folder::Trash
    } else if clean == "drafts" || clean == "bozze" || clean.ends_with("/drafts") {
        Folder::Drafts
    } else {
        Folder::Inbox
    }
}

async fn folder_messages(state: &AppState, folder: Folder) -> Vec<(u32, StoredMessage)> {
    let crdt = state.crdt.read().await;
    let mut list: Vec<StoredMessage> = crdt
        .messages
        .values()
        .filter(|m| m.folder == folder && !m.shredded)
        .cloned()
        .collect();
    list.sort_by(|a, b| {
        a.sent_at_utc
            .cmp(&b.sent_at_utc)
            .then(a.msg_id.cmp(&b.msg_id))
    });
    list.into_iter()
        .enumerate()
        .map(|(idx, m)| ((idx as u32) + 1, m))
        .collect()
}

struct PreparedMimePart {
    mime_headers: Vec<u8>,
    body: Vec<u8>,
}

struct PreparedMimeMessage {
    full_rfc5322: Vec<u8>,
    headers_crlf: Vec<u8>,
    body_full: Vec<u8>,
    bodystructure: String,
    parts: Vec<PreparedMimePart>,
}

fn wrap_base64_76(bytes: &[u8]) -> Vec<u8> {
    let raw = B64.encode(bytes);
    let mut out = Vec::with_capacity(raw.len() + (raw.len() / 76) * 2 + 4);
    for chunk in raw.as_bytes().chunks(76) {
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }
    if out.is_empty() {
        out.extend_from_slice(b"\r\n");
    }
    out
}

fn imap_quote(s: &str) -> String {
    let escaped = s
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace(['\r', '\n'], " ");
    format!("\"{escaped}\"")
}

fn format_imap_internaldate(rfc3339: &str) -> String {
    if let Ok(dt) = DateTime::parse_from_rfc3339(rfc3339) {
        return dt.format("%d-%b-%Y %H:%M:%S %z").to_string();
    }
    "16-Dec-2026 12:00:00 +0000".to_string()
}

fn sanitize_header_val(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

fn build_prepared_mime_with_resolver(
    msg: &StoredMessage,
    resolved_attachments: Vec<Vec<u8>>,
) -> PreparedMimeMessage {
    let from_bridge = sanitize_header_val(
        &FsmpAddress::parse(&msg.from)
            .map(|a| a.to_bridge_email())
            .unwrap_or_else(|_| msg.from.clone()),
    );
    let to_bridge = sanitize_header_val(
        &FsmpAddress::parse(&msg.to)
            .map(|a| a.to_bridge_email())
            .unwrap_or_else(|_| msg.to.clone()),
    );
    let auth_hdr = match msg.auth_mode {
        AuthMode::SignedNonRepudiable => "SignedNonRepudiable",
        AuthMode::DeniableConfidential => "DeniableConfidential",
    };

    let mut hdr = String::new();
    if let Some(notice) = &msg.compliance_notice {
        hdr.push_str(&format!(
            "X-FSMP-Compliance: {}\r\n",
            sanitize_header_val(notice)
        ));
    }
    if let Some(digest_hex) = &msg.content_digest_hex {
        hdr.push_str(&format!(
            "X-FSMP-Content-Digest: {}\r\n",
            sanitize_header_val(digest_hex)
        ));
    }
    if let Some(receipt) = &msg.delivery_receipt {
        hdr.push_str(&format!(
            "X-FSMP-Delivery-Receipt: recipient={}; delivered_at={}; sig={}\r\n",
            sanitize_header_val(&receipt.recipient_address),
            sanitize_header_val(&receipt.delivered_at_utc),
            sanitize_header_val(&receipt.sig_hex)
        ));
    }
    let sender_class_hdr = match FsmpAddress::parse(&msg.from) {
        Ok(addr) => format!(
            "{}; domain={}",
            addr.sender_class_label(),
            sanitize_header_val(&addr.domain_str())
        ),
        Err(_) => "unknown".to_string(),
    };
    hdr.push_str(&format!(
        "From: {from_bridge}\r\n\
To: {to_bridge}\r\n\
Subject: {}\r\n\
Date: {}\r\n\
Message-ID: <{}@fsmp>\r\n\
MIME-Version: 1.0\r\n\
X-FSMP-Sender: {}\r\n\
X-FSMP-Sender-Class: {sender_class_hdr}\r\n\
X-FSMP-Auth: {auth_hdr}\r\n",
        sanitize_header_val(&msg.subject),
        sanitize_header_val(&msg.sent_at_utc),
        sanitize_header_val(&msg.msg_id),
        sanitize_header_val(&msg.from)
    ));

    let text_body_crlf = format!(
        "{}\r\n",
        msg.body_markdown
            .replace("\r\n", "\n")
            .replace('\n', "\r\n")
    );
    let text_lines = text_body_crlf.matches('\n').count().max(1);

    if msg.attachments.is_empty() {
        hdr.push_str(
            "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
        );
        let headers_crlf = hdr.into_bytes();
        let body_full = text_body_crlf.into_bytes();
        let mut full = Vec::with_capacity(headers_crlf.len() + body_full.len());
        full.extend_from_slice(&headers_crlf);
        full.extend_from_slice(&body_full);

        let bodystructure = format!(
            "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"8BIT\" {} {} NIL NIL NIL)",
            body_full.len(),
            text_lines
        );
        return PreparedMimeMessage {
            full_rfc5322: full,
            headers_crlf: headers_crlf.clone(),
            body_full: body_full.clone(),
            bodystructure,
            parts: vec![PreparedMimePart {
                mime_headers: headers_crlf,
                body: body_full,
            }],
        };
    }

    let boundary = format!(
        "----FSMP-MIXED-{}",
        &hex::encode(fsmp_wire::blake3_hash(msg.msg_id.as_bytes()))[..24]
    );
    hdr.push_str(&format!(
        "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
    ));
    let headers_crlf = hdr.into_bytes();

    let mut parts = Vec::with_capacity(1 + msg.attachments.len());
    let mut part1_hdrs =
        b"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
            .to_vec();
    let part1_body = text_body_crlf.into_bytes();
    let p1_bs = format!(
        "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"8BIT\" {} {} NIL NIL NIL)",
        part1_body.len(),
        text_lines
    );
    parts.push(PreparedMimePart {
        mime_headers: std::mem::take(&mut part1_hdrs),
        body: part1_body,
    });

    let mut att_bs = Vec::with_capacity(msg.attachments.len());
    for (idx, meta) in msg.attachments.iter().enumerate() {
        let raw_bytes = resolved_attachments.get(idx).cloned().unwrap_or_default();
        let b64_body = wrap_base64_76(&raw_bytes);
        let safe_name = sanitize_header_val(&meta.filename).replace('"', "_");
        let safe_mime = sanitize_header_val(&meta.mime_type);
        let part_hdrs = format!(
            "Content-Type: {safe_mime}; name=\"{safe_name}\"\r\n\
Content-Disposition: attachment; filename=\"{safe_name}\"; size={}\r\n\
Content-Transfer-Encoding: base64\r\n\r\n",
            meta.real_size
        )
        .into_bytes();

        let (m_type, m_sub) = safe_mime
            .split_once('/')
            .unwrap_or(("application", "octet-stream"));
        let type_up = imap_quote(&m_type.to_ascii_uppercase());
        let sub_up = imap_quote(&m_sub.to_ascii_uppercase());
        let name_q = imap_quote(&safe_name);
        let real_sz_q = imap_quote(&meta.real_size.to_string());

        let item_bs = if m_type.eq_ignore_ascii_case("text") {
            let b64_lines = b64_body.iter().filter(|&&b| b == b'\n').count().max(1);
            format!(
                "({type_up} {sub_up} (\"NAME\" {name_q}) NIL NIL \"BASE64\" {} {b64_lines} NIL (\"ATTACHMENT\" (\"FILENAME\" {name_q} \"SIZE\" {real_sz_q})) NIL)",
                b64_body.len()
            )
        } else {
            format!(
                "({type_up} {sub_up} (\"NAME\" {name_q}) NIL NIL \"BASE64\" {} NIL (\"ATTACHMENT\" (\"FILENAME\" {name_q} \"SIZE\" {real_sz_q})) NIL)",
                b64_body.len()
            )
        };
        att_bs.push(item_bs);
        parts.push(PreparedMimePart {
            mime_headers: part_hdrs,
            body: b64_body,
        });
    }

    let mut body_full = Vec::new();
    for p in &parts {
        body_full.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body_full.extend_from_slice(&p.mime_headers);
        body_full.extend_from_slice(&p.body);
        if !body_full.ends_with(b"\r\n") {
            body_full.extend_from_slice(b"\r\n");
        }
    }
    body_full.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());

    let mut full_rfc5322 = Vec::with_capacity(headers_crlf.len() + body_full.len());
    full_rfc5322.extend_from_slice(&headers_crlf);
    full_rfc5322.extend_from_slice(&body_full);

    let bodystructure = format!(
        "({}{} \"MIXED\" (\"BOUNDARY\" {}) NIL NIL)",
        p1_bs,
        att_bs.join(""),
        imap_quote(&boundary)
    );

    PreparedMimeMessage {
        full_rfc5322,
        headers_crlf,
        body_full,
        bodystructure,
        parts,
    }
}

async fn build_mime_message(state: &AppState, msg: &StoredMessage) -> PreparedMimeMessage {
    let mut resolved = Vec::with_capacity(msg.attachments.len());
    for att in &msg.attachments {
        let data = state.load_attachment_bytes(att).await.unwrap_or_default();
        resolved.push(data);
    }
    build_prepared_mime_with_resolver(msg, resolved)
}

fn flags_string(msg: &StoredMessage) -> String {
    let mut f = Vec::new();
    if msg.read {
        f.push("\\Seen");
    }
    if msg.starred {
        f.push("\\Flagged");
    }
    if msg.folder == Folder::Trash {
        f.push("\\Deleted");
    }
    if msg.folder == Folder::Drafts {
        f.push("\\Draft");
    }
    f.join(" ")
}

fn extract_partial_range(section_tail: &str) -> Option<(usize, usize)> {
    let lt = section_tail.find('<')?;
    let gt = section_tail[lt + 1..].find('>')?;
    let inside = &section_tail[lt + 1..lt + 1 + gt];
    let (a, b) = inside.split_once('.')?;
    let start = a.parse::<usize>().ok()?;
    let len = b.parse::<usize>().ok()?;
    Some((start, len))
}

fn append_literal_field(buf: &mut Vec<u8>, label: &str, data: &[u8]) {
    buf.extend_from_slice(format!("{label} {{{}}}\r\n", data.len()).as_bytes());
    buf.extend_from_slice(data);
}

fn has_rfc822_body_request(what_upper: &str) -> bool {
    // Match standalone RFC822 token without matching RFC822.SIZE
    let mut idx = 0;
    let bytes = what_upper.as_bytes();
    while let Some(rel) = what_upper[idx..].find("RFC822") {
        let pos = idx + rel;
        let after = pos + 6;
        let next_is_dot_size = what_upper[after..].starts_with(".SIZE");
        if !next_is_dot_size {
            return true;
        }
        idx = after;
        if idx >= bytes.len() {
            break;
        }
    }
    false
}

fn find_body_requests(what_upper: &str) -> Vec<String> {
    let mut specs = Vec::new();
    let mut idx = 0;
    while idx < what_upper.len() {
        let Some(rel) = what_upper[idx..].find("BODY") else {
            break;
        };
        let pos = idx + rel;
        if what_upper[pos..].starts_with("BODYSTRUCTURE") {
            idx = pos + "BODYSTRUCTURE".len();
            continue;
        }
        let after_body = &what_upper[pos + 4..];
        let after_peek = after_body.strip_prefix(".PEEK").unwrap_or(after_body);
        if let Some(open_b) = after_peek.strip_prefix('[') {
            if let Some(close_b) = open_b.find(']') {
                let mut end = close_b + 1;
                let rem = &open_b[close_b + 1..];
                if rem.starts_with('<') {
                    if let Some(gt) = rem.find('>') {
                        end += gt + 1;
                    }
                }
                specs.push(format!("[{}", &open_b[..end]));
                idx = pos + 4 + (after_body.len() - after_peek.len()) + 1 + end;
                continue;
            }
        }
        idx = pos + 4;
    }
    specs
}

fn parse_imap_string_arg(input: &str) -> Option<(String, &str)> {
    let s = input.trim_start();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::new();
        let mut escaped = false;
        for (idx, ch) in rest.char_indices() {
            if escaped {
                out.push(ch);
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                return Some((out, rest[idx + 1..].trim_start()));
            } else {
                out.push(ch);
            }
        }
        return None;
    }
    match s.split_once(char::is_whitespace) {
        Some((tok, rem)) => Some((tok.to_string(), rem.trim_start())),
        None => Some((s.to_string(), "")),
    }
}

fn extract_login_credentials(rest: &str) -> Option<(String, String)> {
    let (user, rem) = parse_imap_string_arg(rest)?;
    let (pass, _) = parse_imap_string_arg(rem)?;
    Some((user, pass))
}

fn extract_plain_credentials(b64_token: &str) -> Option<(String, String)> {
    let bytes = B64.decode(b64_token.trim()).ok()?;
    let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if parts.len() >= 3 {
        let authzid = String::from_utf8_lossy(parts[0]).to_string();
        let authcid = String::from_utf8_lossy(parts[1]).to_string();
        let pass = String::from_utf8_lossy(parts[2]).to_string();
        let user = if !authcid.trim().is_empty() {
            authcid
        } else {
            authzid
        };
        Some((user, pass))
    } else if parts.len() == 2 {
        Some((
            String::from_utf8_lossy(parts[0]).to_string(),
            String::from_utf8_lossy(parts[1]).to_string(),
        ))
    } else {
        None
    }
}

async fn handle_imap_conn(stream: TcpStream, registry: Arc<AccountRegistry>) {
    let (reader_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader_half);

    if writer
        .write_all(format!("* OK [CAPABILITY {CAPABILITY_STR}] FSMP IMAP Bridge\r\n").as_bytes())
        .await
        .is_err()
    {
        return;
    }

    let mut authed_state: Option<Arc<AppState>> = None;
    let mut failed_attempts: u8 = 0;
    let mut selected_folder = Folder::Inbox;
    let mut line = String::new();

    loop {
        line.clear();
        let Ok(n) = reader.read_line(&mut line).await else {
            break;
        };
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]).trim();
        if trimmed.is_empty() {
            continue;
        }

        let mut parts = trimmed.splitn(3, ' ');
        let tag = parts.next().unwrap_or("*").to_string();
        let cmd = parts.next().unwrap_or("").to_ascii_uppercase();
        let rest = parts.next().unwrap_or("").trim().to_string();

        let (is_uid, effective_cmd, effective_rest) = if cmd == "UID" {
            let mut sub = rest.splitn(2, ' ');
            let sc = sub.next().unwrap_or("").to_ascii_uppercase();
            let sr = sub.next().unwrap_or("").trim().to_string();
            (true, sc, sr)
        } else {
            (false, cmd, rest)
        };

        if authed_state.is_none()
            && !matches!(
                effective_cmd.as_str(),
                "CAPABILITY" | "LOGIN" | "AUTHENTICATE" | "NOOP" | "LOGOUT"
            )
        {
            let resp = format!("{tag} NO [AUTHENTICATIONFAILED] Authentication required\r\n");
            let _ = writer.write_all(resp.as_bytes()).await;
            continue;
        }

        match effective_cmd.as_str() {
            "CAPABILITY" => {
                let resp =
                    format!("* CAPABILITY {CAPABILITY_STR}\r\n{tag} OK CAPABILITY completed\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "LOGIN" => {
                let creds = extract_login_credentials(&effective_rest);
                let matched = match creds {
                    Some((u, p)) => registry.authenticate_mua(&u, &p).await,
                    None => None,
                };
                if let Some(st) = matched {
                    authed_state = Some(st);
                    failed_attempts = 0;
                    let resp = format!("{tag} OK authenticated\r\n");
                    let _ = writer.write_all(resp.as_bytes()).await;
                } else {
                    failed_attempts = failed_attempts.saturating_add(1);
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                    let resp = format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n");
                    let _ = writer.write_all(resp.as_bytes()).await;
                    if failed_attempts >= 3 {
                        break;
                    }
                }
            }
            "AUTHENTICATE" => {
                let parts: Vec<&str> = effective_rest.split_whitespace().collect();
                let b64_payload = if parts.len() >= 2 {
                    parts[1].to_string()
                } else {
                    let _ = writer.write_all(b"+ \r\n").await;
                    let mut auth_line = String::new();
                    if reader.read_line(&mut auth_line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    auth_line.trim().to_string()
                };
                let creds = extract_plain_credentials(&b64_payload);
                let matched = match creds {
                    Some((u, p)) => registry.authenticate_mua(&u, &p).await,
                    None => None,
                };
                if let Some(st) = matched {
                    authed_state = Some(st);
                    failed_attempts = 0;
                    let resp = format!("{tag} OK authenticated\r\n");
                    let _ = writer.write_all(resp.as_bytes()).await;
                } else {
                    failed_attempts = failed_attempts.saturating_add(1);
                    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                    let resp = format!("{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n");
                    let _ = writer.write_all(resp.as_bytes()).await;
                    if failed_attempts >= 3 {
                        break;
                    }
                }
            }
            "NAMESPACE" => {
                let resp = format!(
                    "* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n{tag} OK NAMESPACE completed\r\n"
                );
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "LIST" | "LSUB" => {
                let pattern = parse_list_pattern(&effective_rest);
                let mut out = String::new();
                if pattern.is_empty() {
                    out.push_str(&format!("* {effective_cmd} (\\Noselect) \"/\" \"\"\r\n"));
                } else {
                    let folders = [
                        ("INBOX", "\\HasNoChildren"),
                        ("Requests", "\\HasNoChildren"),
                        ("Sent", "\\HasNoChildren \\Sent"),
                        ("Archive", "\\HasNoChildren \\Archive"),
                        ("Trash", "\\HasNoChildren \\Trash"),
                        ("Drafts", "\\HasNoChildren \\Drafts"),
                    ];
                    let pat_low = pattern.to_ascii_lowercase();
                    for (name, attrs) in folders {
                        if pat_low == "*" || pat_low == "%" || pat_low == name.to_ascii_lowercase()
                        {
                            out.push_str(&format!(
                                "* {effective_cmd} ({attrs}) \"/\" \"{name}\"\r\n"
                            ));
                        }
                    }
                }
                out.push_str(&format!("{tag} OK {effective_cmd} completed\r\n"));
                let _ = writer.write_all(out.as_bytes()).await;
            }
            "CREATE" | "SUBSCRIBE" | "UNSUBSCRIBE" | "DELETE" | "RENAME" => {
                let resp = format!("{tag} OK {effective_cmd} completed\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "STATUS" => {
                let state = authed_state.as_ref().expect("checked authed");
                let (mb_token, _) = split_first_imap_token(&effective_rest);
                let folder = parse_folder(&mb_token);
                let msgs = folder_messages(state, folder).await;
                let unseen = msgs.iter().filter(|(_, m)| !m.read).count();
                let resp = format!(
                    "* STATUS \"{}\" (MESSAGES {} RECENT 0 UNSEEN {unseen} UIDNEXT {} UIDVALIDITY 1)\r\n{tag} OK STATUS completed\r\n",
                    mb_token.trim_matches('"'),
                    msgs.len(),
                    msgs.len() + 1
                );
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "SELECT" | "EXAMINE" => {
                let state = authed_state.as_ref().expect("checked authed");
                let (mb_token, _) = split_first_imap_token(&effective_rest);
                selected_folder = parse_folder(&mb_token);
                let msgs = folder_messages(state, selected_folder).await;
                let resp = format!(
                    "* {} EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 1]\r\n* OK [UIDNEXT {}]\r\n* FLAGS (\\Seen \\Flagged \\Deleted \\Draft \\Answered)\r\n{tag} OK [READ-WRITE] {effective_cmd} completed\r\n",
                    msgs.len(),
                    msgs.len() + 1
                );
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "SEARCH" => {
                let state = authed_state.as_ref().expect("checked authed");
                let msgs = folder_messages(state, selected_folder).await;
                let upper_r = effective_rest.to_ascii_uppercase();
                let ids: Vec<String> = msgs
                    .iter()
                    .filter(|(_, m)| {
                        if upper_r.contains("UNSEEN") {
                            !m.read
                        } else if upper_r.contains("SEEN") {
                            m.read
                        } else if upper_r.contains("FLAGGED") {
                            m.starred
                        } else {
                            true
                        }
                    })
                    .map(|(uid, _)| uid.to_string())
                    .collect();
                let resp = format!(
                    "* SEARCH {}\r\n{tag} OK SEARCH completed\r\n",
                    ids.join(" ")
                );
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "FETCH" => {
                let state = authed_state.as_ref().expect("checked authed");
                let mut sp = effective_rest.splitn(2, ' ');
                let seq_set = sp.next().unwrap_or("1:*");
                let what_raw = sp.next().unwrap_or("FLAGS");
                let what = what_raw.to_ascii_uppercase();
                let msgs = folder_messages(state, selected_folder).await;

                let mut resp_bytes: Vec<u8> = Vec::new();
                for (seq, m) in &msgs {
                    if !matches_seq_set(*seq, seq_set) {
                        continue;
                    }
                    let pm = build_mime_message(state, m).await;
                    let mut line_items: Vec<Vec<u8>> = Vec::new();

                    if what.contains("UID") || is_uid {
                        line_items.push(format!("UID {seq}").into_bytes());
                    }
                    if what.contains("FLAGS") {
                        line_items.push(format!("FLAGS ({})", flags_string(m)).into_bytes());
                    }
                    if what.contains("RFC822.SIZE") {
                        line_items
                            .push(format!("RFC822.SIZE {}", pm.full_rfc5322.len()).into_bytes());
                    }
                    if what.contains("INTERNALDATE") {
                        line_items.push(
                            format!(
                                "INTERNALDATE \"{}\"",
                                format_imap_internaldate(&m.sent_at_utc)
                            )
                            .into_bytes(),
                        );
                    }
                    if what.contains("BODYSTRUCTURE") {
                        line_items.push(format!("BODYSTRUCTURE {}", pm.bodystructure).into_bytes());
                    }

                    let body_specs = find_body_requests(&what);
                    for spec in &body_specs {
                        let close_pos = spec.find(']').unwrap_or(spec.len() - 1);
                        let inner = &spec[1..close_pos];
                        let tail = &spec[close_pos + 1..];
                        let partial = extract_partial_range(tail);

                        let (label, source): (String, &[u8]) = if inner.starts_with("HEADER") {
                            ("BODY[HEADER]".to_string(), &pm.headers_crlf)
                        } else if inner == "TEXT" {
                            ("BODY[TEXT]".to_string(), &pm.body_full)
                        } else if inner.is_empty() {
                            if let Some((start, _)) = partial {
                                (format!("BODY[]<{start}>"), &pm.full_rfc5322)
                            } else {
                                ("BODY[]".to_string(), &pm.full_rfc5322)
                            }
                        } else if let Some(part_num_str) = inner.strip_suffix(".MIME") {
                            let part_idx = part_num_str
                                .split('.')
                                .next()
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(1)
                                .saturating_sub(1);
                            let slice = pm
                                .parts
                                .get(part_idx)
                                .map(|p| p.mime_headers.as_slice())
                                .unwrap_or(b"\r\n");
                            (format!("BODY[{inner}]"), slice)
                        } else if let Ok(part_num) =
                            inner.split('.').next().unwrap_or("").parse::<usize>()
                        {
                            let part_idx = part_num.saturating_sub(1);
                            let slice = pm
                                .parts
                                .get(part_idx)
                                .map(|p| p.body.as_slice())
                                .unwrap_or(b"");
                            (format!("BODY[{inner}]"), slice)
                        } else {
                            (format!("BODY[{inner}]"), &pm.full_rfc5322)
                        };

                        let final_slice = if let Some((start, count)) = partial {
                            let s = start.min(source.len());
                            let e = s.saturating_add(count).min(source.len());
                            &source[s..e]
                        } else {
                            source
                        };
                        let mut item = Vec::new();
                        append_literal_field(&mut item, &label, final_slice);
                        line_items.push(item);
                    }

                    if has_rfc822_body_request(&what)
                        && !body_specs.iter().any(|s| s.starts_with("[]"))
                    {
                        let mut item = Vec::new();
                        append_literal_field(&mut item, "RFC822", &pm.full_rfc5322);
                        line_items.push(item);
                    }

                    if line_items.is_empty() {
                        line_items.push(format!("FLAGS ({})", flags_string(m)).into_bytes());
                    }

                    resp_bytes.extend_from_slice(format!("* {seq} FETCH (").as_bytes());
                    for (i, item) in line_items.iter().enumerate() {
                        if i > 0 {
                            resp_bytes.push(b' ');
                        }
                        resp_bytes.extend_from_slice(item);
                    }
                    resp_bytes.extend_from_slice(b")\r\n");
                }
                resp_bytes.extend_from_slice(format!("{tag} OK FETCH completed\r\n").as_bytes());
                let _ = writer.write_all(&resp_bytes).await;
            }
            "STORE" => {
                let state = authed_state.as_ref().expect("checked authed");
                let mut sp = effective_rest.splitn(3, ' ');
                let seq_set = sp.next().unwrap_or("1");
                let mode = sp.next().unwrap_or("+FLAGS").to_ascii_uppercase();
                let flags_raw = sp.next().unwrap_or("");
                let msgs = folder_messages(state, selected_folder).await;
                let add = !mode.starts_with('-');
                let mut out = String::new();
                for (seq, m) in &msgs {
                    if !matches_seq_set(*seq, seq_set) {
                        continue;
                    }
                    if flags_raw.contains("\\Seen") {
                        let _ = state
                            .apply_and_broadcast_mutation(CrdtMutation::SetReadFlag {
                                msg_id: m.msg_id.clone(),
                                read: add,
                            })
                            .await;
                    }
                    if flags_raw.contains("\\Flagged") {
                        let _ = state
                            .apply_and_broadcast_mutation(CrdtMutation::SetStarredFlag {
                                msg_id: m.msg_id.clone(),
                                starred: add,
                            })
                            .await;
                    }
                    if flags_raw.contains("\\Deleted") && add {
                        let _ = state
                            .apply_and_broadcast_mutation(CrdtMutation::MoveFolder {
                                msg_id: m.msg_id.clone(),
                                folder: Folder::Trash,
                            })
                            .await;
                    }
                    out.push_str(&format!("* {seq} FETCH (FLAGS ({}))\r\n", flags_string(m)));
                }
                out.push_str(&format!("{tag} OK STORE completed\r\n"));
                let _ = writer.write_all(out.as_bytes()).await;
            }
            "COPY" | "MOVE" => {
                let state = authed_state.as_ref().expect("checked authed");
                let mut sp = effective_rest.splitn(2, ' ');
                let seq_set = sp.next().unwrap_or("1");
                let dest_raw = sp.next().unwrap_or("Inbox");
                let dest_folder = parse_folder(dest_raw);
                let msgs = folder_messages(state, selected_folder).await;
                let mut out = String::new();
                for (seq, m) in &msgs {
                    if matches_seq_set(*seq, seq_set) {
                        let _ = state
                            .apply_and_broadcast_mutation(CrdtMutation::MoveFolder {
                                msg_id: m.msg_id.clone(),
                                folder: dest_folder,
                            })
                            .await;
                        if effective_cmd == "MOVE" {
                            out.push_str(&format!("* {seq} EXPUNGE\r\n"));
                        }
                    }
                }
                out.push_str(&format!("{tag} OK {effective_cmd} completed\r\n"));
                let _ = writer.write_all(out.as_bytes()).await;
            }
            "APPEND" => {
                let state = authed_state.as_ref().expect("checked authed");
                let (mb_token, after_mb) = split_first_imap_token(&effective_rest);
                let target_folder = parse_folder(&mb_token);
                let (lit_len, is_literal_plus) = parse_imap_literal(after_mb);
                if lit_len > MAX_IMAP_APPEND_BYTES {
                    let _ = writer
                        .write_all(
                            format!("{tag} NO [TOOBIG] APPEND exceeds 35 MiB limit\r\n").as_bytes(),
                        )
                        .await;
                    break;
                }

                if !is_literal_plus {
                    let _ = writer.write_all(b"+ Ready for literal data\r\n").await;
                }

                let mut buf = vec![0u8; lit_len];
                if lit_len > 0 && reader.read_exact(&mut buf).await.is_err() {
                    break;
                }
                let mut trailing = String::new();
                let _ = reader.read_line(&mut trailing).await;

                let raw_text = String::from_utf8_lossy(&buf).to_string();
                let (_, to_raw) = parse_appended_headers(&raw_text);
                let (subject, body, _atts) = parse_rfc5322_full_bytes(&buf);
                let to_canonical = match parse_bridge_recipient(&to_raw) {
                    Ok(RouteTarget::Native(a)) => a.canonical(),
                    Ok(RouteTarget::LegacySmtpBridge(s)) => s,
                    Err(_) => to_raw,
                };

                // Deduplicate when Thunderbird appends to Sent right after SMTP loopback already recorded it
                let already_in_sent = if target_folder == Folder::Sent {
                    let crdt = state.crdt.read().await;
                    crdt.messages.values().any(|m| {
                        m.folder == Folder::Sent
                            && m.subject == subject
                            && (to_canonical.is_empty() || m.to == to_canonical)
                    })
                } else {
                    false
                };

                if !already_in_sent {
                    let stored = StoredMessage {
                        msg_id: format!("msg-{}", Uuid::new_v4()),
                        thread_id: format!("thr-{}", Uuid::new_v4()),
                        from: state.config.address.canonical(),
                        to: to_canonical,
                        subject,
                        body_markdown: body,
                        sent_at_utc: Utc::now().to_rfc3339(),
                        auth_mode: AuthMode::SignedNonRepudiable,
                        compliance_audited: false,
                        compliance_notice: None,
                        folder: target_folder,
                        read: after_mb.contains("\\Seen") || target_folder == Folder::Sent,
                        starred: after_mb.contains("\\Flagged"),
                        labels: BTreeSet::new(),
                        legacy_downgraded: false,
                        shredded: false,
                        content_digest_hex: None,
                        request_delivery_receipt: false,
                        delivery_receipt: None,
                        trusted_pass: false,
                        delivery_transport: None,
                        attachments: Vec::new(),
                    };
                    let _ = state
                        .apply_and_broadcast_mutation(CrdtMutation::RecordMessage { msg: stored })
                        .await;
                }

                let next_uid = folder_messages(state, target_folder).await.len() + 1;
                let resp = format!("{tag} OK [APPENDUID 1 {next_uid}] APPEND completed\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "IDLE" => {
                if writer.write_all(b"+ idling\r\n").await.is_err() {
                    break;
                }
                let mut idle_line = String::new();
                loop {
                    idle_line.clear();
                    let Ok(rn) = reader.read_line(&mut idle_line).await else {
                        return;
                    };
                    if rn == 0 {
                        return;
                    }
                    if idle_line.trim().eq_ignore_ascii_case("DONE") {
                        break;
                    }
                }
                let resp = format!("{tag} OK IDLE terminated\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "NOOP" | "CHECK" | "EXPUNGE" | "CLOSE" => {
                let resp = format!("{tag} OK {effective_cmd} completed\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "LOGOUT" => {
                let resp =
                    format!("* BYE FSMP IMAP Bridge signing off\r\n{tag} OK LOGOUT completed\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
                break;
            }
            _ => {
                let resp = format!("{tag} BAD Unsupported command\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
            }
        }
    }
}

fn split_first_imap_token(s: &str) -> (String, &str) {
    let trimmed = s.trim_start();
    if let Some(after_q) = trimmed.strip_prefix('"') {
        if let Some(end_q) = after_q.find('"') {
            let tok = after_q[..end_q].to_string();
            let rest = after_q[end_q + 1..].trim_start();
            return (tok, rest);
        }
    }
    match trimmed.split_once(' ') {
        Some((tok, rest)) => (tok.to_string(), rest.trim_start()),
        None => (trimmed.to_string(), ""),
    }
}

fn parse_list_pattern(rest: &str) -> String {
    let (_, after_ref) = split_first_imap_token(rest);
    let (pat, _) = split_first_imap_token(after_ref);
    pat
}

const MAX_IMAP_APPEND_BYTES: usize = 35 * 1024 * 1024;

fn parse_imap_literal(s: &str) -> (usize, bool) {
    if let Some(open) = s.rfind('{') {
        if let Some(close_rel) = s[open..].find('}') {
            let inside = &s[open + 1..open + close_rel];
            let is_plus = inside.ends_with('+');
            let num_str = inside.trim_end_matches('+');
            if let Ok(len) = num_str.parse::<usize>() {
                return (len, is_plus);
            }
        }
    }
    (0, false)
}

fn parse_appended_headers(raw: &str) -> (String, String) {
    let normalized = raw.replace("\r\n", "\n");
    let headers_part = normalized.split("\n\n").next().unwrap_or("");
    let mut subject = "(no subject)".to_string();
    let mut to = String::new();
    for line in headers_part.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("subject") {
                subject = v.trim().to_string();
            } else if k.trim().eq_ignore_ascii_case("to") {
                to = v.trim().to_string();
            }
        }
    }
    (subject, to)
}

fn matches_seq_set(seq: u32, spec: &str) -> bool {
    for part in spec.split(',') {
        if let Some((a, b)) = part.split_once(':') {
            let start: u32 = a.parse().unwrap_or(1);
            let end: u32 = if b == "*" {
                u32::MAX
            } else {
                b.parse().unwrap_or(start)
            };
            if seq >= start && seq <= end {
                return true;
            }
        } else if let Ok(exact) = part.parse::<u32>() {
            if seq == exact {
                return true;
            }
        }
    }
    false
}

/// Exercises internal IMAP token/section/sequence parsers without I/O (used by cargo-fuzz).
pub fn fuzz_imap_parsers(input: &str) {
    let _ = parse_folder(input);
    let _ = extract_login_credentials(input);
    let _ = extract_plain_credentials(input);
    let _ = find_body_requests(&input.to_ascii_uppercase());
    let _ = extract_partial_range(input);
    let _ = parse_list_pattern(input);
    let _ = parse_imap_literal(input);
    let _ = parse_appended_headers(input);
    let _ = matches_seq_set(1, input);
}

#[cfg(test)]
mod tests {
    use super::*;
    use fsmp_crdt::StoredAttachmentMeta;

    #[test]
    fn builds_multipart_mixed_rfc5322_and_bodystructure_for_attachments() {
        let pdf_bytes = b"%PDF-1.4\nhello attachment\n%%EOF".to_vec();
        let msg = StoredMessage {
            msg_id: "msg-0123456789abcdef0123".to_string(),
            thread_id: "thr-1".to_string(),
            from: "alice@celeste-k4m2.fsmp".to_string(),
            to: "bob@acme.example.fsmp".to_string(),
            subject: "With Attachment".to_string(),
            body_markdown: "Hello Bob!".to_string(),
            sent_at_utc: "2026-12-16T09:00:00Z".to_string(),
            auth_mode: AuthMode::SignedNonRepudiable,
            compliance_audited: false,
            compliance_notice: None,
            folder: Folder::Inbox,
            read: false,
            starred: false,
            labels: BTreeSet::new(),
            legacy_downgraded: false,
            shredded: false,
            content_digest_hex: None,
            request_delivery_receipt: false,
            delivery_receipt: None,
            trusted_pass: false,
            delivery_transport: None,
            attachments: vec![StoredAttachmentMeta {
                filename: "report.pdf".to_string(),
                mime_type: "application/pdf".to_string(),
                real_size: pdf_bytes.len() as u64,
                k_blob: [1u8; 32],
                plaintext_blake3: [0u8; 32],
                locators: vec!["00".repeat(32)],
            }],
        };

        let pm = build_prepared_mime_with_resolver(&msg, vec![pdf_bytes.clone()]);
        assert!(pm.bodystructure.contains("\"MIXED\""));
        assert!(pm.bodystructure.contains("\"APPLICATION\" \"PDF\""));
        assert!(pm.bodystructure.contains("\"FILENAME\" \"report.pdf\""));
        assert_eq!(pm.parts.len(), 2);

        let full_str = String::from_utf8_lossy(&pm.full_rfc5322);
        assert!(full_str.contains("multipart/mixed"));
        assert!(full_str.contains("filename=\"report.pdf\""));
        assert!(full_str.contains("X-FSMP-Sender-Class: personal-open; domain=celeste-k4m2\r\n"));

        let mut org_msg = msg.clone();
        org_msg.from = "bob@acme.example.fsmp".to_string();
        org_msg.to = "alice@celeste-k4m2.fsmp".to_string();
        let org_pm = build_prepared_mime_with_resolver(&org_msg, vec![pdf_bytes.clone()]);
        let org_raw = String::from_utf8_lossy(&org_pm.full_rfc5322);
        assert!(org_raw.contains("X-FSMP-Sender-Class: org-dns-verified; domain=acme.example\r\n"));

        let compact_b64: Vec<u8> = pm.parts[1]
            .body
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        let decoded = B64.decode(&compact_b64).unwrap();
        assert_eq!(decoded, pdf_bytes);
    }

    #[test]
    fn parses_imap_login_and_sasl_plain_credentials() {
        assert_eq!(
            extract_login_credentials("alice@celeste-k4m2.fsmp \"my secret pw\""),
            Some((
                "alice@celeste-k4m2.fsmp".to_string(),
                "my secret pw".to_string()
            ))
        );
        assert_eq!(
            extract_login_credentials("\"bob@acme.example.fsmp\" pass123"),
            Some(("bob@acme.example.fsmp".to_string(), "pass123".to_string()))
        );
        let plain_b64 = B64.encode(b"\0alice.smith@celeste-k4m2.fsmp\0strong-pass");
        assert_eq!(
            extract_plain_credentials(&plain_b64),
            Some((
                "alice.smith@celeste-k4m2.fsmp".to_string(),
                "strong-pass".to_string()
            ))
        );
    }

    #[test]
    fn sanitizes_injected_headers_and_handles_multibyte_short_msg_id() {
        let mut msg = StoredMessage {
            msg_id: "à-🔥".to_string(),
            thread_id: "thr-1".to_string(),
            from: "alice@celeste-k4m2.fsmp".to_string(),
            to: "bob@acme.example.fsmp".to_string(),
            subject: "Sub\r\nBcc: evil@attacker".to_string(),
            body_markdown: "Hi".to_string(),
            sent_at_utc: "2026-12-18T00:00:00Z\r\nX-Injected: yes".to_string(),
            auth_mode: AuthMode::SignedNonRepudiable,
            compliance_audited: false,
            compliance_notice: Some("ok\r\nEvil: true".to_string()),
            folder: Folder::Inbox,
            read: false,
            starred: false,
            labels: BTreeSet::new(),
            legacy_downgraded: false,
            shredded: false,
            content_digest_hex: Some("aa\r\nEvil: 1".to_string()),
            request_delivery_receipt: false,
            delivery_receipt: None,
            trusted_pass: false,
            delivery_transport: None,
            attachments: vec![StoredAttachmentMeta {
                filename: "x\r\ny.txt".to_string(),
                mime_type: "text/plain\r\nEvil: 2".to_string(),
                real_size: 2,
                k_blob: [1u8; 32],
                plaintext_blake3: [2u8; 32],
                locators: vec!["00".repeat(32)],
            }],
        };
        msg.labels.clear();
        let pm = build_prepared_mime_with_resolver(&msg, vec![b"ok".to_vec()]);
        let raw = String::from_utf8_lossy(&pm.full_rfc5322);
        assert!(!raw.contains("\r\nBcc:"));
        assert!(!raw.contains("\r\nX-Injected:"));
        assert!(!raw.contains("\r\nEvil:"));
        assert!(raw.contains("----FSMP-MIXED-"));
    }
}
