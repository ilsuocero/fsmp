use crate::state::AppState;
use chrono::Utc;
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

pub async fn run_imap_server(state: Arc<AppState>) {
    let listener = match TcpListener::bind(&state.config.imap_addr).await {
        Ok(l) => l,
        Err(e) => {
            warn!("IMAP loopback bind failed on {}: {e}", state.config.imap_addr);
            return;
        }
    };
    info!("IMAP loopback bridge listening on {}", state.config.imap_addr);

    loop {
        if let Ok((stream, _)) = listener.accept().await {
            let st = state.clone();
            tokio::spawn(async move {
                handle_imap_conn(stream, st).await;
            });
        }
    }
}

fn parse_folder(name: &str) -> Folder {
    let clean = name.trim().trim_matches('"').to_ascii_lowercase();
    if clean == "sent" || clean == "posta inviata" || clean.ends_with("/sent") {
        Folder::Sent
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
    list.sort_by(|a, b| a.sent_at_utc.cmp(&b.sent_at_utc).then(a.msg_id.cmp(&b.msg_id)));
    list.into_iter()
        .enumerate()
        .map(|(idx, m)| ((idx as u32) + 1, m))
        .collect()
}

fn format_rfc5322(msg: &StoredMessage) -> String {
    let from_bridge = FsmpAddress::parse(&msg.from)
        .map(|a| a.to_bridge_email())
        .unwrap_or_else(|_| msg.from.clone());
    let to_bridge = FsmpAddress::parse(&msg.to)
        .map(|a| a.to_bridge_email())
        .unwrap_or_else(|_| msg.to.clone());
    let auth_hdr = match msg.auth_mode {
        AuthMode::SignedPecGrade => "SignedPecGrade",
        AuthMode::DeniableConfidential => "DeniableConfidential",
    };
    let mut out = format!(
        "From: {from_bridge}\r\nTo: {to_bridge}\r\nSubject: {}\r\nDate: {}\r\nMessage-ID: <{}@fsmp>\r\nX-FSMP-Sender: {}\r\nX-FSMP-Auth: {auth_hdr}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
        msg.subject, msg.sent_at_utc, msg.msg_id, msg.from, msg.body_markdown
    );
    if let Some(notice) = &msg.compliance_notice {
        out = format!("X-FSMP-Compliance: {notice}\r\n{out}");
    }
    out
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

async fn handle_imap_conn(stream: TcpStream, state: Arc<AppState>) {
    let (reader_half, mut writer) = stream.into_split();
    let mut reader = BufReader::new(reader_half);

    if writer
        .write_all(format!("* OK [CAPABILITY {CAPABILITY_STR}] FSMP IMAP Bridge\r\n").as_bytes())
        .await
        .is_err()
    {
        return;
    }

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

        match effective_cmd.as_str() {
            "CAPABILITY" => {
                let resp =
                    format!("* CAPABILITY {CAPABILITY_STR}\r\n{tag} OK CAPABILITY completed\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "LOGIN" => {
                let resp = format!("{tag} OK authenticated\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "AUTHENTICATE" => {
                if effective_rest.split_whitespace().count() <= 1 {
                    let _ = writer.write_all(b"+ \r\n").await;
                    let mut auth_line = String::new();
                    if reader.read_line(&mut auth_line).await.unwrap_or(0) == 0 {
                        break;
                    }
                }
                let resp = format!("{tag} OK authenticated\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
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
                        ("Sent", "\\HasNoChildren \\Sent"),
                        ("Archive", "\\HasNoChildren \\Archive"),
                        ("Trash", "\\HasNoChildren \\Trash"),
                        ("Drafts", "\\HasNoChildren \\Drafts"),
                    ];
                    let pat_low = pattern.to_ascii_lowercase();
                    for (name, attrs) in folders {
                        if pat_low == "*"
                            || pat_low == "%"
                            || pat_low == name.to_ascii_lowercase()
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
                let (mb_token, _) = split_first_imap_token(&effective_rest);
                let folder = parse_folder(&mb_token);
                let msgs = folder_messages(&state, folder).await;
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
                let (mb_token, _) = split_first_imap_token(&effective_rest);
                selected_folder = parse_folder(&mb_token);
                let msgs = folder_messages(&state, selected_folder).await;
                let resp = format!(
                    "* {} EXISTS\r\n* 0 RECENT\r\n* OK [UIDVALIDITY 1]\r\n* OK [UIDNEXT {}]\r\n* FLAGS (\\Seen \\Flagged \\Deleted \\Draft \\Answered)\r\n{tag} OK [READ-WRITE] {effective_cmd} completed\r\n",
                    msgs.len(),
                    msgs.len() + 1
                );
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "SEARCH" => {
                let msgs = folder_messages(&state, selected_folder).await;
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
                let resp = format!("* SEARCH {}\r\n{tag} OK SEARCH completed\r\n", ids.join(" "));
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "FETCH" => {
                let mut sp = effective_rest.splitn(2, ' ');
                let seq_set = sp.next().unwrap_or("1:*");
                let what = sp.next().unwrap_or("FLAGS").to_ascii_uppercase();
                let msgs = folder_messages(&state, selected_folder).await;
                let mut out = String::new();
                for (seq, m) in &msgs {
                    if !matches_seq_set(*seq, seq_set) {
                        continue;
                    }
                    let raw_msg = format_rfc5322(m);
                    let mut fields = Vec::new();
                    if what.contains("UID") || is_uid {
                        fields.push(format!("UID {seq}"));
                    }
                    if what.contains("FLAGS") {
                        fields.push(format!("FLAGS ({})", flags_string(m)));
                    }
                    if what.contains("RFC822.SIZE") {
                        fields.push(format!("RFC822.SIZE {}", raw_msg.len()));
                    }
                    if what.contains("INTERNALDATE") {
                        fields.push("INTERNALDATE \"15-Dec-2026 12:00:00 +0000\"".to_string());
                    }
                    if what.contains("BODY.PEEK[HEADER") || what.contains("BODY[HEADER") {
                        let hdr = raw_msg.split("\r\n\r\n").next().unwrap_or("");
                        let hdr_full = format!("{hdr}\r\n\r\n");
                        fields.push(format!("BODY[HEADER] {{{}}}\r\n{hdr_full}", hdr_full.len()));
                    } else if what.contains("BODY[]")
                        || what.contains("BODY.PEEK[]")
                        || what.contains("RFC822")
                    {
                        fields.push(format!("BODY[] {{{}}}\r\n{raw_msg}", raw_msg.len()));
                    }
                    if fields.is_empty() {
                        fields.push(format!("FLAGS ({})", flags_string(m)));
                    }
                    out.push_str(&format!("* {seq} FETCH ({})\r\n", fields.join(" ")));
                }
                out.push_str(&format!("{tag} OK FETCH completed\r\n"));
                let _ = writer.write_all(out.as_bytes()).await;
            }
            "STORE" => {
                let mut sp = effective_rest.splitn(3, ' ');
                let seq_set = sp.next().unwrap_or("1");
                let mode = sp.next().unwrap_or("+FLAGS").to_ascii_uppercase();
                let flags_raw = sp.next().unwrap_or("");
                let msgs = folder_messages(&state, selected_folder).await;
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
                let mut sp = effective_rest.splitn(2, ' ');
                let seq_set = sp.next().unwrap_or("1");
                let dest_raw = sp.next().unwrap_or("Inbox");
                let dest_folder = parse_folder(dest_raw);
                let msgs = folder_messages(&state, selected_folder).await;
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
                let (mb_token, after_mb) = split_first_imap_token(&effective_rest);
                let target_folder = parse_folder(&mb_token);
                let (lit_len, is_literal_plus) = parse_imap_literal(after_mb);

                if !is_literal_plus {
                    let _ = writer.write_all(b"+ Ready for literal data\r\n").await;
                }

                let mut buf = vec![0u8; lit_len];
                if lit_len > 0 && reader.read_exact(&mut buf).await.is_err() {
                    break;
                }
                // Consume trailing CRLF following literal payload
                let mut trailing = String::new();
                let _ = reader.read_line(&mut trailing).await;

                let raw_text = String::from_utf8_lossy(&buf).to_string();
                let (subject, to_raw, body) = parse_appended_rfc5322(&raw_text);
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
                        auth_mode: AuthMode::SignedPecGrade,
                        compliance_audited: false,
                        compliance_notice: None,
                        folder: target_folder,
                        read: after_mb.contains("\\Seen") || target_folder == Folder::Sent,
                        starred: after_mb.contains("\\Flagged"),
                        labels: BTreeSet::new(),
                        legacy_downgraded: false,
                        shredded: false,
                    };
                    let _ = state
                        .apply_and_broadcast_mutation(CrdtMutation::RecordMessage { msg: stored })
                        .await;
                }

                let next_uid = folder_messages(&state, target_folder).await.len() + 1;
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
                let resp = format!(
                    "* BYE FSMP IMAP Bridge signing off\r\n{tag} OK LOGOUT completed\r\n"
                );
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

fn parse_appended_rfc5322(raw: &str) -> (String, String, String) {
    let normalized = raw.replace("\r\n", "\n");
    let (headers_part, body_part) = match normalized.split_once("\n\n") {
        Some((h, b)) => (h, b),
        None => ("", normalized.as_str()),
    };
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
    (subject, to, body_part.trim_end().to_string())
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
