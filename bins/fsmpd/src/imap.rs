use crate::state::AppState;
use fsmp_crdt::{CrdtMutation, Folder, StoredMessage};
use fsmp_identity::FsmpAddress;
use fsmp_wire::AuthMode;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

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
    let clean = name.trim_matches('"').to_ascii_lowercase();
    match clean.as_str() {
        "sent" => Folder::Sent,
        "archive" => Folder::Archive,
        "trash" => Folder::Trash,
        "drafts" => Folder::Drafts,
        _ => Folder::Inbox,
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
    f.join(" ")
}

async fn handle_imap_conn(stream: TcpStream, state: Arc<AppState>) {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    if writer
        .write_all(b"* OK [CAPABILITY IMAP4rev1 LITERAL+ AUTH=PLAIN NAMESPACE UIDPLUS] FSMP IMAP Bridge\r\n")
        .await
        .is_err()
    {
        return;
    }

    let mut selected_folder = Folder::Inbox;

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.splitn(3, ' ');
        let tag = parts.next().unwrap_or("*");
        let cmd = parts.next().unwrap_or("").to_ascii_uppercase();
        let rest = parts.next().unwrap_or("").trim();

        let (is_uid, effective_cmd, effective_rest) = if cmd == "UID" {
            let mut sub = rest.splitn(2, ' ');
            let sc = sub.next().unwrap_or("").to_ascii_uppercase();
            let sr = sub.next().unwrap_or("").trim();
            (true, sc, sr)
        } else {
            (false, cmd, rest)
        };

        match effective_cmd.as_str() {
            "CAPABILITY" => {
                let resp = format!(
                    "* CAPABILITY IMAP4rev1 LITERAL+ AUTH=PLAIN NAMESPACE UIDPLUS\r\n{tag} OK CAPABILITY completed\r\n"
                );
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "LOGIN" | "AUTHENTICATE" => {
                let resp = format!("{tag} OK authenticated\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "NAMESPACE" => {
                let resp = format!("* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n{tag} OK NAMESPACE completed\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "LIST" | "LSUB" => {
                let mut out = String::new();
                for name in ["INBOX", "Sent", "Archive", "Trash", "Drafts"] {
                    out.push_str(&format!("* {effective_cmd} (\\HasNoChildren) \"/\" \"{name}\"\r\n"));
                }
                out.push_str(&format!("{tag} OK {effective_cmd} completed\r\n"));
                let _ = writer.write_all(out.as_bytes()).await;
            }
            "STATUS" => {
                let mb_name = effective_rest.split_whitespace().next().unwrap_or("INBOX");
                let folder = parse_folder(mb_name);
                let msgs = folder_messages(&state, folder).await;
                let unseen = msgs.iter().filter(|(_, m)| !m.read).count();
                let resp = format!(
                    "* STATUS {mb_name} (MESSAGES {} RECENT 0 UNSEEN {unseen} UIDNEXT {} UIDVALIDITY 1)\r\n{tag} OK STATUS completed\r\n",
                    msgs.len(),
                    msgs.len() + 1
                );
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "SELECT" | "EXAMINE" => {
                selected_folder = parse_folder(effective_rest);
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
            "NOOP" | "CHECK" | "EXPUNGE" | "CLOSE" => {
                let resp = format!("{tag} OK {effective_cmd} completed\r\n");
                let _ = writer.write_all(resp.as_bytes()).await;
            }
            "LOGOUT" => {
                let resp = format!("* BYE FSMP IMAP Bridge signing off\r\n{tag} OK LOGOUT completed\r\n");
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

fn matches_seq_set(seq: u32, spec: &str) -> bool {
    for part in spec.split(',') {
        if let Some((a, b)) = part.split_once(':') {
            let start: u32 = a.parse().unwrap_or(1);
            let end: u32 = if b == "*" { u32::MAX } else { b.parse().unwrap_or(start) };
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
