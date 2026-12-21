//! IMAP4rev1 command helpers (`FETCH`, `SEARCH`, `STORE`, `COPY`, `MOVE`, `APPEND`)
//! supporting both sequence-number and `UID` forms, `BODY.PEEK`, header-field slicing,
//! and cached PADMÉ attachment rendering.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use fsmp_identity::SenderTrustStatus;
use fsmp_vault::{MailboxDb, StoredMessage};
use tokio::io::AsyncWriteExt;

use crate::{
    attachments::{load_cached_blob, OVERFLOW_MANIFEST_MIME},
    mime::{build_rfc5322_message, extract_header_block, filter_header_fields, parse_rfc5322_mime},
};

#[derive(Clone)]
pub struct ImapAccountHandle {
    pub db: Arc<Mutex<MailboxDb>>,
    pub data_dir: Option<PathBuf>,
    pub vault_mk: Option<[u8; 32]>,
    pub address: String,
}

impl ImapAccountHandle {
    pub fn simple(db: Arc<Mutex<MailboxDb>>) -> Self {
        Self {
            db,
            data_dir: None,
            vault_mk: None,
            address: String::new(),
        }
    }

    pub fn resolve_attachments(&self, msg: &StoredMessage) -> Vec<(String, String, Vec<u8>)> {
        let (Some(dir), Some(mk)) = (&self.data_dir, &self.vault_mk) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for att in &msg.attachments {
            if att.mime_type == OVERFLOW_MANIFEST_MIME {
                continue;
            }
            if let Ok(Some(bytes)) = load_cached_blob(dir, mk, &att.blob_id) {
                out.push((att.filename.clone(), att.mime_type.clone(), bytes));
            }
        }
        out
    }
}

pub fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').to_string()
}

pub fn parse_id_set(spec: &str, available: &[i64]) -> Vec<i64> {
    let mut out = Vec::new();
    let max_id = available.iter().copied().max().unwrap_or(0);
    for part in spec.split(',') {
        let p = part.trim();
        if let Some((a, b)) = p.split_once(':') {
            let start: i64 = a.parse().unwrap_or(1);
            let end: i64 = if b == "*" {
                max_id
            } else {
                b.parse().unwrap_or(max_id)
            };
            let (lo, hi) = if start <= end {
                (start, end)
            } else {
                (end, start)
            };
            for &id in available {
                if id >= lo && id <= hi && !out.contains(&id) {
                    out.push(id);
                }
            }
        } else if let Ok(exact) = p.parse::<i64>() {
            if available.contains(&exact) && !out.contains(&exact) {
                out.push(exact);
            }
        }
    }
    out
}

fn format_internal_date(unix_s: u64) -> String {
    let rfc = crate::mime::format_rfc2822_date(unix_s);
    // Input: "Thu, 01 Jan 1970 00:00:00 +0000" -> "01-Jan-1970 00:00:00 +0000"
    let parts: Vec<&str> = rfc.split_whitespace().collect();
    if parts.len() >= 6 {
        format!(
            "{}-{}-{} {} {}",
            parts[1], parts[2], parts[3], parts[4], parts[5]
        )
    } else {
        "01-Jan-1970 00:00:00 +0000".to_string()
    }
}

fn parse_header_fields_list(spec_upper: &str) -> Option<Vec<String>> {
    let key = "HEADER.FIELDS (";
    let start = spec_upper.find(key)? + key.len();
    let rest = &spec_upper[start..];
    let end = rest.find(')')?;
    let fields: Vec<String> = rest[..end]
        .split_whitespace()
        .map(|s| s.trim_matches(['(', ')']).to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if fields.is_empty() {
        None
    } else {
        Some(fields)
    }
}

fn wants_full_body(spec_upper: &str) -> bool {
    spec_upper.contains("BODY[]")
        || spec_upper.contains("BODY.PEEK[]")
        || spec_upper.contains("RFC822")
            && !spec_upper.contains("RFC822.SIZE")
            && !spec_upper.contains("RFC822.HEADER")
}

pub async fn handle_fetch<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    acct: &ImapAccountHandle,
    tag: &str,
    folder: &str,
    by_uid: bool,
    args: &str,
) -> std::io::Result<()> {
    let mut fp = args.splitn(2, ' ');
    let set_spec = fp.next().unwrap_or("1:*");
    let items_raw = fp.next().unwrap_or("FLAGS UID BODY[]");
    let items_upper = items_raw.to_ascii_uppercase();
    let is_peek = items_upper.contains("BODY.PEEK");
    let wants_full = wants_full_body(&items_upper) || items_upper == "ALL" || items_upper == "FULL";
    let header_fields = parse_header_fields_list(&items_upper);
    let wants_header_only = header_fields.is_none()
        && (items_upper.contains("BODY[HEADER]")
            || items_upper.contains("BODY.PEEK[HEADER]")
            || items_upper.contains("RFC822.HEADER"));
    let wants_int_date = items_upper.contains("INTERNALDATE");
    let wants_size = items_upper.contains("RFC822.SIZE");
    let wants_flags = items_upper.contains("FLAGS") || !by_uid;
    let wants_struct = items_upper.contains("BODYSTRUCTURE");

    let items = acct
        .db
        .lock()
        .ok()
        .and_then(|g| g.list_folder_with_flags(folder).ok())
        .unwrap_or_default();
    let all_ids: Vec<i64> = if by_uid {
        items.iter().map(|(u, _, _)| *u).collect()
    } else {
        (1..=items.len() as i64).collect()
    };
    let targets = parse_id_set(set_spec, &all_ids);

    for (idx, (uid, msg, deleted)) in items.iter().enumerate() {
        let seq = (idx + 1) as i64;
        let match_id = if by_uid { *uid } else { seq };
        if !targets.contains(&match_id) {
            continue;
        }
        let mut is_read = msg.read;
        if wants_full && !is_peek && !is_read {
            if let Ok(guard) = acct.db.lock() {
                let _ = guard.set_read_flag(*uid, true);
            }
            is_read = true;
        }

        let need_rfc = wants_full || wants_size || wants_header_only || header_fields.is_some();
        let rfc = if need_rfc {
            let atts = if wants_full || wants_size {
                acct.resolve_attachments(msg)
            } else {
                Vec::new()
            };
            build_rfc5322_message(*uid, msg, &atts)
        } else {
            String::new()
        };

        let mut flags = Vec::new();
        if is_read {
            flags.push("\\Seen");
        }
        if *deleted {
            flags.push("\\Deleted");
        }

        let mut parts = Vec::new();
        parts.push(format!("UID {uid}"));
        let _ = wants_flags;
        parts.push(format!("FLAGS ({})", flags.join(" ")));
        if wants_size {
            parts.push(format!("RFC822.SIZE {}", rfc.len()));
        }
        if wants_int_date {
            parts.push(format!(
                "INTERNALDATE \"{}\"",
                format_internal_date(msg.sent_at_s)
            ));
        }
        if wants_struct {
            parts.push(
                "BODYSTRUCTURE (\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"8BIT\" 0 0)"
                    .to_string(),
            );
        }

        let mut tail_literal: Option<(String, String)> = None;
        if let Some(fields) = &header_fields {
            let sliced = filter_header_fields(&rfc, fields);
            let field_label = fields.join(" ");
            tail_literal = Some((format!("BODY[HEADER.FIELDS ({field_label})]"), sliced));
        } else if wants_header_only {
            let hdrs = extract_header_block(&rfc).to_string();
            tail_literal = Some(("BODY[HEADER]".to_string(), hdrs));
        } else if wants_full {
            tail_literal = Some(("BODY[]".to_string(), rfc));
        }

        if let Some((label, body)) = tail_literal {
            let prefix = format!(
                "* {seq} FETCH ({} {label} {{{}}}\r\n",
                parts.join(" "),
                body.len()
            );
            w.write_all(prefix.as_bytes()).await?;
            w.write_all(body.as_bytes()).await?;
            w.write_all(b")\r\n").await?;
        } else {
            let line = format!("* {seq} FETCH ({})\r\n", parts.join(" "));
            w.write_all(line.as_bytes()).await?;
        }
    }
    let label = if by_uid { "UID FETCH" } else { "FETCH" };
    w.write_all(format!("{tag} OK {label} completed\r\n").as_bytes())
        .await
}

pub async fn handle_search<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    acct: &ImapAccountHandle,
    tag: &str,
    folder: &str,
    by_uid: bool,
    args: &str,
) -> std::io::Result<()> {
    let upper = args.to_ascii_uppercase();
    let items = acct
        .db
        .lock()
        .ok()
        .and_then(|g| g.list_folder_with_flags(folder).ok())
        .unwrap_or_default();
    let all_uids: Vec<i64> = items.iter().map(|(u, _, _)| *u).collect();
    let uid_filter = upper
        .split_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .find(|win| win[0] == "UID")
        .map(|win| parse_id_set(win[1], &all_uids));

    let mut matched = Vec::new();
    for (idx, (uid, msg, deleted)) in items.iter().enumerate() {
        if let Some(ref allow) = uid_filter {
            if !allow.contains(uid) {
                continue;
            }
        }
        if upper.contains("UNSEEN") && msg.read {
            continue;
        }
        if upper.contains(" SEEN") && !msg.read {
            continue;
        }
        if upper.contains("UNDELETED") && *deleted {
            continue;
        }
        if upper.contains(" DELETED") && !*deleted {
            continue;
        }
        matched.push(if by_uid { *uid } else { (idx + 1) as i64 });
    }
    if matched.is_empty() {
        w.write_all(b"* SEARCH\r\n").await?;
    } else {
        let joined = matched
            .iter()
            .map(i64::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        w.write_all(format!("* SEARCH {joined}\r\n").as_bytes())
            .await?;
    }
    let label = if by_uid { "UID SEARCH" } else { "SEARCH" };
    w.write_all(format!("{tag} OK {label} completed\r\n").as_bytes())
        .await
}

pub async fn handle_copy_or_move<W: AsyncWriteExt + Unpin>(
    w: &mut W,
    acct: &ImapAccountHandle,
    tag: &str,
    folder: &str,
    by_uid: bool,
    is_move: bool,
    args: &str,
) -> std::io::Result<()> {
    let mut parts = args.splitn(2, ' ');
    let set_spec = parts.next().unwrap_or("");
    let dest = unquote(parts.next().unwrap_or("Archive"));
    let items = acct
        .db
        .lock()
        .ok()
        .and_then(|g| g.list_folder_with_flags(folder).ok())
        .unwrap_or_default();
    let all_ids: Vec<i64> = if by_uid {
        items.iter().map(|(u, _, _)| *u).collect()
    } else {
        (1..=items.len() as i64).collect()
    };
    let targets = parse_id_set(set_spec, &all_ids);
    if let Ok(guard) = acct.db.lock() {
        for (idx, (uid, msg, _)) in items.iter().enumerate() {
            let id = if by_uid { *uid } else { (idx + 1) as i64 };
            if !targets.contains(&id) {
                continue;
            }
            if is_move {
                let _ = guard.update_folder(*uid, &dest);
            } else {
                let mut cloned = msg.clone();
                cloned.msg_id = fsmp_crypto::random_bytes::<16>();
                cloned.folder = dest.clone();
                let _ = guard.insert_message(&cloned);
            }
        }
    }
    let verb = match (by_uid, is_move) {
        (true, true) => "UID MOVE",
        (false, true) => "MOVE",
        (true, false) => "UID COPY",
        (false, false) => "COPY",
    };
    w.write_all(format!("{tag} OK {verb} completed\r\n").as_bytes())
        .await
}

pub fn store_appended_message(acct: &ImapAccountHandle, folder: &str, raw: &str, seen: bool) {
    let parsed = parse_rfc5322_mime(raw);
    let now = fsmp_transport::unix_now_s();
    let Ok(guard) = acct.db.lock() else {
        return;
    };
    // Avoid duplicating Sent messages that our SMTP Outbox already recorded.
    if folder.eq_ignore_ascii_case("Sent") {
        if let Ok(existing) = guard.list_folder("Sent") {
            let dup = existing.iter().any(|(_, m)| {
                m.subject == parsed.subject
                    && m.to == parsed.to
                    && now.saturating_sub(m.sent_at_s) < 120
            });
            if dup {
                return;
            }
        }
    }
    let stored = StoredMessage {
        msg_id: fsmp_crypto::random_bytes::<16>(),
        folder: folder.to_string(),
        from: acct.address.clone(),
        to: parsed.to,
        cc: parsed.cc,
        subject: parsed.subject,
        in_reply_to: parsed.in_reply_to,
        references: parsed.references,
        body_text: parsed.text_plain,
        body_html: parsed.text_html,
        attachments: Vec::new(),
        sent_at_s: now,
        trust_status: SenderTrustStatus::Unverified {
            reason: "imap-append".to_string(),
        },
        read: seen,
    };
    let _ = guard.insert_message(&stored);
}
