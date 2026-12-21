//! Thunderbird-complete loopback IMAP4rev1 TCP server with multi-account auth,
//! stable persistent UIDs, `IDLE`, `MOVE`, `COPY`, `APPEND`, `UID EXPUNGE`,
//! `NAMESPACE`, `ID`, and `AUTHENTICATE PLAIN`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_vault::MailboxDb;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::imap_cmds::{
    handle_copy_or_move, handle_fetch, handle_search, parse_id_set, store_appended_message,
    unquote, ImapAccountHandle,
};

const FOLDERS: &[(&str, &str)] = &[
    ("INBOX", "\\HasNoChildren"),
    ("Outbox", "\\HasNoChildren"),
    ("Sent", "\\HasNoChildren \\Sent"),
    ("Drafts", "\\HasNoChildren \\Drafts"),
    ("Archive", "\\HasNoChildren \\Archive"),
    ("Trash", "\\HasNoChildren \\Trash"),
];

const CAPABILITY: &str = "IMAP4rev1 IDLE AUTH=PLAIN MOVE UIDPLUS NAMESPACE SPECIAL-USE ID";

fn decode_sasl_plain(b64: &str) -> Option<(String, String)> {
    let bytes = STANDARD.decode(b64.trim()).ok()?;
    let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if parts.len() < 3 {
        return None;
    }
    let user = String::from_utf8(parts[1].to_vec()).ok()?;
    let pass = String::from_utf8(parts[2].to_vec()).ok()?;
    Some((user, pass))
}

fn parse_append_literal_len(args: &str) -> Option<usize> {
    let start = args.rfind('{')?;
    let end = args[start..].find('}')? + start;
    let inner = args[start + 1..end].trim_end_matches('+');
    inner.parse::<usize>().ok()
}

/// Backwards-compatible single-account loopback IMAP4rev1 handler.
pub async fn handle_imap_session(
    stream: TcpStream,
    db: Arc<Mutex<MailboxDb>>,
    local_password: String,
) -> std::io::Result<()> {
    let notify = Arc::new(tokio::sync::Notify::new());
    handle_imap_session_multi(
        stream,
        move |_user, pass| {
            if fsmp_crypto::ct_eq(pass.as_bytes(), local_password.as_bytes()) {
                Some(ImapAccountHandle::simple(Arc::clone(&db)))
            } else {
                None
            }
        },
        notify,
    )
    .await
}

/// Multi-account loopback IMAP4rev1 session handler for Thunderbird / Apple Mail / K-9 Mail.
pub async fn handle_imap_session_multi<F>(
    stream: TcpStream,
    resolver: F,
    change_notify: Arc<tokio::sync::Notify>,
) -> std::io::Result<()>
where
    F: Fn(&str, &str) -> Option<ImapAccountHandle> + Send + Sync,
{
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    w.write_all(format!("* OK [CAPABILITY {CAPABILITY}] fsmp-bridge IMAP ready\r\n").as_bytes())
        .await?;

    let mut account: Option<ImapAccountHandle> = None;
    let mut selected_folder: Option<String> = None;
    let mut line = String::new();

    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let Some((tag_s, rest)) = trimmed.split_once(' ') else {
            continue;
        };
        let tag_owned = tag_s.to_string();
        let tag = tag_owned.as_str();
        let mut parts = rest.splitn(2, ' ');
        let cmd = parts.next().unwrap_or("").to_ascii_uppercase();
        let args = parts.next().unwrap_or("").trim().to_string();
        let args = args.as_str();

        match cmd.as_str() {
            "CAPABILITY" => {
                w.write_all(format!("* CAPABILITY {CAPABILITY}\r\n").as_bytes())
                    .await?;
                w.write_all(format!("{tag} OK CAPABILITY completed\r\n").as_bytes())
                    .await?;
            }
            "ID" => {
                w.write_all(b"* ID (\"name\" \"fsmp-bridge\" \"version\" \"0.11.0\")\r\n")
                    .await?;
                w.write_all(format!("{tag} OK ID completed\r\n").as_bytes())
                    .await?;
            }
            "NAMESPACE" => {
                w.write_all(b"* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n")
                    .await?;
                w.write_all(format!("{tag} OK NAMESPACE completed\r\n").as_bytes())
                    .await?;
            }
            "LOGIN" => {
                let mut lp = args.splitn(2, ' ');
                let user = unquote(lp.next().unwrap_or(""));
                let pass = unquote(lp.next().unwrap_or(""));
                match resolver(&user, &pass) {
                    Some(h) => {
                        account = Some(h);
                        w.write_all(format!("{tag} OK LOGIN completed\r\n").as_bytes())
                            .await?;
                    }
                    None => {
                        w.write_all(format!("{tag} NO Invalid credentials\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "AUTHENTICATE" => {
                let mut ap = args.splitn(2, ' ');
                let mech = ap.next().unwrap_or("").to_ascii_uppercase();
                let mut ir = ap.next().unwrap_or("").trim().to_string();
                if mech != "PLAIN" {
                    w.write_all(format!("{tag} NO Unsupported SASL mechanism\r\n").as_bytes())
                        .await?;
                    continue;
                }
                let mut sub_line = String::new();
                if ir.is_empty() {
                    w.write_all(b"+ \r\n").await?;
                    if reader.read_line(&mut sub_line).await? == 0 {
                        break;
                    }
                    ir = sub_line.trim().to_string();
                }
                match decode_sasl_plain(&ir).and_then(|(u, p)| resolver(&u, &p)) {
                    Some(h) => {
                        account = Some(h);
                        w.write_all(format!("{tag} OK AUTHENTICATE completed\r\n").as_bytes())
                            .await?;
                    }
                    None => {
                        w.write_all(format!("{tag} NO Invalid credentials\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            "LOGOUT" => {
                w.write_all(b"* BYE fsmp-bridge logging out\r\n").await?;
                w.write_all(format!("{tag} OK LOGOUT completed\r\n").as_bytes())
                    .await?;
                break;
            }
            "NOOP" | "CHECK" => {
                if let (Some(acct), Some(folder)) = (&account, &selected_folder) {
                    let count = acct
                        .db
                        .lock()
                        .ok()
                        .and_then(|g| g.count_folder(folder).ok())
                        .unwrap_or(0);
                    w.write_all(format!("* {count} EXISTS\r\n").as_bytes())
                        .await?;
                }
                w.write_all(format!("{tag} OK completed\r\n").as_bytes())
                    .await?;
            }
            _ if account.is_none() => {
                w.write_all(format!("{tag} NO Authenticate first\r\n").as_bytes())
                    .await?;
            }
            "LIST" | "LSUB" => {
                for (f, attrs) in FOLDERS {
                    w.write_all(format!("* {cmd} ({attrs}) \"/\" \"{f}\"\r\n").as_bytes())
                        .await?;
                }
                w.write_all(format!("{tag} OK {cmd} completed\r\n").as_bytes())
                    .await?;
            }
            "CREATE" | "SUBSCRIBE" | "UNSUBSCRIBE" => {
                w.write_all(format!("{tag} OK {cmd} completed\r\n").as_bytes())
                    .await?;
            }
            "CLOSE" => {
                if let (Some(acct), Some(folder)) = (&account, &selected_folder) {
                    if let Ok(g) = acct.db.lock() {
                        let _ = g.expunge_deleted(folder);
                    }
                }
                selected_folder = None;
                w.write_all(format!("{tag} OK CLOSE completed\r\n").as_bytes())
                    .await?;
            }
            "STATUS" => {
                let Some(acct) = &account else { continue };
                let folder = unquote(args.split_whitespace().next().unwrap_or("INBOX"));
                let items = acct
                    .db
                    .lock()
                    .ok()
                    .and_then(|g| g.list_folder_with_flags(&folder).ok())
                    .unwrap_or_default();
                let next_uid = items.iter().map(|(u, _, _)| *u).max().unwrap_or(0) + 1;
                let unseen = items.iter().filter(|(_, m, _)| !m.read).count();
                w.write_all(
                    format!(
                        "* STATUS \"{folder}\" (MESSAGES {} RECENT 0 UIDNEXT {next_uid} UIDVALIDITY 1 UNSEEN {unseen})\r\n",
                        items.len()
                    )
                    .as_bytes(),
                )
                .await?;
                w.write_all(format!("{tag} OK STATUS completed\r\n").as_bytes())
                    .await?;
            }
            "SELECT" | "EXAMINE" => {
                let Some(acct) = &account else { continue };
                let folder = unquote(args);
                let items = acct
                    .db
                    .lock()
                    .ok()
                    .and_then(|g| g.list_folder_with_flags(&folder).ok())
                    .unwrap_or_default();
                let next_uid = items.iter().map(|(u, _, _)| *u).max().unwrap_or(0) + 1;
                let unseen = items.iter().filter(|(_, m, _)| !m.read).count();
                selected_folder = Some(folder);
                w.write_all(format!("* {} EXISTS\r\n", items.len()).as_bytes())
                    .await?;
                w.write_all(b"* 0 RECENT\r\n").await?;
                w.write_all(format!("* OK [UNSEEN {unseen}]\r\n").as_bytes())
                    .await?;
                w.write_all(b"* FLAGS (\\Seen \\Deleted)\r\n").await?;
                w.write_all(b"* OK [PERMANENTFLAGS (\\Seen \\Deleted \\*)] Limited\r\n")
                    .await?;
                w.write_all(b"* OK [UIDVALIDITY 1] UIDs valid\r\n").await?;
                w.write_all(format!("* OK [UIDNEXT {next_uid}]\r\n").as_bytes())
                    .await?;
                w.write_all(format!("{tag} OK [READ-WRITE] {cmd} completed\r\n").as_bytes())
                    .await?;
            }
            "IDLE" => {
                let Some(acct) = &account else { continue };
                let folder = selected_folder.clone().unwrap_or_else(|| "INBOX".into());
                let mut last_count = acct
                    .db
                    .lock()
                    .ok()
                    .and_then(|g| g.count_folder(&folder).ok())
                    .unwrap_or(0);
                w.write_all(b"+ idling\r\n").await?;
                let mut idle_line = String::new();
                loop {
                    idle_line.clear();
                    tokio::select! {
                        res = reader.read_line(&mut idle_line) => {
                            match res {
                                Ok(0) | Err(_) => return Ok(()),
                                Ok(_) => {
                                    if idle_line.trim().eq_ignore_ascii_case("DONE") {
                                        break;
                                    }
                                }
                            }
                        }
                        _ = change_notify.notified() => {
                            let cur = acct.db.lock().ok().and_then(|g| g.count_folder(&folder).ok()).unwrap_or(0);
                            if cur != last_count {
                                last_count = cur;
                                w.write_all(format!("* {cur} EXISTS\r\n").as_bytes()).await?;
                            }
                        }
                        _ = tokio::time::sleep(Duration::from_secs(2)) => {
                            let cur = acct.db.lock().ok().and_then(|g| g.count_folder(&folder).ok()).unwrap_or(0);
                            if cur != last_count {
                                last_count = cur;
                                w.write_all(format!("* {cur} EXISTS\r\n").as_bytes()).await?;
                            }
                        }
                    }
                }
                w.write_all(format!("{tag} OK IDLE terminated\r\n").as_bytes())
                    .await?;
            }
            "EXPUNGE" => {
                if let (Some(acct), Some(folder)) = (&account, &selected_folder) {
                    let removed = acct
                        .db
                        .lock()
                        .ok()
                        .and_then(|g| g.expunge_deleted(folder).ok())
                        .unwrap_or_default();
                    for _ in removed {
                        w.write_all(b"* 1 EXPUNGE\r\n").await?;
                    }
                }
                w.write_all(format!("{tag} OK EXPUNGE completed\r\n").as_bytes())
                    .await?;
            }
            "APPEND" => {
                let Some(acct) = &account else { continue };
                let folder = unquote(args.split_whitespace().next().unwrap_or("Drafts"));
                let seen = args.to_ascii_lowercase().contains("\\seen");
                let Some(lit_len) = parse_append_literal_len(args) else {
                    w.write_all(format!("{tag} BAD Missing literal size\r\n").as_bytes())
                        .await?;
                    continue;
                };
                if lit_len > 36 * 1024 * 1024 {
                    w.write_all(format!("{tag} NO Message too large\r\n").as_bytes())
                        .await?;
                    continue;
                }
                w.write_all(b"+ Ready for literal data\r\n").await?;
                let mut buf = vec![0u8; lit_len];
                if reader.read_exact(&mut buf).await.is_err() {
                    break;
                }
                // Consume trailing CRLF after literal.
                let mut crlf = String::new();
                let _ = reader.read_line(&mut crlf).await;
                let raw = String::from_utf8_lossy(&buf);
                store_appended_message(acct, &folder, &raw, seen);
                w.write_all(format!("{tag} OK APPEND completed\r\n").as_bytes())
                    .await?;
            }
            "FETCH" => {
                let Some(acct) = &account else { continue };
                let folder = selected_folder.clone().unwrap_or_else(|| "INBOX".into());
                handle_fetch(&mut w, acct, tag, &folder, false, args).await?;
            }
            "SEARCH" => {
                let Some(acct) = &account else { continue };
                let folder = selected_folder.clone().unwrap_or_else(|| "INBOX".into());
                handle_search(&mut w, acct, tag, &folder, false, args).await?;
            }
            "COPY" => {
                let Some(acct) = &account else { continue };
                let folder = selected_folder.clone().unwrap_or_else(|| "INBOX".into());
                handle_copy_or_move(&mut w, acct, tag, &folder, false, false, args).await?;
            }
            "MOVE" => {
                let Some(acct) = &account else { continue };
                let folder = selected_folder.clone().unwrap_or_else(|| "INBOX".into());
                handle_copy_or_move(&mut w, acct, tag, &folder, false, true, args).await?;
            }
            "UID" => {
                let Some(acct) = &account else { continue };
                let mut sub = args.splitn(2, ' ');
                let sub_cmd = sub.next().unwrap_or("").to_ascii_uppercase();
                let sub_args = sub.next().unwrap_or("").trim();
                let folder = selected_folder.clone().unwrap_or_else(|| "INBOX".into());

                match sub_cmd.as_str() {
                    "SEARCH" => handle_search(&mut w, acct, tag, &folder, true, sub_args).await?,
                    "FETCH" => handle_fetch(&mut w, acct, tag, &folder, true, sub_args).await?,
                    "COPY" => {
                        handle_copy_or_move(&mut w, acct, tag, &folder, true, false, sub_args)
                            .await?
                    }
                    "MOVE" => {
                        handle_copy_or_move(&mut w, acct, tag, &folder, true, true, sub_args)
                            .await?
                    }
                    "EXPUNGE" => {
                        let items = acct
                            .db
                            .lock()
                            .ok()
                            .and_then(|g| g.list_folder_with_flags(&folder).ok())
                            .unwrap_or_default();
                        let all_uids: Vec<i64> = items.iter().map(|(u, _, _)| *u).collect();
                        let targets = parse_id_set(sub_args, &all_uids);
                        let removed_count = {
                            if let Ok(g) = acct.db.lock() {
                                let mut n = 0usize;
                                for uid in targets {
                                    if g.delete_by_uid(uid).unwrap_or(false) {
                                        n += 1;
                                    }
                                }
                                n
                            } else {
                                0
                            }
                        };
                        for _ in 0..removed_count {
                            w.write_all(b"* 1 EXPUNGE\r\n").await?;
                        }
                        w.write_all(format!("{tag} OK UID EXPUNGE completed\r\n").as_bytes())
                            .await?;
                    }
                    "STORE" => {
                        let items = acct
                            .db
                            .lock()
                            .ok()
                            .and_then(|g| g.list_folder_with_flags(&folder).ok())
                            .unwrap_or_default();
                        let all_uids: Vec<i64> = items.iter().map(|(u, _, _)| *u).collect();
                        let mut sp = sub_args.splitn(3, ' ');
                        let target = parse_id_set(sp.next().unwrap_or(""), &all_uids);
                        let mode = sp.next().unwrap_or("").to_ascii_uppercase();
                        let flag_str = sp.next().unwrap_or("").to_ascii_lowercase();
                        let is_set = !mode.starts_with('+') && !mode.starts_with('-');
                        let add = mode.starts_with('+');
                        if let Ok(guard) = acct.db.lock() {
                            for uid in target {
                                if is_set {
                                    let _ = guard.set_read_flag(uid, flag_str.contains("\\seen"));
                                    let _ =
                                        guard.set_deleted_flag(uid, flag_str.contains("\\deleted"));
                                } else {
                                    if flag_str.contains("\\seen") {
                                        let _ = guard.set_read_flag(uid, add);
                                    }
                                    if flag_str.contains("\\deleted") {
                                        let _ = guard.set_deleted_flag(uid, add);
                                    }
                                }
                            }
                        }
                        w.write_all(format!("{tag} OK UID STORE completed\r\n").as_bytes())
                            .await?;
                    }
                    _ => {
                        w.write_all(format!("{tag} BAD Unsupported UID command\r\n").as_bytes())
                            .await?;
                    }
                }
            }
            _ => {
                w.write_all(format!("{tag} BAD Unsupported command\r\n").as_bytes())
                    .await?;
            }
        }
    }
    Ok(())
}
