//! Real loopback IMAP4rev1 TCP server with stable persistent UIDs for Thunderbird.

use std::sync::{Arc, Mutex};

use fsmp_vault::MailboxDb;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::imap::format_imap_message;

const FOLDERS: &[&str] = &["INBOX", "Sent", "Archive", "Trash"];

fn unquote(s: &str) -> String {
    s.trim().trim_matches('"').to_string()
}

fn parse_uid_set(spec: &str, available: &[i64]) -> Vec<i64> {
    let mut out = Vec::new();
    let max_uid = available.iter().copied().max().unwrap_or(0);
    for part in spec.split(',') {
        let p = part.trim();
        if let Some((a, b)) = p.split_once(':') {
            let start: i64 = a.parse().unwrap_or(1);
            let end: i64 = if b == "*" {
                max_uid
            } else {
                b.parse().unwrap_or(max_uid)
            };
            for &u in available {
                if u >= start && u <= end {
                    out.push(u);
                }
            }
        } else if let Ok(exact) = p.parse::<i64>() {
            if available.contains(&exact) {
                out.push(exact);
            }
        }
    }
    out
}

pub async fn handle_imap_session(
    stream: TcpStream,
    db: Arc<Mutex<MailboxDb>>,
    local_password: String,
) -> std::io::Result<()> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    w.write_all(b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] fsmp-bridge IMAP ready\r\n")
        .await?;

    let mut authed = false;
    let mut selected_folder: Option<String> = None;
    let mut line = String::new();

    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let Some((tag, rest)) = trimmed.split_once(' ') else {
            continue;
        };
        let mut parts = rest.splitn(2, ' ');
        let cmd = parts.next().unwrap_or("").to_ascii_uppercase();
        let args = parts.next().unwrap_or("").trim();

        match cmd.as_str() {
            "CAPABILITY" => {
                w.write_all(b"* CAPABILITY IMAP4rev1 AUTH=PLAIN\r\n")
                    .await?;
                w.write_all(format!("{tag} OK CAPABILITY completed\r\n").as_bytes())
                    .await?;
            }
            "LOGIN" => {
                let mut lp = args.splitn(2, ' ');
                let _user = unquote(lp.next().unwrap_or(""));
                let pass = unquote(lp.next().unwrap_or(""));
                if fsmp_crypto::ct_eq(pass.as_bytes(), local_password.as_bytes()) {
                    authed = true;
                    w.write_all(format!("{tag} OK LOGIN completed\r\n").as_bytes())
                        .await?;
                } else {
                    w.write_all(format!("{tag} NO Invalid credentials\r\n").as_bytes())
                        .await?;
                }
            }
            "LOGOUT" => {
                w.write_all(b"* BYE fsmp-bridge logging out\r\n").await?;
                w.write_all(format!("{tag} OK LOGOUT completed\r\n").as_bytes())
                    .await?;
                break;
            }
            "NOOP" | "CHECK" => {
                w.write_all(format!("{tag} OK completed\r\n").as_bytes())
                    .await?;
            }
            _ if !authed => {
                w.write_all(format!("{tag} NO Authenticate first\r\n").as_bytes())
                    .await?;
            }
            "LIST" | "LSUB" => {
                for f in FOLDERS {
                    w.write_all(format!("* {cmd} (\\HasNoChildren) \"/\" \"{f}\"\r\n").as_bytes())
                        .await?;
                }
                w.write_all(format!("{tag} OK {cmd} completed\r\n").as_bytes())
                    .await?;
            }
            "STATUS" => {
                let folder = unquote(args.split_whitespace().next().unwrap_or("INBOX"));
                let count = db
                    .lock()
                    .ok()
                    .and_then(|g| g.count_folder(&folder).ok())
                    .unwrap_or(0);
                w.write_all(
                    format!("* STATUS \"{folder}\" (MESSAGES {count} UIDVALIDITY 1)\r\n")
                        .as_bytes(),
                )
                .await?;
                w.write_all(format!("{tag} OK STATUS completed\r\n").as_bytes())
                    .await?;
            }
            "SELECT" | "EXAMINE" => {
                let folder = unquote(args);
                let items = db
                    .lock()
                    .ok()
                    .and_then(|g| g.list_folder_with_flags(&folder).ok())
                    .unwrap_or_default();
                let next_uid = items.iter().map(|(u, _, _)| *u).max().unwrap_or(0) + 1;
                selected_folder = Some(folder);
                w.write_all(format!("* {} EXISTS\r\n", items.len()).as_bytes())
                    .await?;
                w.write_all(b"* 0 RECENT\r\n").await?;
                w.write_all(b"* FLAGS (\\Seen \\Deleted)\r\n").await?;
                w.write_all(b"* OK [UIDVALIDITY 1] UIDs valid\r\n").await?;
                w.write_all(format!("* OK [UIDNEXT {next_uid}]\r\n").as_bytes())
                    .await?;
                w.write_all(format!("{tag} OK [READ-WRITE] {cmd} completed\r\n").as_bytes())
                    .await?;
            }
            "EXPUNGE" => {
                if let Some(folder) = &selected_folder {
                    let removed = db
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
            "UID" => {
                let mut sub = args.splitn(2, ' ');
                let sub_cmd = sub.next().unwrap_or("").to_ascii_uppercase();
                let sub_args = sub.next().unwrap_or("").trim();
                let folder = selected_folder.clone().unwrap_or_else(|| "INBOX".into());
                let items = db
                    .lock()
                    .ok()
                    .and_then(|g| g.list_folder_with_flags(&folder).ok())
                    .unwrap_or_default();
                let all_uids: Vec<i64> = items.iter().map(|(u, _, _)| *u).collect();

                if sub_cmd == "SEARCH" {
                    let joined = all_uids
                        .iter()
                        .map(i64::to_string)
                        .collect::<Vec<_>>()
                        .join(" ");
                    if joined.is_empty() {
                        w.write_all(b"* SEARCH\r\n").await?;
                    } else {
                        w.write_all(format!("* SEARCH {joined}\r\n").as_bytes())
                            .await?;
                    }
                    w.write_all(format!("{tag} OK UID SEARCH completed\r\n").as_bytes())
                        .await?;
                } else if sub_cmd == "FETCH" {
                    let mut fp = sub_args.splitn(2, ' ');
                    let target = parse_uid_set(fp.next().unwrap_or("1:*"), &all_uids);
                    for (seq_idx, (uid, msg, deleted)) in items.iter().enumerate() {
                        if !target.contains(uid) {
                            continue;
                        }
                        let mut flags = Vec::new();
                        if msg.read {
                            flags.push("\\Seen");
                        }
                        if *deleted {
                            flags.push("\\Deleted");
                        }
                        let rfc = format_imap_message(*uid, msg);
                        let resp_hdr = format!(
                            "* {} FETCH (UID {} FLAGS ({}) RFC822.SIZE {} BODY[] {{{}}}\r\n",
                            seq_idx + 1,
                            uid,
                            flags.join(" "),
                            rfc.len(),
                            rfc.len()
                        );
                        w.write_all(resp_hdr.as_bytes()).await?;
                        w.write_all(rfc.as_bytes()).await?;
                        w.write_all(b")\r\n").await?;
                    }
                    w.write_all(format!("{tag} OK UID FETCH completed\r\n").as_bytes())
                        .await?;
                } else if sub_cmd == "STORE" {
                    let mut sp = sub_args.splitn(3, ' ');
                    let target = parse_uid_set(sp.next().unwrap_or(""), &all_uids);
                    let mode = sp.next().unwrap_or("").to_ascii_uppercase();
                    let flag_str = sp.next().unwrap_or("").to_ascii_lowercase();
                    let add = mode.starts_with('+');
                    if let Ok(guard) = db.lock() {
                        for uid in target {
                            if flag_str.contains("\\seen") {
                                let _ = guard.set_read_flag(uid, add);
                            }
                            if flag_str.contains("\\deleted") {
                                let _ = guard.set_deleted_flag(uid, add);
                            }
                        }
                    }
                    w.write_all(format!("{tag} OK UID STORE completed\r\n").as_bytes())
                        .await?;
                } else {
                    w.write_all(format!("{tag} BAD Unsupported UID command\r\n").as_bytes())
                        .await?;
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
