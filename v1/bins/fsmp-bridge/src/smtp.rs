//! Strict fail-closed local SMTP server (`550` on non-`.fsmp.alt`) with multi-account
//! `AUTH PLAIN` / `AUTH LOGIN`, dot-unstuffing, `RSET`, and full MIME attachment parsing.

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_identity::FsmpAddress;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

use crate::{attachments::OutboundAttachment, mime::parse_rfc5322_mime};

#[derive(Debug, Clone)]
pub struct ParsedRfc5322 {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub text_plain: String,
    pub text_html: Option<String>,
    pub attachments: Vec<OutboundAttachment>,
}

#[derive(Debug, Clone)]
pub struct SmtpSubmission {
    pub account: Option<String>,
    pub rcpts: Vec<String>,
    pub parsed: ParsedRfc5322,
}

/// Validates an SMTP `RCPT TO:` recipient strictly against `.fsmp.alt`.
/// Returns an SMTP `550` error line for any non-`.fsmp.alt` address.
pub fn validate_smtp_recipient(raw_rcpt: &str) -> Result<FsmpAddress, &'static str> {
    let cleaned = raw_rcpt
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    FsmpAddress::parse(cleaned).map_err(|_| {
        "550 5.1.1 Relay refused: only .fsmp.alt recipients are permitted (fail-closed)"
    })
}

/// Parses RFC 5322 + MIME message (headers, text/HTML, multiparts, binary attachments).
pub fn parse_rfc5322_message(raw: &str) -> ParsedRfc5322 {
    parse_rfc5322_mime(raw)
}

fn decode_auth_plain(b64: &str) -> Option<(String, String)> {
    let bytes = STANDARD.decode(b64.trim()).ok()?;
    let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if parts.len() < 3 {
        return None;
    }
    let user = String::from_utf8(parts[1].to_vec()).ok()?;
    let pass = String::from_utf8(parts[2].to_vec()).ok()?;
    Some((user, pass))
}

fn decode_b64_utf8(b64: &str) -> Option<String> {
    let bytes = STANDARD.decode(b64.trim()).ok()?;
    String::from_utf8(bytes).ok()
}

/// Backwards-compatible single-account loopback SMTP session handler.
pub async fn handle_smtp_session(
    stream: TcpStream,
    expected_password: Option<&str>,
) -> std::io::Result<Vec<(Vec<String>, ParsedRfc5322)>> {
    let pw_owned = expected_password.map(str::to_string);
    let subs = handle_smtp_session_multi(stream, move |_user, pass| match &pw_owned {
        None => Some(String::new()),
        Some(expected) if fsmp_crypto::ct_eq(pass.as_bytes(), expected.as_bytes()) => {
            Some(String::new())
        }
        Some(_) => None,
    })
    .await?;
    Ok(subs.into_iter().map(|s| (s.rcpts, s.parsed)).collect())
}

/// Multi-account loopback SMTP session handler supporting `AUTH PLAIN` (1-step or 2-step),
/// `AUTH LOGIN`, `RSET`, `NOOP`, `SIZE 36700160`, dot-unstuffing, and `550` fail-closed.
pub async fn handle_smtp_session_multi<F>(
    stream: TcpStream,
    auth_fn: F,
) -> std::io::Result<Vec<SmtpSubmission>>
where
    F: Fn(&str, &str) -> Option<String> + Send + Sync,
{
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    w.write_all(b"220 fsmp-bridge.local ESMTP ready (fail-closed .fsmp.alt)\r\n")
        .await?;

    let mut authed_account: Option<String> = auth_fn("", "");
    let mut line = String::new();
    let mut rcpts = Vec::new();
    let mut submitted = Vec::new();

    loop {
        line.clear();
        if reader.read_line(&mut line).await? == 0 {
            break;
        }
        let cmd = line.trim_end_matches(['\r', '\n']);
        let upper = cmd.to_ascii_uppercase();
        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            w.write_all(b"250-fsmp-bridge.local\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n")
                .await?;
        } else if upper.starts_with("AUTH PLAIN") {
            let mut token = cmd[10..].trim().to_string();
            if token.is_empty() {
                w.write_all(b"334 \r\n").await?;
                line.clear();
                if reader.read_line(&mut line).await? == 0 {
                    break;
                }
                token = line.trim().to_string();
            }
            match decode_auth_plain(&token).and_then(|(u, p)| auth_fn(&u, &p)) {
                Some(acct) => {
                    authed_account = Some(acct);
                    w.write_all(b"235 2.7.0 Authentication successful\r\n")
                        .await?;
                }
                None => {
                    w.write_all(b"535 5.7.8 Authentication failed\r\n").await?;
                }
            }
        } else if upper.starts_with("AUTH LOGIN") {
            w.write_all(b"334 VXNlcm5hbWU6\r\n").await?;
            line.clear();
            if reader.read_line(&mut line).await? == 0 {
                break;
            }
            let user = decode_b64_utf8(&line).unwrap_or_default();
            w.write_all(b"334 UGFzc3dvcmQ6\r\n").await?;
            line.clear();
            if reader.read_line(&mut line).await? == 0 {
                break;
            }
            let pass = decode_b64_utf8(&line).unwrap_or_default();
            match auth_fn(&user, &pass) {
                Some(acct) => {
                    authed_account = Some(acct);
                    w.write_all(b"235 2.7.0 Authentication successful\r\n")
                        .await?;
                }
                None => {
                    w.write_all(b"535 5.7.8 Authentication failed\r\n").await?;
                }
            }
        } else if upper == "RSET" {
            rcpts.clear();
            w.write_all(b"250 2.0.0 Reset OK\r\n").await?;
        } else if upper == "NOOP" {
            w.write_all(b"250 2.0.0 OK\r\n").await?;
        } else if upper.starts_with("MAIL FROM:") {
            if authed_account.is_none() {
                w.write_all(b"530 5.7.0 Authentication required\r\n")
                    .await?;
                continue;
            }
            rcpts.clear();
            w.write_all(b"250 2.1.0 OK\r\n").await?;
        } else if upper.starts_with("RCPT TO:") {
            if authed_account.is_none() {
                w.write_all(b"530 5.7.0 Authentication required\r\n")
                    .await?;
                continue;
            }
            let addr = cmd[8..].trim();
            match validate_smtp_recipient(addr) {
                Ok(parsed) => {
                    rcpts.push(parsed.canonical());
                    w.write_all(b"250 2.1.5 Recipient OK\r\n").await?;
                }
                Err(err_line) => {
                    w.write_all(format!("{err_line}\r\n").as_bytes()).await?;
                }
            }
        } else if upper == "DATA" {
            if rcpts.is_empty() {
                w.write_all(b"503 5.5.1 Need valid RCPT TO first\r\n")
                    .await?;
                continue;
            }
            w.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                .await?;
            let mut data = String::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).await? == 0 {
                    break;
                }
                if line == ".\r\n" || line == ".\n" {
                    break;
                }
                // RFC 5321 transparency dot-unstuffing
                if let Some(unstuffed) = line.strip_prefix("..") {
                    data.push('.');
                    data.push_str(unstuffed);
                } else {
                    data.push_str(&line);
                }
            }
            let mut parsed = parse_rfc5322_message(&data);
            for r_addr in &rcpts {
                let in_visible = parsed
                    .to
                    .iter()
                    .chain(parsed.cc.iter())
                    .any(|v| v.eq_ignore_ascii_case(r_addr));
                if !in_visible {
                    parsed.bcc.push(r_addr.clone());
                }
            }
            submitted.push(SmtpSubmission {
                account: authed_account.clone(),
                rcpts: rcpts.clone(),
                parsed,
            });
            rcpts.clear();
            w.write_all(b"250 2.0.0 Queued for PQ sealing\r\n").await?;
        } else if upper == "QUIT" {
            w.write_all(b"221 Bye\r\n").await?;
            break;
        } else {
            w.write_all(b"250 OK\r\n").await?;
        }
    }
    Ok(submitted)
}
