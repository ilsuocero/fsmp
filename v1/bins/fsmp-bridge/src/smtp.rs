//! Strict fail-closed local SMTP parser & command handler (`550` on non-`.fsmp.alt`).

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_identity::FsmpAddress;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRfc5322 {
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub bcc: Vec<String>,
    pub subject: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub text_plain: String,
    pub text_html: Option<String>,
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

/// Parses RFC 5322 headers (`To`, `Cc`, `Subject`, `In-Reply-To`, `References`)
/// and body text (basic single-part or simple HTML content).
pub fn parse_rfc5322_message(raw: &str) -> ParsedRfc5322 {
    let normalized = raw.replace("\r\n", "\n");
    let (hdr_block, body_block) = normalized.split_once("\n\n").unwrap_or((&normalized, ""));

    let mut to = Vec::new();
    let mut cc = Vec::new();
    let mut subject = String::new();
    let mut in_reply_to = None;
    let mut references = Vec::new();
    let mut is_html = false;

    for line in hdr_block.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let val = v.trim();
        match k.trim().to_ascii_lowercase().as_str() {
            "to" => {
                to.extend(
                    val.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
            }
            "cc" => {
                cc.extend(
                    val.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                );
            }
            "subject" => subject = val.to_string(),
            "in-reply-to" => in_reply_to = Some(val.to_string()),
            "references" => {
                references.extend(val.split_whitespace().map(str::to_string));
            }
            "content-type" if val.to_ascii_lowercase().contains("text/html") => {
                is_html = true;
            }
            _ => {}
        }
    }

    let (text_plain, text_html) = if is_html {
        (String::new(), Some(body_block.to_string()))
    } else {
        (body_block.to_string(), None)
    };

    ParsedRfc5322 {
        to,
        cc,
        bcc: Vec::new(),
        subject,
        in_reply_to,
        references,
        text_plain,
        text_html,
    }
}

fn verify_auth_plain(b64: &str, expected_password: &str) -> bool {
    let Ok(bytes) = STANDARD.decode(b64.trim()) else {
        return false;
    };
    let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
    if parts.len() < 3 {
        return false;
    }
    fsmp_crypto::ct_eq(parts[2], expected_password.as_bytes())
}

/// Loopback SMTP session supporting optional `AUTH PLAIN` and rejecting non-`.fsmp.alt`
/// recipients immediately with `550`. Computes `bcc` from envelope `RCPT TO:` absent from `To`/`Cc`.
pub async fn handle_smtp_session(
    stream: TcpStream,
    expected_password: Option<&str>,
) -> std::io::Result<Vec<(Vec<String>, ParsedRfc5322)>> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    w.write_all(b"220 fsmp-bridge.local ESMTP ready (fail-closed .fsmp.alt)\r\n")
        .await?;

    let mut authed = expected_password.is_none();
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
            w.write_all(b"250-fsmp-bridge.local\r\n250-AUTH PLAIN\r\n250 8BITMIME\r\n")
                .await?;
        } else if upper.starts_with("AUTH PLAIN") {
            let token = cmd[10..].trim();
            match expected_password {
                Some(pw) if verify_auth_plain(token, pw) => {
                    authed = true;
                    w.write_all(b"235 2.7.0 Authentication successful\r\n")
                        .await?;
                }
                None => {
                    authed = true;
                    w.write_all(b"235 2.7.0 Authentication successful\r\n")
                        .await?;
                }
                _ => {
                    w.write_all(b"535 5.7.8 Authentication failed\r\n").await?;
                }
            }
        } else if upper.starts_with("MAIL FROM:") {
            if !authed {
                w.write_all(b"530 5.7.0 Authentication required\r\n")
                    .await?;
                continue;
            }
            rcpts.clear();
            w.write_all(b"250 2.1.0 OK\r\n").await?;
        } else if upper.starts_with("RCPT TO:") {
            if !authed {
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
                data.push_str(&line);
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
            submitted.push((rcpts.clone(), parsed));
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
