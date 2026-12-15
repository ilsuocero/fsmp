use crate::state::AppState;
use fsmp_wire::AuthMode;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

pub async fn run_smtp_server(state: Arc<AppState>) {
    let listener = match TcpListener::bind(&state.config.smtp_addr).await {
        Ok(l) => l,
        Err(e) => {
            warn!("SMTP loopback bind failed on {}: {e}", state.config.smtp_addr);
            return;
        }
    };
    info!("SMTP loopback bridge listening on {}", state.config.smtp_addr);

    loop {
        if let Ok((stream, _)) = listener.accept().await {
            let st = state.clone();
            tokio::spawn(async move {
                handle_smtp_conn(stream, st).await;
            });
        }
    }
}

async fn handle_smtp_conn(stream: TcpStream, state: Arc<AppState>) {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    if writer
        .write_all(b"220 fsmpd.localhost ESMTP FSMP Loopback Bridge\r\n")
        .await
        .is_err()
    {
        return;
    }

    let mut recipients: Vec<String> = Vec::new();
    let mut in_data = false;
    let mut data_buf = String::new();
    let mut auth_login_step = 0u8;
    let mut auth_plain_step = false;

    while let Ok(Some(line)) = lines.next_line().await {
        if auth_plain_step {
            auth_plain_step = false;
            let _ = writer.write_all(b"235 2.7.0 Authentication successful\r\n").await;
            continue;
        }
        if auth_login_step == 1 {
            auth_login_step = 2;
            let _ = writer.write_all(b"334 UGFzc3dvcmQ6\r\n").await;
            continue;
        } else if auth_login_step == 2 {
            auth_login_step = 0;
            let _ = writer.write_all(b"235 2.7.0 Authentication successful\r\n").await;
            continue;
        }

        if in_data {
            if line == "." {
                in_data = false;
                let (subject, body) = parse_rfc5322_subject_and_body(&data_buf);
                let mut err_msg = None;
                for rcpt in &recipients {
                    if let Err(e) = state
                        .send_message(rcpt, &subject, &body, AuthMode::SignedPecGrade)
                        .await
                    {
                        err_msg = Some(e);
                        break;
                    }
                }
                data_buf.clear();
                recipients.clear();
                if let Some(e) = err_msg {
                    let msg = format!("550 5.1.1 FSMP delivery error: {e}\r\n");
                    let _ = writer.write_all(msg.as_bytes()).await;
                } else {
                    let _ = writer
                        .write_all(b"250 2.0.0 Ok: sealed in 4096B PQ FSMP frame\r\n")
                        .await;
                }
            } else {
                let unstuffed = line.strip_prefix("..").unwrap_or(&line);
                data_buf.push_str(unstuffed);
                data_buf.push('\n');
            }
            continue;
        }

        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO") {
            let _ = writer
                .write_all(b"250-fsmpd.localhost\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n")
                .await;
        } else if upper.starts_with("HELO") {
            let _ = writer.write_all(b"250 fsmpd.localhost\r\n").await;
        } else if upper.starts_with("AUTH LOGIN") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                auth_login_step = 2;
                let _ = writer.write_all(b"334 UGFzc3dvcmQ6\r\n").await;
            } else {
                auth_login_step = 1;
                let _ = writer.write_all(b"334 VXNlcm5hbWU6\r\n").await;
            }
        } else if upper == "AUTH PLAIN" {
            auth_plain_step = true;
            let _ = writer.write_all(b"334 \r\n").await;
        } else if upper.starts_with("AUTH PLAIN ") {
            let _ = writer.write_all(b"235 2.7.0 Authentication successful\r\n").await;
        } else if upper.starts_with("MAIL FROM:") {
            recipients.clear();
            let _ = writer.write_all(b"250 2.1.0 Ok\r\n").await;
        } else if upper.starts_with("RCPT TO:") {
            let raw = line[8..].trim();
            let cleaned = raw
                .split_whitespace()
                .next()
                .unwrap_or(raw)
                .trim_matches(|c| c == '<' || c == '>');
            if !cleaned.is_empty() {
                recipients.push(cleaned.to_string());
            }
            let _ = writer.write_all(b"250 2.1.5 Ok\r\n").await;
        } else if upper == "DATA" {
            if recipients.is_empty() {
                let _ = writer.write_all(b"503 5.5.1 Need RCPT TO before DATA\r\n").await;
            } else {
                in_data = true;
                data_buf.clear();
                let _ = writer
                    .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    .await;
            }
        } else if upper == "RSET" || upper == "NOOP" {
            if upper == "RSET" {
                recipients.clear();
            }
            let _ = writer.write_all(b"250 2.0.0 Ok\r\n").await;
        } else if upper == "QUIT" {
            let _ = writer.write_all(b"221 2.0.0 Bye\r\n").await;
            break;
        } else {
            let _ = writer.write_all(b"502 5.5.2 Command not implemented\r\n").await;
        }
    }
}

fn parse_rfc5322_subject_and_body(raw: &str) -> (String, String) {
    let mut subject = "(no subject)".to_string();
    let (headers_part, body_part) = match raw.split_once("\n\n") {
        Some((h, b)) => (h, b),
        None => ("", raw),
    };
    for line in headers_part.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("subject") {
                subject = v.trim().to_string();
            }
        }
    }
    (subject, body_part.trim_end().to_string())
}
