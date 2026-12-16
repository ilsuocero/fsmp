use crate::state::AppState;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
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
    let mut buf_reader = BufReader::new(reader);

    if writer
        .write_all(b"220 fsmpd.localhost ESMTP FSMP Loopback Bridge\r\n")
        .await
        .is_err()
    {
        return;
    }

    let mut recipients: Vec<String> = Vec::new();
    let mut in_data = false;
    let mut data_buf: Vec<u8> = Vec::new();
    let mut auth_login_step = 0u8;
    let mut auth_plain_step = false;
    let mut raw_line: Vec<u8> = Vec::with_capacity(1024);

    loop {
        raw_line.clear();
        let n = match buf_reader.read_until(b'\n', &mut raw_line).await {
            Ok(n) => n,
            Err(e) => {
                warn!("SMTP loopback read error: {e}");
                break;
            }
        };
        if n == 0 {
            break;
        }

        // Strip trailing LF / CRLF while preserving arbitrary 8BITMIME bytes
        while matches!(raw_line.last(), Some(b'\n' | b'\r')) {
            raw_line.pop();
        }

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
            if raw_line.as_slice() == b"." {
                in_data = false;
                let raw_msg = String::from_utf8_lossy(&data_buf);
                let (subject, body) = parse_rfc5322_subject_and_body(&raw_msg);
                let mut err_msg = None;
                for rcpt in &recipients {
                    match state
                        .send_message(rcpt, &subject, &body, AuthMode::SignedPecGrade)
                        .await
                    {
                        Ok(_) => {
                            info!(
                                "SMTP loopback delivered message to {} (subject: \"{}\")",
                                rcpt, subject
                            );
                        }
                        Err(e) => {
                            warn!("SMTP loopback delivery failed for {}: {}", rcpt, e);
                            err_msg = Some(e);
                            break;
                        }
                    }
                }
                data_buf.clear();
                recipients.clear();
                if let Some(e) = err_msg {
                    let clean_err = e.replace(['\r', '\n'], " ");
                    let msg = format!("550 5.1.1 FSMP delivery error: {clean_err}\r\n");
                    let _ = writer.write_all(msg.as_bytes()).await;
                } else {
                    let _ = writer
                        .write_all(b"250 2.0.0 Ok: sealed in 4096B PQ FSMP frame\r\n")
                        .await;
                }
            } else {
                let unstuffed = raw_line.strip_prefix(b"..").unwrap_or(&raw_line);
                data_buf.extend_from_slice(unstuffed);
                data_buf.push(b'\n');
            }
            continue;
        }

        let line = String::from_utf8_lossy(&raw_line);
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO") {
            let _ = writer
                .write_all(
                    b"250-fsmpd.localhost\r\n250-AUTH PLAIN LOGIN\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n",
                )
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
            let cleaned = extract_angle_or_token_addr(raw);
            if !cleaned.is_empty() {
                recipients.push(cleaned);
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

fn extract_angle_or_token_addr(raw: &str) -> String {
    if let (Some(open), Some(close)) = (raw.find('<'), raw.find('>')) {
        if close > open {
            return raw[open + 1..close].trim().to_string();
        }
    }
    raw.split_whitespace()
        .next()
        .unwrap_or(raw)
        .trim_matches(|c| c == '<' || c == '>')
        .to_string()
}

fn unfold_headers(headers_part: &str) -> Vec<(String, String)> {
    let mut unfolded: Vec<String> = Vec::new();
    for line in headers_part.lines() {
        if (line.starts_with(' ') || line.starts_with('\t')) && !unfolded.is_empty() {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else {
            unfolded.push(line.to_string());
        }
    }
    let mut out = Vec::with_capacity(unfolded.len());
    for h in unfolded {
        if let Some((k, v)) = h.split_once(':') {
            out.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    out
}

fn decode_rfc2047(input: &str) -> String {
    if !input.contains("=?") {
        return input.to_string();
    }
    let mut out = String::new();
    let mut rest = input;
    while let Some(start) = rest.find("=?") {
        let prefix = &rest[..start];
        if !prefix.trim().is_empty() || out.is_empty() {
            out.push_str(prefix);
        }
        let after_start = &rest[start + 2..];
        let parts: Vec<&str> = after_start.splitn(4, '?').collect();
        if parts.len() == 4 && parts[3].starts_with('=') {
            let enc = parts[1];
            let payload = parts[2];
            if enc.eq_ignore_ascii_case("B") {
                if let Ok(bytes) = B64.decode(payload.trim()) {
                    out.push_str(&String::from_utf8_lossy(&bytes));
                }
            } else if enc.eq_ignore_ascii_case("Q") {
                let qp_norm = payload.replace('_', " ");
                let bytes = decode_quoted_printable_bytes(&qp_norm);
                out.push_str(&String::from_utf8_lossy(&bytes));
            } else {
                out.push_str(payload);
            }
            rest = &parts[3][1..];
        } else {
            out.push_str("=?");
            rest = after_start;
        }
    }
    out.push_str(rest);
    out
}

fn decode_quoted_printable_bytes(input: &str) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'=' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                i += 3;
                continue;
            }
            if i + 2 < bytes.len() {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_transfer_body(body: &str, encoding: &str) -> String {
    let enc = encoding.trim().to_ascii_lowercase();
    if enc == "quoted-printable" {
        let decoded = decode_quoted_printable_bytes(body);
        String::from_utf8_lossy(&decoded).to_string()
    } else if enc == "base64" {
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        match B64.decode(compact) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            Err(_) => body.to_string(),
        }
    } else {
        body.to_string()
    }
}

fn extract_boundary(content_type: &str) -> Option<String> {
    for seg in content_type.split(';') {
        let trimmed = seg.trim();
        if trimmed.len() >= 9 && trimmed[..9].eq_ignore_ascii_case("boundary=") {
            return Some(trimmed[9..].trim().trim_matches('"').to_string());
        }
    }
    None
}

fn extract_clean_text_body(headers: &[(String, String)], body_part: &str) -> String {
    let content_type = headers
        .iter()
        .find(|(k, _)| k == "content-type")
        .map(|(_, v)| v.as_str())
        .unwrap_or("text/plain");
    let transfer_enc = headers
        .iter()
        .find(|(k, _)| k == "content-transfer-encoding")
        .map(|(_, v)| v.as_str())
        .unwrap_or("8bit");

    if content_type.to_ascii_lowercase().starts_with("multipart/") {
        if let Some(boundary) = extract_boundary(content_type) {
            let delim = format!("--{boundary}");
            let end_delim = format!("--{boundary}--");
            let mut plain_candidate: Option<String> = None;
            for chunk in body_part.split(&delim).skip(1) {
                let trimmed_chunk = chunk.trim_start_matches(['\r', '\n']);
                if trimmed_chunk.starts_with("--") || chunk.contains(&end_delim) && trimmed_chunk.is_empty() {
                    break;
                }
                let clean_chunk = trimmed_chunk
                    .split(&end_delim)
                    .next()
                    .unwrap_or(trimmed_chunk);
                if let Some((part_hdrs_raw, part_body)) = clean_chunk.split_once("\n\n") {
                    let part_hdrs = unfold_headers(part_hdrs_raw);
                    let part_ct = part_hdrs
                        .iter()
                        .find(|(k, _)| k == "content-type")
                        .map(|(_, v)| v.to_ascii_lowercase())
                        .unwrap_or_else(|| "text/plain".to_string());
                    if part_ct.starts_with("text/plain") {
                        plain_candidate = Some(extract_clean_text_body(&part_hdrs, part_body));
                        break;
                    } else if part_ct.starts_with("multipart/") {
                        let nested = extract_clean_text_body(&part_hdrs, part_body);
                        if !nested.is_empty() {
                            plain_candidate = Some(nested);
                            break;
                        }
                    }
                }
            }
            if let Some(txt) = plain_candidate {
                return txt.trim_end().to_string();
            }
        }
    }

    decode_transfer_body(body_part, transfer_enc)
        .trim_end()
        .to_string()
}

fn parse_rfc5322_subject_and_body(raw: &str) -> (String, String) {
    let normalized = raw.replace("\r\n", "\n");
    let (headers_part, body_part) = match normalized.split_once("\n\n") {
        Some((h, b)) => (h, b),
        None => ("", normalized.as_str()),
    };
    let headers = unfold_headers(headers_part);
    let subject = headers
        .iter()
        .find(|(k, _)| k == "subject")
        .map(|(_, v)| decode_rfc2047(v))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "(no subject)".to_string());

    let clean_body = extract_clean_text_body(&headers, body_part);
    (subject, clean_body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_thunderbird_android_multipart_alternative_and_rfc2047() {
        let raw = "From: roby.mantega@p.fsmp\n\
To: <alice@p.fsmp>\n\
Subject: =?UTF-8?Q?Prova_da_telefono_=C3=A8_ok?=\n\
Content-Type: multipart/alternative;\n boundary=\"----BFZCALXPHQZ1Y9O3HE9ZFIN6SZ6JY5\"\n\
\n\
------BFZCALXPHQZ1Y9O3HE9ZFIN6SZ6JY5\n\
Content-Type: text/plain;\n charset=utf-8\n\
Content-Transfer-Encoding: quoted-printable\n\
\n\
Ciao Alice, questa =C3=A8 una riga pulita!\n\
------BFZCALXPHQZ1Y9O3HE9ZFIN6SZ6JY5\n\
Content-Type: text/html;\n charset=utf-8\n\
Content-Transfer-Encoding: quoted-printable\n\
\n\
<!DOCTYPE html><html><body>Ciao</body></html>\n\
------BFZCALXPHQZ1Y9O3HE9ZFIN6SZ6JY5--\n";

        let (subj, body) = parse_rfc5322_subject_and_body(raw);
        assert_eq!(subj, "Prova da telefono è ok");
        assert_eq!(body, "Ciao Alice, questa è una riga pulita!");
    }
}
