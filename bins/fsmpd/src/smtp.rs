use crate::registry::AccountRegistry;
use crate::state::{AppState, OutgoingAttachment};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use fsmp_wire::AuthMode;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

const MAX_SMTP_DATA_BUFFER_BYTES: usize = 268_435_456; // 256 MiB outer RAM safety guard

pub async fn run_smtp_server(registry: Arc<AccountRegistry>) {
    let listener = match TcpListener::bind(&registry.smtp_addr).await {
        Ok(l) => l,
        Err(e) => {
            warn!("SMTP loopback bind failed on {}: {e}", registry.smtp_addr);
            return;
        }
    };
    info!(
        "SMTP multi-account loopback bridge listening on {}",
        registry.smtp_addr
    );

    loop {
        if let Ok((stream, _)) = listener.accept().await {
            let reg = registry.clone();
            tokio::spawn(async move {
                handle_smtp_conn(stream, reg).await;
            });
        }
    }
}

fn decode_smtp_plain_credentials(b64_line: &[u8]) -> Option<(String, String)> {
    let s = String::from_utf8_lossy(b64_line);
    let bytes = B64.decode(s.trim()).ok()?;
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

fn decode_smtp_b64_utf8(b64_line: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(b64_line);
    let bytes = B64.decode(s.trim()).ok()?;
    Some(String::from_utf8_lossy(&bytes).to_string())
}

async fn handle_smtp_conn(stream: TcpStream, registry: Arc<AccountRegistry>) {
    let (reader, mut writer) = stream.into_split();
    let mut buf_reader = BufReader::new(reader);

    if writer
        .write_all(b"220 fsmpd.localhost ESMTP FSMP Loopback Bridge\r\n")
        .await
        .is_err()
    {
        return;
    }

    let mut authed_state: Option<Arc<AppState>> = None;
    let mut recipients: Vec<String> = Vec::new();
    let mut in_data = false;
    let mut data_buf: Vec<u8> = Vec::new();
    let mut data_overflow_bytes: usize = 0;
    let mut auth_login_step = 0u8;
    let mut pending_login_user: Option<String> = None;
    let mut auth_plain_step = false;
    let mut failed_attempts: u8 = 0;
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

        let trimmed_bytes = trim_trailing_crlf(&raw_line);

        if auth_plain_step {
            auth_plain_step = false;
            let matched = match decode_smtp_plain_credentials(trimmed_bytes) {
                Some((u, p)) => registry.authenticate_mua(&u, &p).await,
                None => None,
            };
            if let Some(st) = matched {
                authed_state = Some(st);
                failed_attempts = 0;
                let _ = writer
                    .write_all(b"235 2.7.0 Authentication successful\r\n")
                    .await;
            } else {
                failed_attempts = failed_attempts.saturating_add(1);
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                let _ = writer
                    .write_all(b"535 5.7.8 Authentication credentials invalid\r\n")
                    .await;
                if failed_attempts >= 3 {
                    break;
                }
            }
            continue;
        }
        if auth_login_step == 1 {
            pending_login_user = decode_smtp_b64_utf8(trimmed_bytes);
            auth_login_step = 2;
            let _ = writer.write_all(b"334 UGFzc3dvcmQ6\r\n").await;
            continue;
        } else if auth_login_step == 2 {
            auth_login_step = 0;
            let user = pending_login_user.take().unwrap_or_default();
            let matched = match decode_smtp_b64_utf8(trimmed_bytes) {
                Some(pass) => registry.authenticate_mua(&user, &pass).await,
                None => None,
            };
            if let Some(st) = matched {
                authed_state = Some(st);
                failed_attempts = 0;
                let _ = writer
                    .write_all(b"235 2.7.0 Authentication successful\r\n")
                    .await;
            } else {
                failed_attempts = failed_attempts.saturating_add(1);
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                let _ = writer
                    .write_all(b"535 5.7.8 Authentication credentials invalid\r\n")
                    .await;
                if failed_attempts >= 3 {
                    break;
                }
            }
            continue;
        }

        if in_data {
            if trimmed_bytes == b"." {
                in_data = false;
                let Some(state) = authed_state.as_ref() else {
                    data_buf.clear();
                    data_overflow_bytes = 0;
                    recipients.clear();
                    let _ = writer
                        .write_all(b"530 5.7.0 Authentication required\r\n")
                        .await;
                    continue;
                };
                if data_overflow_bytes > 0 {
                    let total = data_buf.len().saturating_add(data_overflow_bytes);
                    let mib = (total as f64) / 1_048_576.0;
                    let rcpt_label = recipients
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "(unknown)".to_string());
                    data_buf.clear();
                    data_overflow_bytes = 0;
                    recipients.clear();
                    warn!(
                        "FSMP_ALERT: Rejected oversized SMTP stream ({mib:.1} MiB > 25 MiB attachment limit)"
                    );
                    state
                        .record_oversize_bounce_once(&rcpt_label, "(oversized message)", total)
                        .await;
                    let msg = format!(
                        "552 5.3.4 FSMP delivery error: message ({mib:.1} MiB) exceeds 25 MiB attachment limit\r\n"
                    );
                    let _ = writer.write_all(msg.as_bytes()).await;
                    continue;
                }
                let (subject, body, attachments) = parse_rfc5322_full_bytes(&data_buf);
                let mut err_msg = None;
                for rcpt in &recipients {
                    match state
                        .send_message_with_attachments(
                            rcpt,
                            &subject,
                            &body,
                            attachments.clone(),
                            AuthMode::SignedNonRepudiable,
                        )
                        .await
                    {
                        Ok(_) => {
                            info!(
                                "SMTP loopback delivered message to {} (subject: \"{}\", attachments: {})",
                                rcpt,
                                subject,
                                attachments.len()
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
                data_overflow_bytes = 0;
                recipients.clear();
                if let Some(e) = err_msg {
                    let clean_err = e.replace(['\r', '\n'], " ");
                    let (smtp_prefix, user_err) =
                        if let Some(rest) = clean_err.strip_prefix("SIZE_LIMIT_EXCEEDED: ") {
                            ("552 5.3.4", rest)
                        } else if clean_err.contains("SIZE_LIMIT_EXCEEDED") {
                            ("552 5.3.4", clean_err.as_str())
                        } else if let Some(rest) = clean_err.strip_prefix("IDENTITY_REJECTED: ") {
                            ("550 5.7.1", rest)
                        } else if clean_err.contains("invalid FSMP address") {
                            ("550 5.1.1", clean_err.as_str())
                        } else {
                            ("451 4.3.0", clean_err.as_str())
                        };
                    let msg = format!("{smtp_prefix} FSMP delivery error: {user_err}\r\n");
                    let _ = writer.write_all(msg.as_bytes()).await;
                } else {
                    let _ = writer
                        .write_all(b"250 2.0.0 Ok: sealed in 4096B PQ FSMP frame\r\n")
                        .await;
                }
            } else {
                let unstuffed = raw_line.strip_prefix(b"..").unwrap_or(&raw_line);
                if data_overflow_bytes > 0
                    || data_buf.len().saturating_add(unstuffed.len()) > MAX_SMTP_DATA_BUFFER_BYTES
                {
                    data_overflow_bytes = data_overflow_bytes.saturating_add(unstuffed.len());
                } else {
                    data_buf.extend_from_slice(unstuffed);
                }
            }
            continue;
        }

        let line = String::from_utf8_lossy(trimmed_bytes);
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO") {
            let _ = writer
                .write_all(
                    b"250-fsmpd.localhost\r\n250-AUTH PLAIN LOGIN\r\n250-SIZE 268435456\r\n250-8BITMIME\r\n250 SMTPUTF8\r\n",
                )
                .await;
        } else if upper.starts_with("HELO") {
            let _ = writer.write_all(b"250 fsmpd.localhost\r\n").await;
        } else if upper.starts_with("AUTH LOGIN") {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 3 {
                pending_login_user = decode_smtp_b64_utf8(parts[2].as_bytes());
                auth_login_step = 2;
                let _ = writer.write_all(b"334 UGFzc3dvcmQ6\r\n").await;
            } else {
                pending_login_user = None;
                auth_login_step = 1;
                let _ = writer.write_all(b"334 VXNlcm5hbWU6\r\n").await;
            }
        } else if upper == "AUTH PLAIN" {
            auth_plain_step = true;
            let _ = writer.write_all(b"334 \r\n").await;
        } else if upper.starts_with("AUTH PLAIN ") {
            let b64_arg = line[11..].trim();
            let matched = match decode_smtp_plain_credentials(b64_arg.as_bytes()) {
                Some((u, p)) => registry.authenticate_mua(&u, &p).await,
                None => None,
            };
            if let Some(st) = matched {
                authed_state = Some(st);
                failed_attempts = 0;
                let _ = writer
                    .write_all(b"235 2.7.0 Authentication successful\r\n")
                    .await;
            } else {
                failed_attempts = failed_attempts.saturating_add(1);
                tokio::time::sleep(std::time::Duration::from_millis(400)).await;
                let _ = writer
                    .write_all(b"535 5.7.8 Authentication credentials invalid\r\n")
                    .await;
                if failed_attempts >= 3 {
                    break;
                }
            }
        } else if upper.starts_with("MAIL FROM:") {
            let Some(state) = authed_state.as_ref() else {
                let _ = writer
                    .write_all(b"530 5.7.0 Authentication required\r\n")
                    .await;
                continue;
            };
            let raw_sender = extract_angle_or_token_addr(line[10..].trim());
            if !raw_sender.is_empty()
                && !AccountRegistry::address_matches_account(
                    &raw_sender,
                    &state.config.address,
                    &state.mnemonic_tag,
                )
            {
                let _ = writer
                    .write_all(b"550 5.7.1 Sender address rejected: not owned by authenticated account\r\n")
                    .await;
            } else {
                recipients.clear();
                let _ = writer.write_all(b"250 2.1.0 Ok\r\n").await;
            }
        } else if upper.starts_with("RCPT TO:") {
            if authed_state.is_none() {
                let _ = writer
                    .write_all(b"530 5.7.0 Authentication required\r\n")
                    .await;
            } else {
                let raw = line[8..].trim();
                let cleaned = extract_angle_or_token_addr(raw);
                if !cleaned.is_empty() {
                    recipients.push(cleaned);
                }
                let _ = writer.write_all(b"250 2.1.5 Ok\r\n").await;
            }
        } else if upper == "DATA" {
            if authed_state.is_none() {
                let _ = writer
                    .write_all(b"530 5.7.0 Authentication required\r\n")
                    .await;
            } else if recipients.is_empty() {
                let _ = writer
                    .write_all(b"503 5.5.1 Need RCPT TO before DATA\r\n")
                    .await;
            } else {
                in_data = true;
                data_buf.clear();
                data_overflow_bytes = 0;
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
            let _ = writer
                .write_all(b"502 5.5.2 Command not implemented\r\n")
                .await;
        }
    }
}

fn trim_trailing_crlf(slice: &[u8]) -> &[u8] {
    let mut end = slice.len();
    while end > 0 && matches!(slice[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &slice[..end]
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

fn split_headers_body_bytes(raw: &[u8]) -> (&[u8], &[u8]) {
    let crlf_pos = raw.windows(4).position(|w| w == b"\r\n\r\n");
    let lf_pos = raw.windows(2).position(|w| w == b"\n\n");
    match (crlf_pos, lf_pos) {
        (Some(a), Some(b)) if a <= b => (&raw[..a], &raw[a + 4..]),
        (Some(a), None) => (&raw[..a], &raw[a + 4..]),
        (_, Some(b)) => (&raw[..b], &raw[b + 2..]),
        (None, None) => (b"", raw),
    }
}

fn unfold_headers(headers_part: &str) -> Vec<(String, String)> {
    let mut unfolded: Vec<String> = Vec::new();
    for line in headers_part.lines() {
        let line_clean = line.trim_end_matches('\r');
        if (line_clean.starts_with(' ') || line_clean.starts_with('\t')) && !unfolded.is_empty() {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(line_clean.trim());
            }
        } else if !line_clean.is_empty() {
            unfolded.push(line_clean.to_string());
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
                let bytes = decode_quoted_printable_bytes(qp_norm.as_bytes());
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

fn decode_quoted_printable_bytes(bytes: &[u8]) -> Vec<u8> {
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

fn decode_transfer_bytes(body: &[u8], encoding: &str) -> Vec<u8> {
    let enc = encoding.trim().to_ascii_lowercase();
    if enc == "quoted-printable" {
        decode_quoted_printable_bytes(body)
    } else if enc == "base64" {
        let compact: Vec<u8> = body
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        B64.decode(&compact).unwrap_or_else(|_| body.to_vec())
    } else {
        body.to_vec()
    }
}

fn percent_decode_bytes(s: &str) -> String {
    let raw = s.as_bytes();
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%' && i + 2 < raw.len() {
            if let (Some(hi), Some(lo)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(raw[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn extract_param(header_val: &str, key: &str) -> Option<String> {
    let key_eq = format!("{key}=");
    let key_star = format!("{key}*=");
    for seg in header_val.split(';').skip(1) {
        let trimmed = seg.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with(&key_eq) {
            let val = trimmed[key_eq.len()..].trim().trim_matches('"');
            return Some(decode_rfc2047(val));
        }
        if lower.starts_with(&key_star) {
            let val = trimmed[key_star.len()..].trim().trim_matches('"');
            if let Some((_, encoded)) = val.rsplit_once("''") {
                return Some(percent_decode_bytes(encoded));
            }
            return Some(percent_decode_bytes(val));
        }
    }
    None
}

fn header_base_value(headers: &[(String, String)], name: &str) -> String {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default()
}

fn header_full_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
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

fn split_multipart_parts<'a>(body: &'a [u8], boundary: &str) -> Vec<&'a [u8]> {
    let dash_boundary = format!("--{boundary}");
    let needle = dash_boundary.as_bytes();
    let mut positions = Vec::new();

    let mut idx = 0;
    while idx + needle.len() <= body.len() {
        if let Some(rel) = body[idx..].windows(needle.len()).position(|w| w == needle) {
            let pos = idx + rel;
            let at_line_start = pos == 0 || body[pos - 1] == b'\n';
            if at_line_start {
                positions.push(pos);
            }
            idx = pos + needle.len();
        } else {
            break;
        }
    }

    let mut parts = Vec::new();
    for w in positions.windows(2) {
        let start_delim = w[0] + needle.len();
        if start_delim + 2 <= body.len() && &body[start_delim..start_delim + 2] == b"--" {
            break;
        }
        let mut part_start = start_delim;
        if body[part_start..].starts_with(b"\r\n") {
            part_start += 2;
        } else if body[part_start..].starts_with(b"\n") {
            part_start += 1;
        } else {
            continue;
        }
        let mut part_end = w[1];
        if part_end >= 2 && &body[part_end - 2..part_end] == b"\r\n" {
            part_end -= 2;
        } else if part_end >= 1 && body[part_end - 1] == b'\n' {
            part_end -= 1;
        }
        if part_start <= part_end {
            parts.push(&body[part_start..part_end]);
        }
    }
    parts
}

fn sanitize_filename(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim()
        .replace(['\r', '\n', '\0'], "");
    if base.is_empty() {
        "attachment.bin".to_string()
    } else {
        base
    }
}

fn strip_basic_html(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.trim().to_string()
}

const MAX_MIME_DEPTH: usize = 16;

fn walk_mime_part(
    headers: &[(String, String)],
    body_bytes: &[u8],
    plain_body: &mut Option<String>,
    html_fallback: &mut Option<String>,
    attachments: &mut Vec<OutgoingAttachment>,
    depth: usize,
) {
    if depth > MAX_MIME_DEPTH {
        return;
    }
    let ct_full = header_full_value(headers, "content-type").unwrap_or("text/plain");
    let mime_type = {
        let base = header_base_value(headers, "content-type");
        if base.is_empty() {
            "text/plain".to_string()
        } else {
            base
        }
    };
    let disp_full = header_full_value(headers, "content-disposition").unwrap_or("");
    let disp_base = header_base_value(headers, "content-disposition");
    let transfer_enc = header_full_value(headers, "content-transfer-encoding").unwrap_or("8bit");

    if mime_type.starts_with("multipart/") {
        if let Some(boundary) = extract_boundary(ct_full) {
            for part_raw in split_multipart_parts(body_bytes, &boundary) {
                let (part_hdrs_raw, part_body) = split_headers_body_bytes(part_raw);
                let part_hdrs = unfold_headers(&String::from_utf8_lossy(part_hdrs_raw));
                walk_mime_part(
                    &part_hdrs,
                    part_body,
                    plain_body,
                    html_fallback,
                    attachments,
                    depth + 1,
                );
            }
            return;
        }
    }

    let filename_opt =
        extract_param(disp_full, "filename").or_else(|| extract_param(ct_full, "name"));
    let is_inline_text = mime_type == "text/plain" || mime_type == "text/html";
    let is_attachment =
        disp_base == "attachment" || (filename_opt.is_some() && !is_inline_text) || !is_inline_text;

    let decoded = decode_transfer_bytes(body_bytes, transfer_enc);

    if is_attachment {
        let filename = sanitize_filename(filename_opt.as_deref().unwrap_or("attachment.bin"));
        attachments.push(OutgoingAttachment {
            filename,
            mime_type,
            data: decoded,
        });
    } else if mime_type == "text/plain" {
        if plain_body.is_none() {
            *plain_body = Some(String::from_utf8_lossy(&decoded).trim_end().to_string());
        }
    } else if mime_type == "text/html" && html_fallback.is_none() {
        let txt = strip_basic_html(&String::from_utf8_lossy(&decoded));
        if !txt.is_empty() {
            *html_fallback = Some(txt);
        }
    }
}

pub fn parse_rfc5322_full_bytes(raw_bytes: &[u8]) -> (String, String, Vec<OutgoingAttachment>) {
    let (headers_raw, body_bytes) = split_headers_body_bytes(raw_bytes);
    let headers = unfold_headers(&String::from_utf8_lossy(headers_raw));
    let subject = headers
        .iter()
        .find(|(k, _)| k == "subject")
        .map(|(_, v)| decode_rfc2047(v))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "(no subject)".to_string());

    let mut plain_body: Option<String> = None;
    let mut html_fallback: Option<String> = None;
    let mut attachments: Vec<OutgoingAttachment> = Vec::new();
    walk_mime_part(
        &headers,
        body_bytes,
        &mut plain_body,
        &mut html_fallback,
        &mut attachments,
        0,
    );

    let body = plain_body.or(html_fallback).unwrap_or_default();
    (subject, body, attachments)
}

#[allow(dead_code)]
pub fn parse_rfc5322_full(raw: &str) -> (String, String, Vec<OutgoingAttachment>) {
    parse_rfc5322_full_bytes(raw.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_thunderbird_android_multipart_alternative_and_rfc2047() {
        let raw = "From: alice.smith@p.fsmp\n\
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

        let (subj, body, atts) = parse_rfc5322_full(raw);
        assert_eq!(subj, "Prova da telefono è ok");
        assert_eq!(body, "Ciao Alice, questa è una riga pulita!");
        assert!(atts.is_empty());
    }

    #[test]
    fn parses_multipart_mixed_with_nested_alternative_and_pdf_attachment() {
        let pdf_bytes = b"%PDF-1.4\n%FSMP-BINARY-\x00\xff\x13\x37\n%%EOF\n";
        let pdf_b64 = B64.encode(pdf_bytes);
        let raw = format!(
            "From: alice@celeste-k4m2.fsmp\r\n\
To: bob@acme.example.fsmp\r\n\
Subject: Document with PDF\r\n\
Content-Type: multipart/mixed; boundary=\"MIX123\"\r\n\
\r\n\
--MIX123\r\n\
Content-Type: multipart/alternative; boundary=\"ALT456\"\r\n\
\r\n\
--ALT456\r\n\
Content-Type: text/plain; charset=utf-8\r\n\
Content-Transfer-Encoding: 8bit\r\n\
\r\n\
Please find the signed PDF attached.\r\n\
--ALT456--\r\n\
--MIX123\r\n\
Content-Type: application/pdf; name=\"contract_final.pdf\"\r\n\
Content-Disposition: attachment; filename=\"contract_final.pdf\"\r\n\
Content-Transfer-Encoding: base64\r\n\
\r\n\
{pdf_b64}\r\n\
--MIX123--\r\n"
        );

        let (subj, body, atts) = parse_rfc5322_full(&raw);
        assert_eq!(subj, "Document with PDF");
        assert_eq!(body, "Please find the signed PDF attached.");
        assert_eq!(atts.len(), 1);
        assert_eq!(atts[0].filename, "contract_final.pdf");
        assert_eq!(atts[0].mime_type, "application/pdf");
        assert_eq!(atts[0].data.as_slice(), pdf_bytes);
    }

    #[test]
    fn stops_excessively_nested_multipart_mime_without_stack_overflow() {
        let mut raw = "Content-Type: text/plain\r\n\r\nDeep leaf\r\n".to_string();
        for lvl in (0..32).rev() {
            let b = format!("B{lvl}");
            raw = format!(
                "Content-Type: multipart/mixed; boundary=\"{b}\"\r\n\r\n--{b}\r\n{raw}--{b}--\r\n"
            );
        }
        let (_subj, body, _atts) = parse_rfc5322_full(&raw);
        assert!(body.is_empty());
    }
}
