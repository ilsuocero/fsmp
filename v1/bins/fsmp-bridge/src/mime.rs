//! Pure-Rust RFC 5322 / MIME parser & builder for Thunderbird / Apple Mail / K-9 Mail.
//! Supports folded headers, RFC 2047 encoded-words (`?B?` / `?Q?`), `multipart/mixed`,
//! `multipart/alternative`, nested multiparts, `base64`, and `quoted-printable`.

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_vault::StoredMessage;

use crate::{attachments::OutboundAttachment, imap::trust_status_header, smtp::ParsedRfc5322};

fn unfold_headers(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        if (line.starts_with(' ') || line.starts_with('\t')) && !out.is_empty() {
            out.push(' ');
            out.push_str(line.trim_start());
        } else {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(line);
        }
    }
    out
}

fn parse_headers(hdr_block: &str) -> Vec<(String, String)> {
    unfold_headers(hdr_block)
        .lines()
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect()
}

fn header_val<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn header_param(header_value: &str, param_name: &str) -> Option<String> {
    let target = param_name.to_ascii_lowercase();
    for part in header_value.split(';').skip(1) {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        if k.trim().to_ascii_lowercase() == target {
            return Some(v.trim().trim_matches('"').to_string());
        }
    }
    None
}

fn extract_address_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .filter_map(|entry| {
            let t = entry.trim();
            if t.is_empty() {
                return None;
            }
            if let (Some(lt), Some(gt)) = (t.rfind('<'), t.rfind('>')) {
                if gt > lt + 1 {
                    let inside = t[lt + 1..gt].trim();
                    if !inside.is_empty() {
                        return Some(inside.to_string());
                    }
                }
            }
            Some(t.to_string())
        })
        .collect()
}

fn decode_quoted_printable(input: &str, underscore_is_space: bool) -> Vec<u8> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'_' && underscore_is_space {
            out.push(b' ');
            i += 1;
        } else if b == b'=' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'\n' {
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'\r' && i + 2 < bytes.len() && bytes[i + 2] == b'\n' {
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
            out.push(b);
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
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

/// Decodes RFC 2047 encoded words (`=?UTF-8?B?...?=` / `=?UTF-8?Q?...?=`).
pub fn decode_rfc2047(input: &str) -> String {
    let mut out = String::new();
    let mut rest = input;
    while let Some(start) = rest.find("=?") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("?=") else {
            out.push_str(&rest[start..]);
            return out;
        };
        let token = &after[..end];
        let mut parts = token.splitn(3, '?');
        let (_charset, enc, payload) = (
            parts.next().unwrap_or(""),
            parts.next().unwrap_or("").to_ascii_uppercase(),
            parts.next().unwrap_or(""),
        );
        let decoded = match enc.as_str() {
            "B" => STANDARD.decode(payload.trim()).ok(),
            "Q" => Some(decode_quoted_printable(payload, true)),
            _ => None,
        };
        if let Some(bytes) = decoded {
            out.push_str(&String::from_utf8_lossy(&bytes));
        } else {
            out.push_str(&rest[start..start + 2 + end + 2]);
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    out
}

fn decode_body_bytes(cte: &str, body: &str) -> Vec<u8> {
    match cte.trim().to_ascii_lowercase().as_str() {
        "base64" => {
            let cleaned: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            STANDARD.decode(cleaned).unwrap_or_default()
        }
        "quoted-printable" => decode_quoted_printable(body, false),
        _ => body.as_bytes().to_vec(),
    }
}

fn split_mime_parts<'a>(body: &'a str, boundary: &str) -> Vec<&'a str> {
    let delim = format!("--{boundary}");
    let mut parts = Vec::new();
    let mut chunks = body.split(&delim);
    let _preamble = chunks.next();
    for chunk in chunks {
        let trimmed_start = chunk
            .strip_prefix("\r\n")
            .or_else(|| chunk.strip_prefix('\n'));
        if chunk.starts_with("--") {
            break;
        }
        let Some(content) = trimmed_start else {
            continue;
        };
        let clean = content
            .strip_suffix("\r\n")
            .or_else(|| content.strip_suffix('\n'))
            .unwrap_or(content);
        if !clean.is_empty() {
            parts.push(clean);
        }
    }
    parts
}

fn collect_mime_part(
    raw_part: &str,
    plain_out: &mut Option<String>,
    html_out: &mut Option<String>,
    atts_out: &mut Vec<OutboundAttachment>,
) {
    let (hdr_block, body_block) = raw_part.split_once("\n\n").unwrap_or((raw_part, ""));
    let headers = parse_headers(hdr_block);
    let ct_raw = header_val(&headers, "content-type").unwrap_or("text/plain; charset=utf-8");
    let ct_main = ct_raw
        .split(';')
        .next()
        .unwrap_or("text/plain")
        .trim()
        .to_ascii_lowercase();
    let cte = header_val(&headers, "content-transfer-encoding").unwrap_or("7bit");
    let cd = header_val(&headers, "content-disposition").unwrap_or("");
    let cd_lower = cd.to_ascii_lowercase();

    if ct_main.starts_with("multipart/") {
        if let Some(boundary) = header_param(ct_raw, "boundary") {
            for sub in split_mime_parts(body_block, &boundary) {
                collect_mime_part(sub, plain_out, html_out, atts_out);
            }
        }
        return;
    }

    let filename = header_param(cd, "filename")
        .or_else(|| header_param(ct_raw, "name"))
        .map(|s| decode_rfc2047(&s));
    let is_attachment = cd_lower.starts_with("attachment")
        || filename.is_some()
        || (ct_main != "text/plain" && ct_main != "text/html");

    let decoded = decode_body_bytes(cte, body_block);
    if is_attachment {
        let name = filename.unwrap_or_else(|| "attachment.bin".to_string());
        atts_out.push(OutboundAttachment {
            filename: name,
            mime_type: ct_main,
            bytes: decoded,
        });
    } else if ct_main == "text/html" {
        if html_out.is_none() {
            *html_out = Some(String::from_utf8_lossy(&decoded).to_string());
        }
    } else if plain_out.is_none() {
        *plain_out = Some(String::from_utf8_lossy(&decoded).to_string());
    }
}

/// Parses a complete RFC 5322 + MIME message including nested multiparts and attachments.
pub fn parse_rfc5322_mime(raw: &str) -> ParsedRfc5322 {
    let normalized = raw.replace("\r\n", "\n");
    let (hdr_block, body_block) = normalized.split_once("\n\n").unwrap_or((&normalized, ""));
    let headers = parse_headers(hdr_block);

    let mut to = Vec::new();
    let mut cc = Vec::new();
    let mut subject = String::new();
    let mut in_reply_to = None;
    let mut references = Vec::new();
    for (k, v) in &headers {
        match k.as_str() {
            "to" => to.extend(extract_address_list(v)),
            "cc" => cc.extend(extract_address_list(v)),
            "subject" => subject = decode_rfc2047(v),
            "in-reply-to" => in_reply_to = Some(v.clone()),
            "references" => references.extend(v.split_whitespace().map(str::to_string)),
            _ => {}
        }
    }

    let mut plain_out = None;
    let mut html_out = None;
    let mut attachments = Vec::new();
    collect_mime_part(&normalized, &mut plain_out, &mut html_out, &mut attachments);
    let _ = body_block;

    ParsedRfc5322 {
        to,
        cc,
        bcc: Vec::new(),
        subject,
        in_reply_to,
        references,
        text_plain: plain_out.unwrap_or_default(),
        text_html: html_out,
        attachments,
    }
}

/// Formats a Unix epoch timestamp (seconds) as an RFC 2822 UTC date string.
pub fn format_rfc2822_date(unix_s: u64) -> String {
    let days = (unix_s / 86_400) as i64;
    let secs_of_day = unix_s % 86_400;
    let hh = secs_of_day / 3_600;
    let mm = (secs_of_day % 3_600) / 60;
    let ss = secs_of_day % 60;
    let wday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][(days.rem_euclid(7)) as usize];
    // Howard Hinnant civil-from-days algorithm (UTC).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    let mon = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][(m - 1) as usize];
    format!("{wday}, {d:02} {mon} {y:04} {hh:02}:{mm:02}:{ss:02} +0000")
}

fn wrap_base64_76(data: &[u8]) -> String {
    let b64 = STANDARD.encode(data);
    let mut out = String::with_capacity(b64.len() + b64.len() / 38 + 4);
    for chunk in b64.as_bytes().chunks(76) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            out.push_str(s);
            out.push_str("\r\n");
        }
    }
    out
}

fn sanitize_header_val(s: &str) -> String {
    s.chars().filter(|&c| c != '\r' && c != '\n').collect()
}

/// Renders an RFC 5322 + MIME message with `Date`, threading headers, `X-FSMP-Trust-Status`,
/// `multipart/alternative` (when both text and HTML exist), and `multipart/mixed` attachments.
pub fn build_rfc5322_message(
    uid: i64,
    msg: &StoredMessage,
    resolved_atts: &[(String, String, Vec<u8>)],
) -> String {
    let mut out = String::new();
    out.push_str(&format!("Date: {}\r\n", format_rfc2822_date(msg.sent_at_s)));
    out.push_str(&format!("From: {}\r\n", sanitize_header_val(&msg.from)));
    out.push_str(&format!(
        "To: {}\r\n",
        sanitize_header_val(&msg.to.join(", "))
    ));
    if !msg.cc.is_empty() {
        out.push_str(&format!(
            "Cc: {}\r\n",
            sanitize_header_val(&msg.cc.join(", "))
        ));
    }
    out.push_str(&format!(
        "Subject: {}\r\n",
        sanitize_header_val(&msg.subject)
    ));
    out.push_str(&format!(
        "Message-ID: <{}@fsmp.alt>\r\n",
        hex::encode(msg.msg_id)
    ));
    if let Some(irt) = &msg.in_reply_to {
        out.push_str(&format!("In-Reply-To: {}\r\n", sanitize_header_val(irt)));
    }
    if !msg.references.is_empty() {
        out.push_str(&format!(
            "References: {}\r\n",
            sanitize_header_val(&msg.references.join(" "))
        ));
    }
    out.push_str("MIME-Version: 1.0\r\n");
    out.push_str(&format!("X-FSMP-IMAP-UID: {uid}\r\n"));
    out.push_str(&format!(
        "X-FSMP-Trust-Status: {}\r\n",
        trust_status_header(&msg.trust_status)
    ));

    if resolved_atts.is_empty() {
        if let Some(html) = &msg.body_html {
            if !msg.body_text.is_empty() {
                let b = format!("fsmp_alt_{}", hex::encode(&msg.msg_id[..6]));
                out.push_str(&format!(
                    "Content-Type: multipart/alternative; boundary=\"{b}\"\r\n\r\n"
                ));
                out.push_str(&format!(
                    "--{b}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{}\r\n",
                    msg.body_text
                ));
                out.push_str(&format!(
                    "--{b}\r\nContent-Type: text/html; charset=utf-8\r\n\r\n{html}\r\n--{b}--\r\n"
                ));
            } else {
                out.push_str("Content-Type: text/html; charset=utf-8\r\n\r\n");
                out.push_str(html);
            }
        } else {
            out.push_str("Content-Type: text/plain; charset=utf-8\r\n\r\n");
            out.push_str(&msg.body_text);
        }
        return out;
    }

    let boundary = format!("fsmp_mix_{}", hex::encode(&msg.msg_id[..8]));
    out.push_str(&format!(
        "Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n"
    ));
    out.push_str(&format!("--{boundary}\r\n"));
    if let Some(html) = &msg.body_html {
        out.push_str("Content-Type: text/html; charset=utf-8\r\n\r\n");
        out.push_str(html);
    } else {
        out.push_str("Content-Type: text/plain; charset=utf-8\r\n\r\n");
        out.push_str(&msg.body_text);
    }
    out.push_str("\r\n");

    for (filename, mime_type, bytes) in resolved_atts {
        let safe_name = sanitize_header_val(filename).replace('"', "_");
        let safe_mime = sanitize_header_val(mime_type);
        out.push_str(&format!("--{boundary}\r\n"));
        out.push_str(&format!(
            "Content-Type: {safe_mime}; name=\"{safe_name}\"\r\n"
        ));
        out.push_str(&format!(
            "Content-Disposition: attachment; filename=\"{safe_name}\"\r\n"
        ));
        out.push_str("Content-Transfer-Encoding: base64\r\n\r\n");
        out.push_str(&wrap_base64_76(bytes));
    }
    out.push_str(&format!("--{boundary}--\r\n"));
    out
}

/// Extracts only the RFC 5322 header block (including trailing CRLFCRLF).
pub fn extract_header_block(rfc: &str) -> &str {
    if let Some(idx) = rfc.find("\r\n\r\n") {
        &rfc[..idx + 4]
    } else if let Some(idx) = rfc.find("\n\n") {
        &rfc[..idx + 2]
    } else {
        rfc
    }
}

/// Filters header block lines to only the requested field names (case-insensitive).
pub fn filter_header_fields(rfc: &str, wanted: &[String]) -> String {
    let hdrs = extract_header_block(rfc);
    let wanted_lower: Vec<String> = wanted.iter().map(|w| w.to_ascii_lowercase()).collect();
    let mut out = String::new();
    let mut keep = false;
    for raw_line in hdrs.split_inclusive('\n') {
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            if keep {
                out.push_str(line);
                out.push_str("\r\n");
            }
            continue;
        }
        if let Some((k, _)) = line.split_once(':') {
            keep = wanted_lower
                .iter()
                .any(|w| w == &k.trim().to_ascii_lowercase());
            if keep {
                out.push_str(line);
                out.push_str("\r\n");
            }
        } else {
            keep = false;
        }
    }
    out.push_str("\r\n");
    out
}
