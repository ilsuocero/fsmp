//! IMAP formatting helpers with stable persistent UIDs and verified trust headers.

use fsmp_identity::SenderTrustStatus;
use fsmp_vault::StoredMessage;

pub fn trust_status_header(status: &SenderTrustStatus) -> String {
    match status {
        SenderTrustStatus::VerifiedOrgDnssec {
            fqdn,
            attestation_expires_at_s,
        } => format!("verified-org-dnssec; domain={fqdn}; exp={attestation_expires_at_s}"),
        SenderTrustStatus::VerifiedOrgTofu {
            fqdn,
            attestation_expires_at_s,
        } => format!("verified-org-tofu-no-dnssec; domain={fqdn}; exp={attestation_expires_at_s}"),
        SenderTrustStatus::VerifiedOpenProvider { fqdn } => {
            format!("verified-open-provider; domain={fqdn}")
        }
        SenderTrustStatus::VerifiedOpenProviderTofu { fqdn } => {
            format!("verified-open-provider-tofu-no-dnssec; domain={fqdn}")
        }
        SenderTrustStatus::VerifiedSelfCertifying { key_id } => {
            format!("verified-self-certifying; key_id={key_id}")
        }
        SenderTrustStatus::Unverified { reason } => format!("unverified; reason={reason}"),
    }
}

/// Renders an RFC 5322 message preserving threading, CC, HTML, and verified trust status.
pub fn format_imap_message(uid: i64, msg: &StoredMessage) -> String {
    let mut out = String::new();
    out.push_str(&format!("From: {}\r\n", msg.from));
    out.push_str(&format!("To: {}\r\n", msg.to.join(", ")));
    if !msg.cc.is_empty() {
        out.push_str(&format!("Cc: {}\r\n", msg.cc.join(", ")));
    }
    out.push_str(&format!("Subject: {}\r\n", msg.subject));
    out.push_str(&format!(
        "Message-ID: <{}@fsmp.alt>\r\n",
        hex::encode(msg.msg_id)
    ));
    if let Some(irt) = &msg.in_reply_to {
        out.push_str(&format!("In-Reply-To: {irt}\r\n"));
    }
    if !msg.references.is_empty() {
        out.push_str(&format!("References: {}\r\n", msg.references.join(" ")));
    }
    out.push_str(&format!("X-FSMP-IMAP-UID: {uid}\r\n"));
    out.push_str(&format!(
        "X-FSMP-Trust-Status: {}\r\n",
        trust_status_header(&msg.trust_status)
    ));
    if msg.body_html.is_some() {
        out.push_str("Content-Type: text/html; charset=utf-8\r\n");
        out.push_str("\r\n");
        out.push_str(msg.body_html.as_deref().unwrap_or_default());
    } else {
        out.push_str("Content-Type: text/plain; charset=utf-8\r\n");
        out.push_str("\r\n");
        out.push_str(&msg.body_text);
    }
    out
}
