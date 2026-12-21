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

/// Renders an RFC 5322 message preserving Date, threading, CC, HTML, and verified trust status.
pub fn format_imap_message(uid: i64, msg: &StoredMessage) -> String {
    crate::mime::build_rfc5322_message(uid, msg, &[])
}
