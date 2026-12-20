//! Strict RFC 9476 `.fsmp.alt` address parser and validator.

use serde::{Deserialize, Serialize};

use crate::IdentityError;

pub const FSMP_ALT_SUFFIX: &str = ".fsmp.alt";
pub const KEY_ALT_SUFFIX: &str = ".key.fsmp.alt";

const RESERVED_DNS_SUFFIXES: &[&str] = &[
    ".alt",
    ".local",
    ".internal",
    ".localhost",
    ".test",
    ".invalid",
    ".example",
    ".onion",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum FsmpAddress {
    DomainAnchored {
        local: String,
        fqdn: String,
    },
    SelfCertifying {
        local: String,
        hint: Option<String>,
        key_id: String,
    },
}

impl FsmpAddress {
    pub fn parse(raw: &str) -> Result<Self, IdentityError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > 320 || trimmed.chars().any(|c| c.is_whitespace()) {
            return Err(IdentityError::InvalidAddress(
                "empty, oversized, or whitespace address".to_string(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        let (local, domain_part) = lower
            .split_once('@')
            .ok_or_else(|| IdentityError::InvalidAddress("missing '@'".to_string()))?;
        if domain_part.contains('@') {
            return Err(IdentityError::InvalidAddress("multiple '@'".to_string()));
        }
        validate_local(local)?;

        if let Some(prefix) = domain_part.strip_suffix(KEY_ALT_SUFFIX) {
            return parse_self_certifying(local, prefix);
        }
        if let Some(fqdn) = domain_part.strip_suffix(FSMP_ALT_SUFFIX) {
            validate_fqdn(fqdn)?;
            return Ok(Self::DomainAnchored {
                local: local.to_string(),
                fqdn: fqdn.to_string(),
            });
        }
        Err(IdentityError::InvalidAddress(
            "address must end in .fsmp.alt (RFC 9476)".to_string(),
        ))
    }

    pub fn canonical(&self) -> String {
        match self {
            Self::DomainAnchored { local, fqdn } => format!("{local}@{fqdn}{FSMP_ALT_SUFFIX}"),
            Self::SelfCertifying {
                local,
                hint: Some(h),
                key_id,
            } => format!("{local}@{h}.{key_id}{KEY_ALT_SUFFIX}"),
            Self::SelfCertifying {
                local,
                hint: None,
                key_id,
            } => format!("{local}@{key_id}{KEY_ALT_SUFFIX}"),
        }
    }

    pub fn fqdn(&self) -> Option<&str> {
        match self {
            Self::DomainAnchored { fqdn, .. } => Some(fqdn.as_str()),
            Self::SelfCertifying { .. } => None,
        }
    }

    pub fn local_part(&self) -> &str {
        match self {
            Self::DomainAnchored { local, .. } | Self::SelfCertifying { local, .. } => local,
        }
    }
}

/// Exact-match opaque lookup hash for Key Directory queries (zero plaintext email).
pub fn derive_subject_hash(address: &FsmpAddress) -> [u8; 32] {
    let canonical = address.canonical();
    fsmp_crypto::derive_key("FSMP-V1-LOOKUP-HASH", canonical.as_bytes())
}

fn validate_local(local: &str) -> Result<(), IdentityError> {
    if local.is_empty() || local.len() > 64 {
        return Err(IdentityError::InvalidAddress(
            "local part length must be 1..=64".to_string(),
        ));
    }
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err(IdentityError::InvalidAddress(
            "invalid dot placement in local part".to_string(),
        ));
    }
    if !local
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._+-".contains(&b))
    {
        return Err(IdentityError::InvalidAddress(
            "invalid character in local part".to_string(),
        ));
    }
    Ok(())
}

fn validate_label(label: &str) -> Result<(), IdentityError> {
    if label.is_empty() || label.len() > 63 {
        return Err(IdentityError::InvalidAddress(
            "dns label length must be 1..=63".to_string(),
        ));
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(IdentityError::InvalidAddress(
            "dns label cannot start or end with '-'".to_string(),
        ));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(IdentityError::InvalidAddress(
            "invalid character in dns label".to_string(),
        ));
    }
    Ok(())
}

fn validate_fqdn(fqdn: &str) -> Result<(), IdentityError> {
    if fqdn.is_empty() || fqdn.len() > 253 {
        return Err(IdentityError::InvalidAddress(
            "fqdn length must be 1..=253".to_string(),
        ));
    }
    let labels: Vec<&str> = fqdn.split('.').collect();
    if labels.len() < 2 {
        return Err(IdentityError::InvalidAddress(
            "legacy single-label open domains are forbidden; require real fqdn".to_string(),
        ));
    }
    for l in &labels {
        validate_label(l)?;
    }
    for suffix in RESERVED_DNS_SUFFIXES {
        if fqdn.ends_with(suffix) {
            return Err(IdentityError::InvalidAddress(format!(
                "reserved suffix {suffix} cannot be used inside .fsmp.alt"
            )));
        }
    }
    Ok(())
}

fn parse_self_certifying(local: &str, prefix: &str) -> Result<FsmpAddress, IdentityError> {
    let (hint, key_id) = match prefix.split_once('.') {
        Some((h, kid)) => {
            if kid.contains('.') {
                return Err(IdentityError::InvalidAddress(
                    "self-certifying domain supports at most one hint label".to_string(),
                ));
            }
            if h.len() > 32 {
                return Err(IdentityError::InvalidAddress(
                    "hint label exceeds 32 chars".to_string(),
                ));
            }
            validate_label(h)?;
            (Some(h.to_string()), kid)
        }
        None => (None, prefix),
    };
    if key_id.len() != 26 {
        return Err(IdentityError::InvalidAddress(
            "self-certifying key_id must be 26 lowercase base32 chars (128 bits)".to_string(),
        ));
    }
    if !key_id
        .bytes()
        .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    {
        return Err(IdentityError::InvalidAddress(
            "self-certifying key_id must be RFC 4648 base32 (a-z2-7)".to_string(),
        ));
    }
    Ok(FsmpAddress::SelfCertifying {
        local: local.to_string(),
        hint,
        key_id: key_id.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_and_rejects_legacy_or_smtp() {
        let a = FsmpAddress::parse("Alice@Acme.Com.fsmp.alt").unwrap();
        assert_eq!(a.canonical(), "alice@acme.com.fsmp.alt");

        let kid = "abcdefghijklmnopqrstuvwxyz";
        let s = FsmpAddress::parse(&format!("bob@alba.{kid}.key.fsmp.alt")).unwrap();
        assert_eq!(s.fqdn(), None);

        assert!(FsmpAddress::parse("alice@acme.com").is_err());
        assert!(FsmpAddress::parse("alice@acme.com.fsmp").is_err());
        assert!(FsmpAddress::parse("alice@alba-mja2.fsmp.alt").is_err());
        assert!(FsmpAddress::parse("alice@foo.internal.fsmp.alt").is_err());
    }
}
