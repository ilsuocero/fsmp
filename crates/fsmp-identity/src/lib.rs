use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::sync::OnceLock;
use thiserror::Error;

const RESERVED_SKELETONS_RAW: &str = include_str!("reserved_skeletons.txt");
const BASE32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

fn reserved_skeleton_set() -> &'static HashSet<&'static str> {
    static SET: OnceLock<HashSet<&'static str>> = OnceLock::new();
    SET.get_or_init(|| {
        RESERVED_SKELETONS_RAW
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect()
    })
}

pub fn reserved_skeletons_count() -> usize {
    reserved_skeleton_set().len()
}

pub fn reserved_skeletons_blake3_hex() -> String {
    let mut items: Vec<&str> = reserved_skeleton_set().iter().copied().collect();
    items.sort_unstable();
    let joined = items.join("\n");
    hex::encode(blake3::hash(joined.as_bytes()).as_bytes())
}

pub fn is_reserved_domain_skeleton(skeleton: &str) -> bool {
    reserved_skeleton_set().contains(skeleton)
}

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid FSMP address or domain: {0}")]
    InvalidAddress(String),
    #[error("reserved brand or system domain skeleton: {0}")]
    ReservedDomain(String),
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid PoW difficulty")]
    InsufficientPow,
    #[error("invalid signature")]
    InvalidSignature,
    #[error("invalid Merkle inclusion proof")]
    InvalidMerkleProof,
    #[error("invalid enterprise policy: {0}")]
    InvalidPolicy(String),
    #[error("invalid key transparency proof: {0}")]
    InvalidKtProof(String),
}

pub fn label_skeleton(s: &str) -> String {
    let filtered: String = s
        .trim()
        .to_ascii_lowercase()
        .bytes()
        .filter(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        .map(char::from)
        .collect();
    filtered
        .replace("vv", "w")
        .replace("rn", "m")
        .replace('0', "o")
        .replace(['1', 'i'], "l")
}

fn is_valid_local_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && !label_skeleton(s).is_empty()
}

fn is_valid_sovereign_base(s: &str) -> bool {
    (4..=24).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && s.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric())
        && !s.contains("--")
        && !label_skeleton(s).is_empty()
}

fn is_valid_dom_tag4(s: &str) -> bool {
    s.len() == 4 && s.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

fn is_valid_dns_label(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes().last().is_some_and(|b| b.is_ascii_alphanumeric())
}

fn is_valid_dns_tld(s: &str) -> bool {
    if let Some(rest) = s.strip_prefix("xn--") {
        !rest.is_empty()
            && s.len() <= 24
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && rest
                .bytes()
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric())
    } else {
        (2..=24).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase()) && s != "fsmp"
    }
}

pub fn derive_domain_tag4(domain_ed25519_pk: &[u8; 32]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-DOM-TAG-v1");
    h.update(domain_ed25519_pk);
    let b = *h.finalize().as_bytes();
    let idx0 = ((b[0] >> 3) & 0x1f) as usize;
    let idx1 = (((b[0] & 0x07) << 2) | ((b[1] >> 6) & 0x03)) as usize;
    let idx2 = ((b[1] >> 1) & 0x1f) as usize;
    let idx3 = (((b[1] & 0x01) << 4) | ((b[2] >> 4) & 0x0f)) as usize;
    String::from_utf8(vec![
        BASE32_ALPHABET[idx0],
        BASE32_ALPHABET[idx1],
        BASE32_ALPHABET[idx2],
        BASE32_ALPHABET[idx3],
    ])
    .expect("base32 alphabet is ASCII")
}

pub fn derive_sovereign_domain(
    base: &str,
    domain_ed25519_pk: &[u8; 32],
) -> Result<String, IdentityError> {
    let clean_base = base.trim().to_ascii_lowercase();
    if !is_valid_sovereign_base(&clean_base) {
        return Err(IdentityError::InvalidAddress(base.to_string()));
    }
    let skel = label_skeleton(&clean_base);
    if is_reserved_domain_skeleton(&skel) {
        return Err(IdentityError::ReservedDomain(clean_base));
    }
    let tag4 = derive_domain_tag4(domain_ed25519_pk);
    Ok(format!("{clean_base}-{tag4}"))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FsmpDomain {
    Sovereign { base: String, tag4: String },
    DnsAnchored { fqdn: String },
}

impl FsmpDomain {
    pub fn parse(raw: &str) -> Result<Self, IdentityError> {
        let mut clean = raw.trim().to_ascii_lowercase();
        if let Some(stripped) = clean.strip_suffix(".fsmp") {
            clean = stripped.to_string();
        }
        if clean.is_empty() || clean.len() > 180 {
            return Err(IdentityError::InvalidAddress(raw.to_string()));
        }
        if clean.contains('.') {
            let parts: Vec<&str> = clean.split('.').collect();
            if parts.len() < 2
                || parts.iter().any(|p| !is_valid_dns_label(p))
                || !parts.last().is_some_and(|tld| is_valid_dns_tld(tld))
            {
                return Err(IdentityError::InvalidAddress(raw.to_string()));
            }
            return Ok(Self::DnsAnchored { fqdn: clean });
        }

        let (base, tag4) = clean
            .rsplit_once('-')
            .ok_or_else(|| IdentityError::InvalidAddress(raw.to_string()))?;
        if !is_valid_sovereign_base(base) || !is_valid_dom_tag4(tag4) {
            return Err(IdentityError::InvalidAddress(raw.to_string()));
        }
        let skel = label_skeleton(base);
        if is_reserved_domain_skeleton(&skel) {
            return Err(IdentityError::ReservedDomain(base.to_string()));
        }
        Ok(Self::Sovereign {
            base: base.to_string(),
            tag4: tag4.to_string(),
        })
    }

    pub fn as_str(&self) -> String {
        match self {
            Self::Sovereign { base, tag4 } => format!("{base}-{tag4}"),
            Self::DnsAnchored { fqdn } => fqdn.clone(),
        }
    }

    pub fn is_sovereign(&self) -> bool {
        matches!(self, Self::Sovereign { .. })
    }

    pub fn is_dns_anchored(&self) -> bool {
        matches!(self, Self::DnsAnchored { .. })
    }
}

impl fmt::Display for FsmpDomain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FsmpAddress {
    pub local: String,
    pub domain: FsmpDomain,
}

impl FsmpAddress {
    pub fn parse(raw: &str) -> Result<Self, IdentityError> {
        let trimmed = raw
            .trim()
            .trim_matches(|c| c == '<' || c == '>')
            .to_ascii_lowercase();
        if trimmed.is_empty() || trimmed.len() > 254 {
            return Err(IdentityError::InvalidAddress(raw.to_string()));
        }
        let (local, dom_with_suffix) = trimmed
            .split_once('@')
            .ok_or_else(|| IdentityError::InvalidAddress(raw.to_string()))?;
        if dom_with_suffix.contains('@') || !is_valid_local_label(local) {
            return Err(IdentityError::InvalidAddress(raw.to_string()));
        }
        let dom_raw = dom_with_suffix
            .strip_suffix(".fsmp")
            .ok_or_else(|| IdentityError::InvalidAddress(raw.to_string()))?;
        let domain = FsmpDomain::parse(dom_raw)?;
        Ok(Self {
            local: local.to_string(),
            domain,
        })
    }

    pub fn canonical(&self) -> String {
        format!("{}@{}.fsmp", self.local, self.domain.as_str())
    }

    pub fn domain_str(&self) -> String {
        self.domain.as_str()
    }

    pub fn sender_class_label(&self) -> &'static str {
        if self.domain.is_dns_anchored() {
            "org-dns-verified"
        } else {
            "personal-open"
        }
    }

    pub fn address_hash(&self) -> [u8; 32] {
        *blake3::hash(self.canonical().as_bytes()).as_bytes()
    }

    pub fn prefix_bucket_hex(&self) -> String {
        let h = self.address_hash();
        hex::encode(&h[..2])
    }

    /// Universal RFC 5322 `.fsmp` address requires zero translation on the local loopback bridge.
    pub fn to_bridge_email(&self) -> String {
        self.canonical()
    }
}

impl fmt::Display for FsmpAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

pub fn derive_mailbox_tag(ed25519_pk: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"FSMP-MBOX-TAG-v1");
    hasher.update(ed25519_pk);
    *hasher.finalize().as_bytes()
}

pub fn confusable_address_skeleton(addr: &FsmpAddress) -> String {
    format!(
        "{}@{}.fsmp",
        label_skeleton(&addr.local),
        addr.domain.as_str()
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteTarget {
    Native(FsmpAddress),
    LegacySmtpBridge(String),
}

pub fn parse_bridge_recipient(input: &str) -> Result<RouteTarget, IdentityError> {
    let trimmed = input
        .trim()
        .trim_matches(|c| c == '<' || c == '>')
        .to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed.len() > 254
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(IdentityError::InvalidAddress(input.to_string()));
    }
    let (local, domain) = trimmed
        .split_once('@')
        .ok_or_else(|| IdentityError::InvalidAddress(input.to_string()))?;
    if local.is_empty() || domain.contains('@') {
        return Err(IdentityError::InvalidAddress(input.to_string()));
    }
    if domain.ends_with(".fsmp") || domain == "fsmp" {
        return Ok(RouteTarget::Native(FsmpAddress::parse(&trimmed)?));
    }
    if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
        return Err(IdentityError::InvalidAddress(input.to_string()));
    }
    Ok(RouteTarget::LegacySmtpBridge(trimmed))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DomainMode {
    Open,
    Org,
}

impl DomainMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Org => "org",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnterprisePolicy {
    ModelAPureZk,
    ModelBThresholdEscrow {
        threshold: u8,
        total: u8,
        escrow_x25519_pk_hex: String,
        escrow_mlkem768_pk_hex: String,
    },
}

impl EnterprisePolicy {
    pub fn to_policy_tag(&self) -> String {
        match self {
            Self::ModelAPureZk => "model-a".to_string(),
            Self::ModelBThresholdEscrow {
                threshold,
                total,
                escrow_x25519_pk_hex,
                escrow_mlkem768_pk_hex,
            } => format!(
                "model-b:{threshold}-of-{total}:{escrow_x25519_pk_hex}:{escrow_mlkem768_pk_hex}"
            ),
        }
    }

    pub fn from_policy_tag(tag: &str) -> Result<Self, IdentityError> {
        if tag == "model-a" {
            return Ok(Self::ModelAPureZk);
        }
        if let Some(rest) = tag.strip_prefix("model-b:") {
            let parts: Vec<&str> = rest.split(':').collect();
            if parts.len() != 3 {
                return Err(IdentityError::InvalidPolicy(tag.to_string()));
            }
            let (t_str, n_str) = parts[0]
                .split_once("-of-")
                .ok_or_else(|| IdentityError::InvalidPolicy(tag.to_string()))?;
            let threshold: u8 = t_str
                .parse()
                .map_err(|_| IdentityError::InvalidPolicy(tag.to_string()))?;
            let total: u8 = n_str
                .parse()
                .map_err(|_| IdentityError::InvalidPolicy(tag.to_string()))?;
            if threshold == 0 || threshold > total {
                return Err(IdentityError::InvalidPolicy(tag.to_string()));
            }
            let x_bytes =
                hex::decode(parts[1]).map_err(|e| IdentityError::InvalidPolicy(e.to_string()))?;
            let ml_bytes =
                hex::decode(parts[2]).map_err(|e| IdentityError::InvalidPolicy(e.to_string()))?;
            if x_bytes.len() != 32 || ml_bytes.len() != 1184 {
                return Err(IdentityError::InvalidPolicy(
                    "invalid escrow public key lengths".to_string(),
                ));
            }
            return Ok(Self::ModelBThresholdEscrow {
                threshold,
                total,
                escrow_x25519_pk_hex: parts[1].to_lowercase(),
                escrow_mlkem768_pk_hex: parts[2].to_lowercase(),
            });
        }
        Err(IdentityError::InvalidPolicy(tag.to_string()))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainRootClaim {
    pub domain: String,
    pub domain_pk_hex: String,
    pub mode: DomainMode,
    pub default_policy_tag: String,
    pub origin_relay_pk_hex: String,
    pub epoch: u64,
    pub created_at_ms: u64,
    pub pow_nonce: u64,
    pub sig_hex: String,
}

impl DomainRootClaim {
    pub fn canonical_string(&self) -> Result<String, IdentityError> {
        let dom = FsmpDomain::parse(&self.domain)?;
        Ok(format!(
            "FSMP-DOMAIN-ROOT-v2|{}|{}|{}|{}|{}|{}|{}|{}",
            dom.as_str(),
            self.domain_pk_hex.trim().to_ascii_lowercase(),
            self.mode.as_str(),
            self.default_policy_tag,
            self.origin_relay_pk_hex.trim().to_ascii_lowercase(),
            self.epoch,
            self.created_at_ms,
            self.pow_nonce
        ))
    }

    pub fn claim_hash(&self) -> Result<[u8; 32], IdentityError> {
        let canon = self.canonical_string()?;
        Ok(*blake3::hash(canon.as_bytes()).as_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mine_and_sign(
        domain: &str,
        signing_key: &SigningKey,
        mode: DomainMode,
        default_policy_tag: &str,
        origin_relay_pk_hex: &str,
        epoch: u64,
        created_at_ms: u64,
        difficulty_bits: u32,
    ) -> Result<Self, IdentityError> {
        if epoch < 1 {
            return Err(IdentityError::InvalidPolicy(
                "epoch must be >= 1".to_string(),
            ));
        }
        if mode == DomainMode::Open && default_policy_tag != "model-a" {
            return Err(IdentityError::InvalidPolicy(
                "open domains MUST enforce model-a".to_string(),
            ));
        }
        EnterprisePolicy::from_policy_tag(default_policy_tag)?;
        let dom = FsmpDomain::parse(domain)?;
        match (&dom, mode) {
            (FsmpDomain::Sovereign { .. }, DomainMode::Org) => {
                return Err(IdentityError::InvalidPolicy(
                    "sovereign <base>-<tag4>.fsmp domains are strictly open community domains (organizations must use a DNS-verified <fqdn>.fsmp domain)".to_string(),
                ));
            }
            (FsmpDomain::DnsAnchored { .. }, DomainMode::Open) => {
                return Err(IdentityError::InvalidPolicy(
                    "DNS-anchored <fqdn>.fsmp domains are strictly reserved for verified organizational mode (mode=org)".to_string(),
                ));
            }
            _ => {}
        }
        let pk_bytes = signing_key.verifying_key().to_bytes();
        if let FsmpDomain::Sovereign { ref tag4, .. } = dom {
            if *tag4 != derive_domain_tag4(&pk_bytes) {
                return Err(IdentityError::InvalidAddress(format!(
                    "domain tag4 `{tag4}` does not match domain public key"
                )));
            }
        }
        let origin_bytes = hex::decode(origin_relay_pk_hex.trim())
            .map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        if origin_bytes.len() != 32 || origin_bytes.iter().all(|&b| b == 0) {
            return Err(IdentityError::InvalidSignature);
        }

        let mut claim = Self {
            domain: dom.as_str(),
            domain_pk_hex: hex::encode(pk_bytes),
            mode,
            default_policy_tag: default_policy_tag.to_string(),
            origin_relay_pk_hex: hex::encode(origin_bytes),
            epoch,
            created_at_ms,
            pow_nonce: 0,
            sig_hex: String::new(),
        };

        let prefix = format!(
            "FSMP-DOMAIN-ROOT-v2|{}|{}|{}|{}|{}|{}|{}|",
            claim.domain,
            claim.domain_pk_hex,
            claim.mode.as_str(),
            claim.default_policy_tag,
            claim.origin_relay_pk_hex,
            claim.epoch,
            claim.created_at_ms
        );

        let mut nonce = 0u64;
        loop {
            let mut hasher = blake3::Hasher::new();
            hasher.update(prefix.as_bytes());
            hasher.update(nonce.to_string().as_bytes());
            let hash = hasher.finalize();
            if has_leading_zero_bits(hash.as_bytes(), difficulty_bits) {
                claim.pow_nonce = nonce;
                let sig: Signature = signing_key.sign(hash.as_bytes());
                claim.sig_hex = hex::encode(sig.to_bytes());
                return Ok(claim);
            }
            nonce = nonce.wrapping_add(1);
        }
    }

    pub fn verify(&self, required_pow_bits: u32) -> Result<[u8; 32], IdentityError> {
        if self.epoch < 1 {
            return Err(IdentityError::InvalidPolicy(
                "epoch must be >= 1".to_string(),
            ));
        }
        if self.mode == DomainMode::Open && self.default_policy_tag != "model-a" {
            return Err(IdentityError::InvalidPolicy(
                "open domains MUST enforce model-a".to_string(),
            ));
        }
        EnterprisePolicy::from_policy_tag(&self.default_policy_tag)?;
        let dom = FsmpDomain::parse(&self.domain)?;
        match (&dom, self.mode) {
            (FsmpDomain::Sovereign { .. }, DomainMode::Org) => {
                return Err(IdentityError::InvalidPolicy(
                    "sovereign <base>-<tag4>.fsmp domains are strictly open community domains (organizations must use a DNS-verified <fqdn>.fsmp domain)".to_string(),
                ));
            }
            (FsmpDomain::DnsAnchored { .. }, DomainMode::Open) => {
                return Err(IdentityError::InvalidPolicy(
                    "DNS-anchored <fqdn>.fsmp domains are strictly reserved for verified organizational mode (mode=org)".to_string(),
                ));
            }
            _ => {}
        }
        let origin_bytes = hex::decode(self.origin_relay_pk_hex.trim())
            .map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        if origin_bytes.len() != 32 || origin_bytes.iter().all(|&b| b == 0) {
            return Err(IdentityError::InvalidSignature);
        }
        let pk_bytes = hex::decode(self.domain_pk_hex.trim())
            .map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| IdentityError::InvalidSignature)?;
        if let FsmpDomain::Sovereign { ref tag4, .. } = dom {
            if *tag4 != derive_domain_tag4(&pk_arr) {
                return Err(IdentityError::InvalidAddress(format!(
                    "domain tag4 `{tag4}` does not match domain public key"
                )));
            }
        }
        let hash = self.claim_hash()?;
        if !has_leading_zero_bits(&hash, required_pow_bits) {
            return Err(IdentityError::InsufficientPow);
        }
        verify_ed25519_hex(&hash, &self.domain_pk_hex, &self.sig_hex)?;
        Ok(hash)
    }
}

pub fn compute_domain_commit(salt32: &[u8; 32], domain: &str, domain_pk_hex: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-DOM-COMMIT-v1|");
    h.update(&hex::encode(salt32).into_bytes());
    h.update(b"|");
    h.update(domain.trim().to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(domain_pk_hex.trim().to_ascii_lowercase().as_bytes());
    *h.finalize().as_bytes()
}

pub fn compute_domain_dns_digest(
    fqdn: &str,
    domain_pk_hex: &str,
    mode: DomainMode,
) -> Result<[u8; 32], IdentityError> {
    let dom = FsmpDomain::parse(fqdn)?;
    if !dom.is_dns_anchored() {
        return Err(IdentityError::InvalidAddress(fqdn.to_string()));
    }
    let canon = format!(
        "FSMP-DOM-DNS-v2|{}|{}|{}",
        dom.as_str(),
        domain_pk_hex.trim().to_ascii_lowercase(),
        mode.as_str()
    );
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

pub fn sign_domain_dns_proof(
    domain_sk: &SigningKey,
    fqdn: &str,
    mode: DomainMode,
) -> Result<String, IdentityError> {
    let pk_hex = hex::encode(domain_sk.verifying_key().to_bytes());
    let digest = compute_domain_dns_digest(fqdn, &pk_hex, mode)?;
    let sig: Signature = domain_sk.sign(&digest);
    Ok(hex::encode(sig.to_bytes()))
}

pub fn verify_domain_dns_proof(
    fqdn: &str,
    domain_pk_hex: &str,
    mode: DomainMode,
    sig_hex: &str,
) -> Result<(), IdentityError> {
    let digest = compute_domain_dns_digest(fqdn, domain_pk_hex, mode)?;
    verify_ed25519_hex(&digest, domain_pk_hex, sig_hex)
}

pub fn compute_cds_bind_digest(address: &FsmpAddress, user_ed25519_pk_hex: &str) -> [u8; 32] {
    let canon = format!(
        "FSMP-CDS-BIND-v1|{}|{}|1",
        address.canonical(),
        user_ed25519_pk_hex.trim().to_ascii_lowercase()
    );
    *blake3::hash(canon.as_bytes()).as_bytes()
}

pub fn sign_cds_genesis_bind(
    domain_sk: &SigningKey,
    address: &FsmpAddress,
    user_ed25519_pk_hex: &str,
) -> String {
    let digest = compute_cds_bind_digest(address, user_ed25519_pk_hex);
    let sig: Signature = domain_sk.sign(&digest);
    hex::encode(sig.to_bytes())
}

pub fn verify_cds_genesis_bind(
    address: &FsmpAddress,
    user_ed25519_pk_hex: &str,
    domain_pk_hex: &str,
    cds_bind_sig_hex: &str,
) -> Result<(), IdentityError> {
    let digest = compute_cds_bind_digest(address, user_ed25519_pk_hex);
    verify_ed25519_hex(&digest, domain_pk_hex, cds_bind_sig_hex)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrgCertMeta {
    pub version: u8,
    pub max_epoch: Option<u64>,
    pub expires_at_ms: Option<u64>,
}

pub fn compute_org_cert_v2_digest(
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    domain_pk_hex: &str,
    policy_tag: &str,
    max_epoch: u64,
    expires_at_ms: u64,
) -> Result<[u8; 32], IdentityError> {
    if max_epoch < 1 {
        return Err(IdentityError::InvalidAddress(address.canonical()));
    }
    let canon = format!(
        "FSMP-ORG-CERT-v2|{}|{}|{}|{}|{}|{}",
        address.canonical(),
        mailbox_ed25519_pk_hex.trim().to_ascii_lowercase(),
        domain_pk_hex.trim().to_ascii_lowercase(),
        policy_tag,
        max_epoch,
        expires_at_ms
    );
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

pub fn sign_org_delegation_cert_v2(
    domain_sk: &SigningKey,
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    policy_tag: &str,
    max_epoch: u64,
    expires_at_ms: u64,
) -> Result<(String, String), IdentityError> {
    let domain_pk_hex = hex::encode(domain_sk.verifying_key().to_bytes());
    let digest = compute_org_cert_v2_digest(
        address,
        mailbox_ed25519_pk_hex,
        &domain_pk_hex,
        policy_tag,
        max_epoch,
        expires_at_ms,
    )?;
    let sig: Signature = domain_sk.sign(&digest);
    Ok((
        domain_pk_hex,
        format!(
            "cert2:{max_epoch}:{expires_at_ms}:{}",
            hex::encode(sig.to_bytes())
        ),
    ))
}

pub fn compute_org_invite_v2_digest(
    address: &FsmpAddress,
    invite_pk_hex: &str,
    domain_pk_hex: &str,
    policy_tag: &str,
    max_epoch: u64,
    expires_at_ms: u64,
) -> Result<[u8; 32], IdentityError> {
    if max_epoch < 1 {
        return Err(IdentityError::InvalidAddress(address.canonical()));
    }
    let canon = format!(
        "FSMP-ORG-INVITE-v2|{}|{}|{}|{}|{}|{}",
        address.canonical(),
        invite_pk_hex.trim().to_ascii_lowercase(),
        domain_pk_hex.trim().to_ascii_lowercase(),
        policy_tag,
        max_epoch,
        expires_at_ms
    );
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

pub fn compute_invite_bind_v2_digest(
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    invite_pk_hex: &str,
    max_epoch: u64,
    expires_at_ms: u64,
) -> Result<[u8; 32], IdentityError> {
    if max_epoch < 1 {
        return Err(IdentityError::InvalidAddress(address.canonical()));
    }
    let canon = format!(
        "FSMP-INVITE-BIND-v2|{}|{}|{}|{}|{}",
        address.canonical(),
        mailbox_ed25519_pk_hex.trim().to_ascii_lowercase(),
        invite_pk_hex.trim().to_ascii_lowercase(),
        max_epoch,
        expires_at_ms
    );
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

pub fn issue_org_invite_grant_v2(
    domain_sk: &SigningKey,
    address: &FsmpAddress,
    invite_pk_hex: &str,
    policy_tag: &str,
    max_epoch: u64,
    expires_at_ms: u64,
) -> Result<(String, String), IdentityError> {
    let domain_pk_hex = hex::encode(domain_sk.verifying_key().to_bytes());
    let digest = compute_org_invite_v2_digest(
        address,
        invite_pk_hex,
        &domain_pk_hex,
        policy_tag,
        max_epoch,
        expires_at_ms,
    )?;
    let sig: Signature = domain_sk.sign(&digest);
    Ok((domain_pk_hex, hex::encode(sig.to_bytes())))
}

pub fn bind_org_invite_voucher_v2(
    invite_sk: &SigningKey,
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    max_epoch: u64,
    expires_at_ms: u64,
    grant_sig_hex: &str,
) -> Result<String, IdentityError> {
    let invite_pk_hex = hex::encode(invite_sk.verifying_key().to_bytes());
    let digest = compute_invite_bind_v2_digest(
        address,
        mailbox_ed25519_pk_hex,
        &invite_pk_hex,
        max_epoch,
        expires_at_ms,
    )?;
    let bind_sig: Signature = invite_sk.sign(&digest);
    Ok(format!(
        "invite2:{invite_pk_hex}:{max_epoch}:{expires_at_ms}:{}:{}",
        grant_sig_hex.trim().to_ascii_lowercase(),
        hex::encode(bind_sig.to_bytes())
    ))
}

fn verify_ed25519_hex(digest: &[u8; 32], pk_hex: &str, sig_hex: &str) -> Result<(), IdentityError> {
    let pk_bytes =
        hex::decode(pk_hex.trim()).map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
    let sig_bytes =
        hex::decode(sig_hex.trim()).map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| IdentityError::InvalidSignature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| IdentityError::InvalidSignature)?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| IdentityError::InvalidSignature)?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(digest, &sig)
        .map_err(|_| IdentityError::InvalidSignature)
}

pub fn verify_org_delegation_cert_meta(
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    domain_pk_hex: &str,
    policy_tag: &str,
    org_cert_sig_hex: &str,
) -> Result<OrgCertMeta, IdentityError> {
    let clean_sig = org_cert_sig_hex.trim();
    if let Some(rest) = clean_sig.strip_prefix("cert2:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 3 {
            return Err(IdentityError::InvalidSignature);
        }
        let max_epoch: u64 = parts[0]
            .parse()
            .map_err(|_| IdentityError::InvalidSignature)?;
        let expires_at_ms: u64 = parts[1]
            .parse()
            .map_err(|_| IdentityError::InvalidSignature)?;
        if max_epoch < 1 {
            return Err(IdentityError::InvalidSignature);
        }
        let sig_hex = parts[2];
        let digest = compute_org_cert_v2_digest(
            address,
            mailbox_ed25519_pk_hex,
            domain_pk_hex,
            policy_tag,
            max_epoch,
            expires_at_ms,
        )?;
        verify_ed25519_hex(&digest, domain_pk_hex, sig_hex)?;
        return Ok(OrgCertMeta {
            version: 2,
            max_epoch: Some(max_epoch),
            expires_at_ms: if expires_at_ms > 0 {
                Some(expires_at_ms)
            } else {
                None
            },
        });
    }

    if let Some(rest) = clean_sig.strip_prefix("invite2:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 5 {
            return Err(IdentityError::InvalidSignature);
        }
        let invite_pk_hex = parts[0];
        let max_epoch: u64 = parts[1]
            .parse()
            .map_err(|_| IdentityError::InvalidSignature)?;
        let expires_at_ms: u64 = parts[2]
            .parse()
            .map_err(|_| IdentityError::InvalidSignature)?;
        if max_epoch < 1 || expires_at_ms == 0 {
            return Err(IdentityError::InvalidSignature);
        }
        let grant_sig_hex = parts[3];
        let bind_sig_hex = parts[4];

        let grant_digest = compute_org_invite_v2_digest(
            address,
            invite_pk_hex,
            domain_pk_hex,
            policy_tag,
            max_epoch,
            expires_at_ms,
        )?;
        verify_ed25519_hex(&grant_digest, domain_pk_hex, grant_sig_hex)?;

        let bind_digest = compute_invite_bind_v2_digest(
            address,
            mailbox_ed25519_pk_hex,
            invite_pk_hex,
            max_epoch,
            expires_at_ms,
        )?;
        verify_ed25519_hex(&bind_digest, invite_pk_hex, bind_sig_hex)?;
        return Ok(OrgCertMeta {
            version: 2,
            max_epoch: Some(max_epoch),
            expires_at_ms: Some(expires_at_ms),
        });
    }

    Err(IdentityError::InvalidSignature)
}

pub fn verify_org_delegation_cert(
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    domain_pk_hex: &str,
    policy_tag: &str,
    org_cert_sig_hex: &str,
) -> Result<(), IdentityError> {
    verify_org_delegation_cert_meta(
        address,
        mailbox_ed25519_pk_hex,
        domain_pk_hex,
        policy_tag,
        org_cert_sig_hex,
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainMailboxRevocation {
    pub address: String,
    pub domain_pk_hex: String,
    pub min_valid_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_ed25519_pk_hex: Option<String>,
    pub timestamp_ms: u64,
    pub sig_hex: String,
}

pub type OrgMailboxRevocation = DomainMailboxRevocation;

impl DomainMailboxRevocation {
    pub fn canonical_digest(
        address: &str,
        domain_pk_hex: &str,
        min_valid_epoch: u64,
        revoked_ed25519_pk_hex: Option<&str>,
        timestamp_ms: u64,
    ) -> Result<[u8; 32], IdentityError> {
        let addr = FsmpAddress::parse(address)?;
        if min_valid_epoch < 2 {
            return Err(IdentityError::InvalidAddress(address.to_string()));
        }
        let revoked_norm = revoked_ed25519_pk_hex
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "*".to_string());
        let canon = format!(
            "FSMP-ORG-REVOKE-v1|{}|{}|{}|{}|{}",
            addr.canonical(),
            domain_pk_hex.trim().to_ascii_lowercase(),
            min_valid_epoch,
            revoked_norm,
            timestamp_ms
        );
        Ok(*blake3::hash(canon.as_bytes()).as_bytes())
    }

    pub fn sign(
        domain_sk: &SigningKey,
        address: &FsmpAddress,
        min_valid_epoch: u64,
        revoked_ed25519_pk_hex: Option<&str>,
        timestamp_ms: u64,
    ) -> Result<Self, IdentityError> {
        let domain_pk_hex = hex::encode(domain_sk.verifying_key().to_bytes());
        let revoked_norm = revoked_ed25519_pk_hex
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "*");
        let digest = Self::canonical_digest(
            &address.canonical(),
            &domain_pk_hex,
            min_valid_epoch,
            revoked_norm.as_deref(),
            timestamp_ms,
        )?;
        let sig: Signature = domain_sk.sign(&digest);
        Ok(Self {
            address: address.canonical(),
            domain_pk_hex,
            min_valid_epoch,
            revoked_ed25519_pk_hex: revoked_norm,
            timestamp_ms,
            sig_hex: hex::encode(sig.to_bytes()),
        })
    }

    pub fn verify(&self) -> Result<(), IdentityError> {
        let digest = Self::canonical_digest(
            &self.address,
            &self.domain_pk_hex,
            self.min_valid_epoch,
            self.revoked_ed25519_pk_hex.as_deref(),
            self.timestamp_ms,
        )?;
        verify_ed25519_hex(&digest, &self.domain_pk_hex, &self.sig_hex)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailboxClaim {
    pub address: String,
    pub ed25519_pk_hex: String,
    pub x25519_pk_hex: String,
    pub mlkem768_pk_hex: String,
    pub mailbox_tag_hex: String,
    pub policy_tag: String,
    pub epoch: u64,
    #[serde(default)]
    pub prev_pk_hex: String,
    pub pow_nonce: u64,
    pub sig_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_pk_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cds_bind_sig_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_sig_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_cert_sig_hex: Option<String>,
}

impl MailboxClaim {
    pub fn canonical_string(&self) -> Result<String, IdentityError> {
        let addr = FsmpAddress::parse(&self.address)?.canonical();
        Ok(format!(
            "FSMP-MAILBOX-CLAIM-v2|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            addr,
            self.ed25519_pk_hex.trim().to_ascii_lowercase(),
            self.x25519_pk_hex.trim().to_ascii_lowercase(),
            self.mlkem768_pk_hex.trim().to_ascii_lowercase(),
            self.mailbox_tag_hex.trim().to_ascii_lowercase(),
            self.policy_tag,
            self.epoch,
            self.prev_pk_hex.trim().to_ascii_lowercase(),
            self.pow_nonce
        ))
    }

    pub fn claim_hash(&self) -> Result<[u8; 32], IdentityError> {
        let canon = self.canonical_string()?;
        Ok(*blake3::hash(canon.as_bytes()).as_bytes())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn mine_and_sign(
        address: &FsmpAddress,
        signing_key: &SigningKey,
        x25519_pk: &[u8; 32],
        mlkem768_pk: &[u8],
        mailbox_tag: &[u8; 32],
        policy: &EnterprisePolicy,
        epoch: u64,
        prev_pk_hex: Option<&str>,
        difficulty_bits: u32,
    ) -> Result<Self, IdentityError> {
        if epoch < 1 {
            return Err(IdentityError::InvalidPolicy(
                "epoch must be >= 1".to_string(),
            ));
        }
        let prev_norm = prev_pk_hex
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let mut claim = Self {
            address: address.canonical(),
            ed25519_pk_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            x25519_pk_hex: hex::encode(x25519_pk),
            mlkem768_pk_hex: hex::encode(mlkem768_pk),
            mailbox_tag_hex: hex::encode(mailbox_tag),
            policy_tag: policy.to_policy_tag(),
            epoch,
            prev_pk_hex: prev_norm,
            pow_nonce: 0,
            sig_hex: String::new(),
            domain_pk_hex: None,
            cds_bind_sig_hex: None,
            prev_sig_hex: None,
            org_cert_sig_hex: None,
        };

        let prefix = format!(
            "FSMP-MAILBOX-CLAIM-v2|{}|{}|{}|{}|{}|{}|{}|{}|",
            claim.address,
            claim.ed25519_pk_hex,
            claim.x25519_pk_hex,
            claim.mlkem768_pk_hex,
            claim.mailbox_tag_hex,
            claim.policy_tag,
            claim.epoch,
            claim.prev_pk_hex
        );

        let mut nonce = 0u64;
        loop {
            let mut hasher = blake3::Hasher::new();
            hasher.update(prefix.as_bytes());
            hasher.update(nonce.to_string().as_bytes());
            let hash = hasher.finalize();
            if has_leading_zero_bits(hash.as_bytes(), difficulty_bits) {
                claim.pow_nonce = nonce;
                let sig: Signature = signing_key.sign(hash.as_bytes());
                claim.sig_hex = hex::encode(sig.to_bytes());
                return Ok(claim);
            }
            nonce = nonce.wrapping_add(1);
        }
    }

    pub fn with_cds_bind(mut self, domain_pk_hex: String, cds_bind_sig_hex: String) -> Self {
        self.domain_pk_hex = Some(domain_pk_hex.trim().to_ascii_lowercase());
        self.cds_bind_sig_hex = Some(cds_bind_sig_hex.trim().to_ascii_lowercase());
        self
    }

    pub fn with_prev_rotation_sig(mut self, prev_sk: &SigningKey) -> Result<Self, IdentityError> {
        let prev_pk_hex = hex::encode(prev_sk.verifying_key().to_bytes());
        if self.prev_pk_hex.to_ascii_lowercase() != prev_pk_hex {
            return Err(IdentityError::InvalidSignature);
        }
        let hash = self.claim_hash()?;
        let sig: Signature = prev_sk.sign(&hash);
        self.prev_sig_hex = Some(hex::encode(sig.to_bytes()));
        Ok(self)
    }

    pub fn with_org_cert(mut self, domain_pk_hex: String, org_cert_sig_hex: String) -> Self {
        self.domain_pk_hex = Some(domain_pk_hex.trim().to_ascii_lowercase());
        self.org_cert_sig_hex = Some(org_cert_sig_hex.trim().to_ascii_lowercase());
        self
    }

    pub fn verify_self(&self, required_pow_bits: u32) -> Result<[u8; 32], IdentityError> {
        if self.epoch < 1 {
            return Err(IdentityError::InvalidPolicy(
                "epoch must be >= 1".to_string(),
            ));
        }
        FsmpAddress::parse(&self.address)?;
        EnterprisePolicy::from_policy_tag(&self.policy_tag)?;
        let hash = self.claim_hash()?;
        if !has_leading_zero_bits(&hash, required_pow_bits) {
            return Err(IdentityError::InsufficientPow);
        }
        let pk_bytes = hex::decode(self.ed25519_pk_hex.trim())
            .map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        let tag_bytes = hex::decode(self.mailbox_tag_hex.trim())
            .map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| IdentityError::InvalidSignature)?;
        let tag_arr: [u8; 32] = tag_bytes
            .try_into()
            .map_err(|_| IdentityError::InvalidSignature)?;
        if tag_arr != derive_mailbox_tag(&pk_arr) {
            return Err(IdentityError::InvalidSignature);
        }
        let x_bytes = hex::decode(self.x25519_pk_hex.trim())
            .map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        let ml_bytes = hex::decode(self.mlkem768_pk_hex.trim())
            .map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        if x_bytes.len() != 32 || ml_bytes.len() != 1184 {
            return Err(IdentityError::InvalidSignature);
        }
        verify_ed25519_hex(&hash, &self.ed25519_pk_hex, &self.sig_hex)?;
        Ok(hash)
    }

    pub fn verify_against_domain(
        &self,
        domain_claim: &DomainRootClaim,
        expected_prev_pk_hex: Option<&str>,
        required_pow_bits: u32,
        now_ms: Option<u64>,
    ) -> Result<[u8; 32], IdentityError> {
        let addr = FsmpAddress::parse(&self.address)?;
        let dom = FsmpDomain::parse(&domain_claim.domain)?;
        if addr.domain_str() != dom.as_str() {
            return Err(IdentityError::InvalidAddress(format!(
                "claim address {} does not belong to domain {}",
                self.address, domain_claim.domain
            )));
        }
        let hash = self.verify_self(required_pow_bits)?;

        if let Some(ref declared_dom_pk) = self.domain_pk_hex {
            if !declared_dom_pk.eq_ignore_ascii_case(&domain_claim.domain_pk_hex) {
                return Err(IdentityError::InvalidSignature);
            }
        }

        match domain_claim.mode {
            DomainMode::Open => {
                if self.policy_tag != "model-a" {
                    return Err(IdentityError::InvalidPolicy(
                        "open domain mailboxes MUST use model-a".to_string(),
                    ));
                }
                if self.org_cert_sig_hex.is_some() {
                    return Err(IdentityError::InvalidSignature);
                }
                if self.epoch == 1 {
                    if !self.prev_pk_hex.trim().is_empty() || self.prev_sig_hex.is_some() {
                        return Err(IdentityError::InvalidSignature);
                    }
                    let bind_sig = self
                        .cds_bind_sig_hex
                        .as_deref()
                        .ok_or(IdentityError::InvalidSignature)?;
                    verify_cds_genesis_bind(
                        &addr,
                        &self.ed25519_pk_hex,
                        &domain_claim.domain_pk_hex,
                        bind_sig,
                    )?;
                } else {
                    let prev_pk = self.prev_pk_hex.trim();
                    if prev_pk.is_empty() {
                        return Err(IdentityError::InvalidSignature);
                    }
                    if let Some(exp) = expected_prev_pk_hex {
                        if !prev_pk.eq_ignore_ascii_case(exp) {
                            return Err(IdentityError::InvalidSignature);
                        }
                    }
                    let prev_sig = self
                        .prev_sig_hex
                        .as_deref()
                        .ok_or(IdentityError::InvalidSignature)?;
                    verify_ed25519_hex(&hash, prev_pk, prev_sig)?;
                }
            }
            DomainMode::Org => {
                if domain_claim.default_policy_tag.starts_with("model-b:")
                    && self.policy_tag != domain_claim.default_policy_tag
                {
                    return Err(IdentityError::InvalidPolicy(
                        "org mailbox stripped mandatory Model B policy".to_string(),
                    ));
                }
                let cert_sig = self
                    .org_cert_sig_hex
                    .as_deref()
                    .ok_or(IdentityError::InvalidSignature)?;
                let meta = verify_org_delegation_cert_meta(
                    &addr,
                    &self.ed25519_pk_hex,
                    &domain_claim.domain_pk_hex,
                    &self.policy_tag,
                    cert_sig,
                )?;
                if let Some(max_epoch) = meta.max_epoch {
                    if self.epoch > max_epoch {
                        return Err(IdentityError::InvalidSignature);
                    }
                }
                if let (Some(now), Some(exp)) = (now_ms, meta.expires_at_ms) {
                    if now > exp {
                        return Err(IdentityError::InvalidSignature);
                    }
                }
            }
        }
        Ok(hash)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddressRedirect {
    pub old_address: String,
    pub new_address: String,
    pub old_pk_hex: String,
    pub new_pk_hex: String,
    pub timestamp_ms: u64,
    pub old_sig_hex: String,
    pub new_sig_hex: String,
}

impl AddressRedirect {
    pub fn canonical_digest(
        old_address: &str,
        new_address: &str,
        old_pk_hex: &str,
        new_pk_hex: &str,
        timestamp_ms: u64,
    ) -> Result<[u8; 32], IdentityError> {
        let old_addr = FsmpAddress::parse(old_address)?;
        let new_addr = FsmpAddress::parse(new_address)?;
        if old_addr == new_addr {
            return Err(IdentityError::InvalidAddress(
                "redirect old and new address must differ".to_string(),
            ));
        }
        let canon = format!(
            "FSMP-REDIRECT-v1|{}|{}|{}|{}|{}",
            old_addr.canonical(),
            new_addr.canonical(),
            old_pk_hex.trim().to_ascii_lowercase(),
            new_pk_hex.trim().to_ascii_lowercase(),
            timestamp_ms
        );
        Ok(*blake3::hash(canon.as_bytes()).as_bytes())
    }

    pub fn sign(
        old_address: &FsmpAddress,
        new_address: &FsmpAddress,
        old_sk: &SigningKey,
        new_sk: &SigningKey,
        timestamp_ms: u64,
    ) -> Result<Self, IdentityError> {
        let old_pk_hex = hex::encode(old_sk.verifying_key().to_bytes());
        let new_pk_hex = hex::encode(new_sk.verifying_key().to_bytes());
        let digest = Self::canonical_digest(
            &old_address.canonical(),
            &new_address.canonical(),
            &old_pk_hex,
            &new_pk_hex,
            timestamp_ms,
        )?;
        let old_sig: Signature = old_sk.sign(&digest);
        let new_sig: Signature = new_sk.sign(&digest);
        Ok(Self {
            old_address: old_address.canonical(),
            new_address: new_address.canonical(),
            old_pk_hex,
            new_pk_hex,
            timestamp_ms,
            old_sig_hex: hex::encode(old_sig.to_bytes()),
            new_sig_hex: hex::encode(new_sig.to_bytes()),
        })
    }

    pub fn verify(&self) -> Result<(), IdentityError> {
        let digest = Self::canonical_digest(
            &self.old_address,
            &self.new_address,
            &self.old_pk_hex,
            &self.new_pk_hex,
            self.timestamp_ms,
        )?;
        verify_ed25519_hex(&digest, &self.old_pk_hex, &self.old_sig_hex)?;
        verify_ed25519_hex(&digest, &self.new_pk_hex, &self.new_sig_hex)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MerkleSibling {
    pub side: String,
    pub hash_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InclusionProof {
    pub root_hex: String,
    pub siblings: Vec<MerkleSibling>,
}

pub fn verify_merkle_proof(
    address: &str,
    claim_hash_hex: &str,
    proof: &InclusionProof,
) -> Result<(), IdentityError> {
    let addr = FsmpAddress::parse(address)?;
    let addr_hash = addr.address_hash();
    let claim_bytes =
        hex::decode(claim_hash_hex).map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
    if claim_bytes.len() != 32 {
        return Err(IdentityError::InvalidMerkleProof);
    }

    let mut leaf_hasher = blake3::Hasher::new();
    leaf_hasher.update(b"FSMP-MERKLE-LEAF-v1");
    leaf_hasher.update(&addr_hash);
    leaf_hasher.update(&claim_bytes);
    let mut current: [u8; 32] = *leaf_hasher.finalize().as_bytes();

    for sib in &proof.siblings {
        let sib_bytes =
            hex::decode(&sib.hash_hex).map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        if sib_bytes.len() != 32 {
            return Err(IdentityError::InvalidMerkleProof);
        }
        let mut node_hasher = blake3::Hasher::new();
        node_hasher.update(b"FSMP-MERKLE-NODE-v1");
        if sib.side == "left" {
            node_hasher.update(&sib_bytes);
            node_hasher.update(&current);
        } else {
            node_hasher.update(&current);
            node_hasher.update(&sib_bytes);
        }
        current = *node_hasher.finalize().as_bytes();
    }

    if hex::encode(current) == proof.root_hex.to_lowercase() {
        Ok(())
    } else {
        Err(IdentityError::InvalidMerkleProof)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignedTreeHead {
    pub domain: String,
    pub tree_size: u64,
    pub root_hex: String,
    pub timestamp_ms: u64,
    pub relay_kt_pk_hex: String,
    pub sig_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KtLogEntryMeta {
    pub entry_type: String,
    pub subject: String,
    pub pk_hex: String,
    pub claim_hash_hex: String,
    pub epoch: u64,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KtInclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub leaf_hash_hex: String,
    pub audit_path: Vec<String>,
    pub entry: KtLogEntryMeta,
}

pub fn kt_empty_root() -> [u8; 32] {
    *blake3::hash(b"FSMP-KT-EMPTY-v1").as_bytes()
}

pub fn compute_kt_leaf_hash(entry: &KtLogEntryMeta) -> [u8; 32] {
    let canon = format!(
        "FSMP-KT-LEAF-v1|{}|{}|{}|{}|{}|{}",
        entry.entry_type,
        entry.subject,
        entry.pk_hex.to_ascii_lowercase(),
        entry.claim_hash_hex.to_ascii_lowercase(),
        entry.epoch,
        entry.timestamp_ms
    );
    let mut h = blake3::Hasher::new();
    h.update(&[0x00]);
    h.update(canon.as_bytes());
    *h.finalize().as_bytes()
}

pub fn kt_parent_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

fn largest_pow2_lt(n: u64) -> u64 {
    debug_assert!(n >= 2);
    1u64 << (63 - (n - 1).leading_zeros())
}

fn decode_hex32(hex_str: &str) -> Result<[u8; 32], IdentityError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| IdentityError::InvalidKtProof(format!("invalid hex: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| IdentityError::InvalidKtProof("expected 32-byte hash".to_string()))
}

pub fn verify_kt_sth(sth: &SignedTreeHead) -> Result<[u8; 32], IdentityError> {
    let clean_dom = sth.domain.trim().to_ascii_lowercase();
    if clean_dom.is_empty() {
        return Err(IdentityError::InvalidKtProof(
            "KT STH domain cannot be empty".to_string(),
        ));
    }
    if clean_dom != "__domains__" {
        FsmpDomain::parse(&clean_dom)?;
    }
    let root = decode_hex32(&sth.root_hex)?;
    if sth.tree_size == 0 && root != kt_empty_root() {
        return Err(IdentityError::InvalidKtProof(
            "empty KT tree root mismatch".to_string(),
        ));
    }
    let canon = format!(
        "FSMP-KT-STH-v2|{}|{}|{}|{}",
        clean_dom,
        sth.tree_size,
        hex::encode(root),
        sth.timestamp_ms
    );
    let digest = *blake3::hash(canon.as_bytes()).as_bytes();
    verify_ed25519_hex(&digest, &sth.relay_kt_pk_hex, &sth.sig_hex)
        .map_err(|_| IdentityError::InvalidKtProof("invalid STH Ed25519 signature".to_string()))?;
    Ok(root)
}

fn eval_kt_inclusion(
    m: u64,
    n: u64,
    leaf_hash: [u8; 32],
    path: &[[u8; 32]],
) -> Result<[u8; 32], IdentityError> {
    if n == 1 {
        if m != 0 || !path.is_empty() {
            return Err(IdentityError::InvalidKtProof(
                "invalid inclusion proof base length".to_string(),
            ));
        }
        return Ok(leaf_hash);
    }
    if path.is_empty() {
        return Err(IdentityError::InvalidKtProof(
            "truncated inclusion proof path".to_string(),
        ));
    }
    let k = largest_pow2_lt(n);
    let last = path[path.len() - 1];
    let sub = &path[..path.len() - 1];
    if m < k {
        let left = eval_kt_inclusion(m, k, leaf_hash, sub)?;
        Ok(kt_parent_hash(&left, &last))
    } else {
        let right = eval_kt_inclusion(m - k, n - k, leaf_hash, sub)?;
        Ok(kt_parent_hash(&last, &right))
    }
}

pub fn verify_kt_inclusion_proof(
    proof: &KtInclusionProof,
    sth: &SignedTreeHead,
) -> Result<(), IdentityError> {
    let sth_root = verify_kt_sth(sth)?;
    if sth.tree_size == 0 || proof.tree_size != sth.tree_size || proof.leaf_index >= sth.tree_size {
        return Err(IdentityError::InvalidKtProof(
            "KT inclusion tree size or leaf index out of bounds".to_string(),
        ));
    }
    let expected_leaf = compute_kt_leaf_hash(&proof.entry);
    let claimed_leaf = decode_hex32(&proof.leaf_hash_hex)?;
    if expected_leaf != claimed_leaf {
        return Err(IdentityError::InvalidKtProof(
            "KT leaf hash mismatch".to_string(),
        ));
    }
    let mut path = Vec::with_capacity(proof.audit_path.len());
    for h in &proof.audit_path {
        path.push(decode_hex32(h)?);
    }
    let computed_root = eval_kt_inclusion(proof.leaf_index, proof.tree_size, expected_leaf, &path)?;
    if computed_root != sth_root {
        return Err(IdentityError::InvalidKtProof(
            "KT inclusion proof root mismatch".to_string(),
        ));
    }
    Ok(())
}

fn eval_kt_consistency_subproof(
    m: u64,
    n: u64,
    complete: bool,
    old_root: [u8; 32],
    proof: &[[u8; 32]],
) -> Result<([u8; 32], [u8; 32]), IdentityError> {
    if m == n {
        if complete {
            if !proof.is_empty() {
                return Err(IdentityError::InvalidKtProof(
                    "unexpected trailing consistency proof nodes".to_string(),
                ));
            }
            return Ok((old_root, old_root));
        } else {
            if proof.len() != 1 {
                return Err(IdentityError::InvalidKtProof(
                    "expected single subtree hash in consistency proof".to_string(),
                ));
            }
            return Ok((proof[0], proof[0]));
        }
    }
    if proof.is_empty() {
        return Err(IdentityError::InvalidKtProof(
            "truncated consistency proof".to_string(),
        ));
    }
    let k = largest_pow2_lt(n);
    let last = proof[proof.len() - 1];
    let sub = &proof[..proof.len() - 1];
    if m <= k {
        let (comp_old, left_new) = eval_kt_consistency_subproof(m, k, complete, old_root, sub)?;
        Ok((comp_old, kt_parent_hash(&left_new, &last)))
    } else {
        let (right_old, right_new) =
            eval_kt_consistency_subproof(m - k, n - k, false, old_root, sub)?;
        Ok((
            kt_parent_hash(&last, &right_old),
            kt_parent_hash(&last, &right_new),
        ))
    }
}

pub fn verify_kt_consistency_proof(
    old_size: u64,
    new_size: u64,
    old_root_hex: &str,
    new_root_hex: &str,
    proof_hex: &[String],
) -> Result<(), IdentityError> {
    let old_root = decode_hex32(old_root_hex)?;
    let new_root = decode_hex32(new_root_hex)?;
    if old_size > new_size {
        return Err(IdentityError::InvalidKtProof(
            "KT tree size rollback detected".to_string(),
        ));
    }
    if old_size == 0 {
        if !proof_hex.is_empty() {
            return Err(IdentityError::InvalidKtProof(
                "non-empty consistency proof for empty old tree".to_string(),
            ));
        }
        return Ok(());
    }
    if old_size == new_size {
        if !proof_hex.is_empty() || old_root != new_root {
            return Err(IdentityError::InvalidKtProof(
                "KT split-view mismatch at equal tree size".to_string(),
            ));
        }
        return Ok(());
    }
    let mut proof = Vec::with_capacity(proof_hex.len());
    for h in proof_hex {
        proof.push(decode_hex32(h)?);
    }
    let (comp_old, comp_new) =
        eval_kt_consistency_subproof(old_size, new_size, true, old_root, &proof)?;
    if comp_old != old_root || comp_new != new_root {
        return Err(IdentityError::InvalidKtProof(
            "KT consistency proof failed append-only invariant".to_string(),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayCandidate {
    pub url: String,
    pub relay_id: String,
    #[serde(default)]
    pub subnet_key: Option<String>,
}

pub fn hrw_rank_relays(
    purpose_tag: &[u8],
    target_key: &[u8],
    candidates: &[RelayCandidate],
    max_k: usize,
    allow_same_subnet_fallback: bool,
) -> Vec<RelayCandidate> {
    if max_k == 0 || candidates.is_empty() {
        return Vec::new();
    }
    let mut scored: Vec<([u8; 32], usize)> = candidates
        .iter()
        .enumerate()
        .map(|(idx, c)| {
            let mut h = blake3::Hasher::new();
            h.update(purpose_tag);
            h.update(b"|");
            h.update(target_key);
            h.update(b"|");
            h.update(c.relay_id.as_bytes());
            (*h.finalize().as_bytes(), idx)
        })
        .collect();
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| candidates[a.1].relay_id.cmp(&candidates[b.1].relay_id))
    });

    let mut out = Vec::with_capacity(max_k.min(candidates.len()));
    let mut used_subnets: HashSet<&str> = HashSet::new();
    let mut deferred: Vec<usize> = Vec::new();

    for (_, idx) in &scored {
        if out.len() >= max_k {
            break;
        }
        let cand = &candidates[*idx];
        match cand.subnet_key.as_deref().filter(|s| !s.is_empty()) {
            Some(sub) => {
                if used_subnets.insert(sub) {
                    out.push(cand.clone());
                } else {
                    deferred.push(*idx);
                }
            }
            None => out.push(cand.clone()),
        }
    }

    if allow_same_subnet_fallback {
        for idx in deferred {
            if out.len() >= max_k {
                break;
            }
            out.push(candidates[idx].clone());
        }
    }
    out
}

pub fn has_leading_zero_bits(bytes: &[u8], bits: u32) -> bool {
    if bits == 0 {
        return true;
    }
    let full_bytes = (bits / 8) as usize;
    let rem_bits = bits % 8;
    if full_bytes > bytes.len() {
        return false;
    }
    for &b in &bytes[..full_bytes] {
        if b != 0 {
            return false;
        }
    }
    if rem_bits > 0 {
        let mask = 0xffu8 << (8 - rem_bits);
        if (bytes[full_bytes] & mask) != 0 {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn parses_sovereign_and_dns_fsmp_addresses_and_rejects_reserved_brands() {
        let dom_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let dom_pk = dom_sk.verifying_key().to_bytes();
        let dom_name = derive_sovereign_domain("celeste", &dom_pk).unwrap();
        assert!(dom_name.starts_with("celeste-"));
        assert_eq!(dom_name.len(), "celeste-".len() + 4);

        let a1 = FsmpAddress::parse(&format!("  Roby@{dom_name}.fsmp ")).unwrap();
        assert_eq!(a1.canonical(), format!("roby@{dom_name}.fsmp"));
        assert_eq!(a1.to_bridge_email(), a1.canonical());
        assert!(a1.domain.is_sovereign());

        let d1 = FsmpAddress::parse("<Info@UniCredit.IT.fsmp>").unwrap();
        assert_eq!(d1.canonical(), "info@unicredit.it.fsmp");
        assert!(d1.domain.is_dns_anchored());

        // Brand impersonation & homoglyph folding on sovereign domains must fail
        assert!(derive_sovereign_domain("gmail", &dom_pk).is_err());
        assert!(derive_sovereign_domain("un1cred1t", &dom_pk).is_err());
        assert!(derive_sovereign_domain("g00gle", &dom_pk).is_err());
        assert!(FsmpAddress::parse("sec@gmail-abcd.fsmp").is_err());
        assert!(FsmpAddress::parse("sec@rnicrosoft-abcd.fsmp").is_err());

        // Legacy p:/o: and bare non-.fsmp addresses rejected as native
        assert!(FsmpAddress::parse("p:alice").is_err());
        assert!(FsmpAddress::parse("o:bob@acme").is_err());
        assert!(FsmpAddress::parse("alice@gmail.com").is_err());
        assert!(FsmpAddress::parse("alice@foo..bar.fsmp").is_err());

        assert!(reserved_skeletons_count() >= 1000);
        assert_eq!(reserved_skeletons_blake3_hex().len(), 64);
    }

    #[test]
    fn bridge_routing_distinguishes_fsmp_vs_legacy() {
        let dom_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let dom = derive_sovereign_domain("celeste", &dom_sk.verifying_key().to_bytes()).unwrap();
        let addr_str = format!("alice@{dom}.fsmp");
        assert_eq!(
            parse_bridge_recipient(&addr_str).unwrap(),
            RouteTarget::Native(FsmpAddress::parse(&addr_str).unwrap())
        );
        assert_eq!(
            parse_bridge_recipient("bob@acme.it.fsmp").unwrap(),
            RouteTarget::Native(FsmpAddress::parse("bob@acme.it.fsmp").unwrap())
        );
        assert!(parse_bridge_recipient("bad@gmail-aaaa.fsmp").is_err());
        assert_eq!(
            parse_bridge_recipient("notaio@studiolegale.it").unwrap(),
            RouteTarget::LegacySmtpBridge("notaio@studiolegale.it".to_string())
        );
    }

    #[test]
    fn open_domain_cds_genesis_bind_and_user_only_rotation() {
        let dom_sk = SigningKey::from_bytes(&[9u8; 32]);
        let dom_pk = dom_sk.verifying_key().to_bytes();
        let relay_pk_hex = hex::encode([0x55u8; 32]);
        let dom = derive_sovereign_domain("celeste", &dom_pk).unwrap();
        let dom_claim = DomainRootClaim::mine_and_sign(
            &dom,
            &dom_sk,
            DomainMode::Open,
            "model-a",
            &relay_pk_hex,
            1,
            1_750_000_000_000,
            8,
        )
        .unwrap();
        assert!(dom_claim.verify(8).is_ok());

        // Open domains reject Model B at root
        assert!(DomainRootClaim::mine_and_sign(
            &dom,
            &dom_sk,
            DomainMode::Open,
            &format!("model-b:2-of-3:{}:{}", "aa".repeat(32), "bb".repeat(1184)),
            &relay_pk_hex,
            1,
            1_750_000_000_000,
            8,
        )
        .is_err());

        let user_sk1 = SigningKey::from_bytes(&[7u8; 32]);
        let user_sk2 = SigningKey::from_bytes(&[8u8; 32]);
        let addr = FsmpAddress::parse(&format!("roby@{dom}.fsmp")).unwrap();
        let pk1_hex = hex::encode(user_sk1.verifying_key().to_bytes());
        let tag1 = derive_mailbox_tag(&user_sk1.verifying_key().to_bytes());
        let bind_sig = sign_cds_genesis_bind(&dom_sk, &addr, &pk1_hex);

        let c1 = MailboxClaim::mine_and_sign(
            &addr,
            &user_sk1,
            &[1u8; 32],
            &[2u8; 1184],
            &tag1,
            &EnterprisePolicy::ModelAPureZk,
            1,
            None,
            8,
        )
        .unwrap()
        .with_cds_bind(dom_claim.domain_pk_hex.clone(), bind_sig);
        assert!(c1.verify_against_domain(&dom_claim, None, 8, None).is_ok());

        // Epoch 2 rotation signed by user_sk1 (CDS cannot forge or override without user_sk1!)
        let tag2 = derive_mailbox_tag(&user_sk2.verifying_key().to_bytes());
        let c2 = MailboxClaim::mine_and_sign(
            &addr,
            &user_sk2,
            &[3u8; 32],
            &[4u8; 1184],
            &tag2,
            &EnterprisePolicy::ModelAPureZk,
            2,
            Some(&pk1_hex),
            8,
        )
        .unwrap()
        .with_prev_rotation_sig(&user_sk1)
        .unwrap();
        assert!(c2
            .verify_against_domain(&dom_claim, Some(&pk1_hex), 8, None)
            .is_ok());

        // Attacker / rogue CDS trying to rotate epoch 2 signed by dom_sk instead of user_sk1 fails!
        let attacker_sk = SigningKey::from_bytes(&[99u8; 32]);
        let rogue_c2 = MailboxClaim::mine_and_sign(
            &addr,
            &attacker_sk,
            &[5u8; 32],
            &[6u8; 1184],
            &derive_mailbox_tag(&attacker_sk.verifying_key().to_bytes()),
            &EnterprisePolicy::ModelAPureZk,
            2,
            Some(&pk1_hex),
            8,
        )
        .unwrap()
        .with_cds_bind(
            dom_claim.domain_pk_hex.clone(),
            sign_cds_genesis_bind(
                &dom_sk,
                &addr,
                &hex::encode(attacker_sk.verifying_key().to_bytes()),
            ),
        );
        assert!(rogue_c2
            .verify_against_domain(&dom_claim, Some(&pk1_hex), 8, None)
            .is_err());

        // Dual-signed redirect from celeste -> lince works
        let lince_sk = SigningKey::from_bytes(&[10u8; 32]);
        let lince_dom =
            derive_sovereign_domain("lince", &lince_sk.verifying_key().to_bytes()).unwrap();
        let new_addr = FsmpAddress::parse(&format!("roby@{lince_dom}.fsmp")).unwrap();
        let redir =
            AddressRedirect::sign(&addr, &new_addr, &user_sk2, &user_sk2, 1_750_000_010_000)
                .unwrap();
        assert!(redir.verify().is_ok());
    }

    #[test]
    fn org_domain_cert2_invite2_revocation_and_dns_proof() {
        let org_sk = SigningKey::from_bytes(&[31u8; 32]);
        let emp_sk = SigningKey::from_bytes(&[32u8; 32]);
        let inv_sk = SigningKey::from_bytes(&[33u8; 32]);
        let relay_pk_hex = hex::encode([0x66u8; 32]);
        let dom = "acme.example";
        let dom_claim = DomainRootClaim::mine_and_sign(
            dom,
            &org_sk,
            DomainMode::Org,
            "model-a",
            &relay_pk_hex,
            1,
            1_750_000_000_000,
            8,
        )
        .unwrap();
        assert!(dom_claim.verify(8).is_ok());

        // Strict 1:1 separation: sovereign cannot use Org, DNS cannot use Open
        let sov_dom =
            derive_sovereign_domain("celeste", &org_sk.verifying_key().to_bytes()).unwrap();
        assert!(matches!(
            DomainRootClaim::mine_and_sign(
                &sov_dom,
                &org_sk,
                DomainMode::Org,
                "model-a",
                &relay_pk_hex,
                1,
                1_750_000_000_000,
                4,
            ),
            Err(IdentityError::InvalidPolicy(_))
        ));
        assert!(matches!(
            DomainRootClaim::mine_and_sign(
                "acme.example",
                &org_sk,
                DomainMode::Open,
                "model-a",
                &relay_pk_hex,
                1,
                1_750_000_000_000,
                4,
            ),
            Err(IdentityError::InvalidPolicy(_))
        ));

        // Common-sense sovereign base rules and multilingual blocklist
        assert!(matches!(
            derive_sovereign_domain("abc", &org_sk.verifying_key().to_bytes()),
            Err(IdentityError::InvalidAddress(_))
        ));
        assert!(matches!(
            derive_sovereign_domain("1celeste", &org_sk.verifying_key().to_bytes()),
            Err(IdentityError::InvalidAddress(_))
        ));
        for blocked in [
            "ministero",
            "comune",
            "questura",
            "finanzamt",
            "gendarmerie",
            "ayuntamiento",
            "shurta",
            "zhengfu",
            "keisatsu",
            "poste",
        ] {
            assert!(
                matches!(
                    derive_sovereign_domain(blocked, &org_sk.verifying_key().to_bytes()),
                    Err(IdentityError::ReservedDomain(_))
                ),
                "expected '{blocked}' to be blocked"
            );
        }
        assert!(derive_sovereign_domain("postalibera", &org_sk.verifying_key().to_bytes()).is_ok());

        let addr = FsmpAddress::parse(&format!("bob.rossi@{dom}.fsmp")).unwrap();
        assert_eq!(addr.sender_class_label(), "org-dns-verified");
        let open_addr = FsmpAddress::parse(&format!("alice@{sov_dom}.fsmp")).unwrap();
        assert_eq!(open_addr.sender_class_label(), "personal-open");
        let emp_pk = hex::encode(emp_sk.verifying_key().to_bytes());
        let emp_mbox_tag = derive_mailbox_tag(&emp_sk.verifying_key().to_bytes());
        let inv_pk = hex::encode(inv_sk.verifying_key().to_bytes());

        let (root_pk, cert2) =
            sign_org_delegation_cert_v2(&org_sk, &addr, &emp_pk, "model-a", 2, 1_900_000_000_000)
                .unwrap();
        let c_ok = MailboxClaim::mine_and_sign(
            &addr,
            &emp_sk,
            &[1u8; 32],
            &[2u8; 1184],
            &emp_mbox_tag,
            &EnterprisePolicy::ModelAPureZk,
            2,
            None,
            8,
        )
        .unwrap()
        .with_org_cert(root_pk.clone(), cert2.clone());
        assert!(c_ok
            .verify_against_domain(&dom_claim, None, 8, Some(1_800_000_000_000))
            .is_ok());
        // Expired fails
        assert!(c_ok
            .verify_against_domain(&dom_claim, None, 8, Some(1_950_000_000_000))
            .is_err());

        let c_exceeds = MailboxClaim::mine_and_sign(
            &addr,
            &emp_sk,
            &[1u8; 32],
            &[2u8; 1184],
            &emp_mbox_tag,
            &EnterprisePolicy::ModelAPureZk,
            3,
            None,
            8,
        )
        .unwrap()
        .with_org_cert(root_pk, cert2);
        assert!(c_exceeds
            .verify_against_domain(&dom_claim, None, 8, None)
            .is_err());

        let (rpk2, grant2) =
            issue_org_invite_grant_v2(&org_sk, &addr, &inv_pk, "model-a", 1, 1_950_000_000_000)
                .unwrap();
        let inv2_cert =
            bind_org_invite_voucher_v2(&inv_sk, &addr, &emp_pk, 1, 1_950_000_000_000, &grant2)
                .unwrap();
        let c_inv = MailboxClaim::mine_and_sign(
            &addr,
            &emp_sk,
            &[1u8; 32],
            &[2u8; 1184],
            &emp_mbox_tag,
            &EnterprisePolicy::ModelAPureZk,
            1,
            None,
            8,
        )
        .unwrap()
        .with_org_cert(rpk2, inv2_cert);
        assert!(c_inv
            .verify_against_domain(&dom_claim, None, 8, Some(1_800_000_000_000))
            .is_ok());

        let rev =
            DomainMailboxRevocation::sign(&org_sk, &addr, 3, Some(&emp_pk), 1_750_000_000_000)
                .unwrap();
        assert!(rev.verify().is_ok());

        // DNS proof verification for 2+ label FQDN
        let dns_sig = sign_domain_dns_proof(&org_sk, "acme.example", DomainMode::Org).unwrap();
        assert!(verify_domain_dns_proof(
            "acme.example",
            &hex::encode(org_sk.verifying_key().to_bytes()),
            DomainMode::Org,
            &dns_sig
        )
        .is_ok());
        assert!(verify_domain_dns_proof(
            "evil.example",
            &hex::encode(org_sk.verifying_key().to_bytes()),
            DomainMode::Org,
            &dns_sig
        )
        .is_err());
    }

    #[test]
    fn hrw_deduplicates_subnets_and_handles_homoglyphs() {
        let cands = vec![
            RelayCandidate {
                url: "https://r1.example".into(),
                relay_id: "aa".repeat(32),
                subnet_key: Some("198.51.100.0/24".into()),
            },
            RelayCandidate {
                url: "https://r2.example".into(),
                relay_id: "bb".repeat(32),
                subnet_key: Some("198.51.100.0/24".into()),
            },
            RelayCandidate {
                url: "https://r3.example".into(),
                relay_id: "cc".repeat(32),
                subnet_key: Some("203.0.113.0/24".into()),
            },
        ];
        let picked = hrw_rank_relays(b"FSMP-MIRROR-v1", b"celeste-aaaa", &cands, 3, false);
        assert_eq!(picked.len(), 2);
        let picked_fb = hrw_rank_relays(b"FSMP-MIRROR-v1", b"celeste-aaaa", &cands, 3, true);
        assert_eq!(picked_fb.len(), 3);

        assert_eq!(label_skeleton("al1ce0"), label_skeleton("allceo"));
        assert_eq!(label_skeleton("arnanda"), label_skeleton("amanda"));
        assert_eq!(label_skeleton("vva1e"), label_skeleton("wale"));
    }

    fn kt_mth(leaves: &[[u8; 32]]) -> [u8; 32] {
        match leaves.len() {
            0 => kt_empty_root(),
            1 => leaves[0],
            n => {
                let k = largest_pow2_lt(n as u64) as usize;
                kt_parent_hash(&kt_mth(&leaves[..k]), &kt_mth(&leaves[k..]))
            }
        }
    }

    fn kt_path(m: usize, leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let n = leaves.len();
        if n <= 1 {
            return Vec::new();
        }
        let k = largest_pow2_lt(n as u64) as usize;
        if m < k {
            let mut sub = kt_path(m, &leaves[..k]);
            sub.push(kt_mth(&leaves[k..]));
            sub
        } else {
            let mut sub = kt_path(m - k, &leaves[k..]);
            sub.push(kt_mth(&leaves[..k]));
            sub
        }
    }

    fn kt_subproof(m: usize, leaves: &[[u8; 32]], complete: bool) -> Vec<[u8; 32]> {
        let n = leaves.len();
        if m == n {
            return if complete {
                Vec::new()
            } else {
                vec![kt_mth(leaves)]
            };
        }
        let k = largest_pow2_lt(n as u64) as usize;
        if m <= k {
            let mut sub = kt_subproof(m, &leaves[..k], complete);
            sub.push(kt_mth(&leaves[k..]));
            sub
        } else {
            let mut sub = kt_subproof(m - k, &leaves[k..], false);
            sub.push(kt_mth(&leaves[..k]));
            sub
        }
    }

    #[test]
    fn kt_sth_v2_inclusion_and_rfc6962_consistency_proofs() {
        let kt_sk = SigningKey::from_bytes(&[88u8; 32]);
        let kt_pk_hex = hex::encode(kt_sk.verifying_key().to_bytes());
        let domain = derive_sovereign_domain("celeste", &[0x44u8; 32]).unwrap();
        let mut entries = Vec::new();
        let mut leaves = Vec::new();
        for i in 0u64..13 {
            let entry = KtLogEntryMeta {
                entry_type: "claim".to_string(),
                subject: format!("user{i}@{domain}.fsmp"),
                pk_hex: hex::encode([i as u8 + 1; 32]),
                claim_hash_hex: hex::encode([i as u8 + 0x20; 32]),
                epoch: 1,
                timestamp_ms: 1_750_000_000_000 + i * 1000,
            };
            leaves.push(compute_kt_leaf_hash(&entry));
            entries.push(entry);
        }

        let mut sths = Vec::new();
        for size in 1..=leaves.len() {
            let root = kt_mth(&leaves[..size]);
            let root_hex = hex::encode(root);
            let ts = 1_750_000_100_000 + size as u64;
            let canon = format!("FSMP-KT-STH-v2|{domain}|{size}|{root_hex}|{ts}");
            let sig = kt_sk.sign(blake3::hash(canon.as_bytes()).as_bytes());
            let sth = SignedTreeHead {
                domain: domain.clone(),
                tree_size: size as u64,
                root_hex,
                timestamp_ms: ts,
                relay_kt_pk_hex: kt_pk_hex.clone(),
                sig_hex: hex::encode(sig.to_bytes()),
            };
            assert!(verify_kt_sth(&sth).is_ok());
            sths.push(sth);
        }

        let final_sth = sths.last().unwrap();
        for idx in 0..leaves.len() {
            let path: Vec<String> = kt_path(idx, &leaves).into_iter().map(hex::encode).collect();
            let inc = KtInclusionProof {
                leaf_index: idx as u64,
                tree_size: leaves.len() as u64,
                leaf_hash_hex: hex::encode(leaves[idx]),
                audit_path: path,
                entry: entries[idx].clone(),
            };
            assert!(verify_kt_inclusion_proof(&inc, final_sth).is_ok());
        }

        for m in 1..=leaves.len() {
            for n in m..=leaves.len() {
                let proof: Vec<String> = kt_subproof(m, &leaves[..n], true)
                    .into_iter()
                    .map(hex::encode)
                    .collect();
                assert!(verify_kt_consistency_proof(
                    m as u64,
                    n as u64,
                    &sths[m - 1].root_hex,
                    &sths[n - 1].root_hex,
                    &proof,
                )
                .is_ok());
            }
        }
    }
}
