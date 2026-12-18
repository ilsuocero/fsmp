use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::fmt;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum IdentityError {
    #[error("invalid FSMP address: {0}")]
    InvalidAddress(String),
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

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FsmpAddress {
    Personal {
        alias: String,
        tag: Option<String>,
    },
    Organizational {
        handle: String,
        org: String,
    },
}

impl FsmpAddress {
    pub fn parse(raw: &str) -> Result<Self, IdentityError> {
        let trimmed = raw.trim().to_lowercase();
        if let Some(rest) = trimmed.strip_prefix("p:") {
            let (alias, tag) = match rest.split_once('#') {
                Some((a, t)) => {
                    if !is_valid_label(a) || !is_valid_tag(t) {
                        return Err(IdentityError::InvalidAddress(raw.to_string()));
                    }
                    (a.to_string(), Some(t.to_string()))
                }
                None => {
                    if !is_valid_label(rest) {
                        return Err(IdentityError::InvalidAddress(raw.to_string()));
                    }
                    (rest.to_string(), None)
                }
            };
            Ok(Self::Personal { alias, tag })
        } else if let Some(rest) = trimmed.strip_prefix("o:") {
            let (handle, org) = rest
                .split_once('@')
                .ok_or_else(|| IdentityError::InvalidAddress(raw.to_string()))?;
            if !is_valid_label(handle)
                || !is_valid_label(org)
                || (org.contains('.') && org.split('.').any(|seg| !is_valid_label(seg)))
            {
                return Err(IdentityError::InvalidAddress(raw.to_string()));
            }
            Ok(Self::Organizational {
                handle: handle.to_string(),
                org: org.to_string(),
            })
        } else {
            Err(IdentityError::InvalidAddress(raw.to_string()))
        }
    }

    pub fn canonical(&self) -> String {
        match self {
            Self::Personal { alias, tag } => match tag {
                Some(t) => format!("p:{alias}#{t}"),
                None => format!("p:{alias}"),
            },
            Self::Organizational { handle, org } => format!("o:{handle}@{org}"),
        }
    }

    pub fn address_hash(&self) -> [u8; 32] {
        *blake3::hash(self.canonical().as_bytes()).as_bytes()
    }

    pub fn prefix_bucket_hex(&self) -> String {
        let h = self.address_hash();
        hex::encode(&h[..2])
    }

    /// Formats a native FSMP address for Thunderbird / legacy MUA compatibility.
    pub fn to_bridge_email(&self) -> String {
        match self {
            Self::Personal { alias, tag } => match tag {
                Some(t) => format!("{alias}.{t}@p.fsmp"),
                None => format!("{alias}@p.fsmp"),
            },
            Self::Organizational { handle, org } => format!("{handle}@{org}.o.fsmp"),
        }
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

pub fn label_skeleton(s: &str) -> String {
    let filtered: String = s
        .trim()
        .to_ascii_lowercase()
        .bytes()
        .filter(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        .map(char::from)
        .collect();
    filtered
        .replace('0', "o")
        .replace('1', "l")
        .replace("rn", "m")
}

fn is_valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
        && !s.starts_with('.')
        && !s.ends_with('.')
        && !s.contains("..")
        && !label_skeleton(s).is_empty()
}

pub fn confusable_address_skeleton(addr: &FsmpAddress) -> String {
    match addr {
        FsmpAddress::Personal { alias, tag: Some(t) } => format!("p:{}#{t}", label_skeleton(alias)),
        FsmpAddress::Personal { alias, tag: None } => format!("p:{}", label_skeleton(alias)),
        FsmpAddress::Organizational { handle, org } => {
            format!("o:{}@{org}", label_skeleton(handle))
        }
    }
}

pub fn confusable_org_skeleton(org: &str) -> Result<String, IdentityError> {
    let clean = org.trim().to_ascii_lowercase();
    if !is_valid_label(&clean) {
        return Err(IdentityError::InvalidAddress(org.to_string()));
    }
    if clean.contains('.') {
        let mut parts = Vec::new();
        for seg in clean.split('.') {
            let skel = label_skeleton(seg);
            if skel.is_empty() {
                return Err(IdentityError::InvalidAddress(org.to_string()));
            }
            parts.push(skel);
        }
        Ok(format!("domain:{}", parts.join(".")))
    } else {
        Ok(format!("sovereign:{}", label_skeleton(&clean)))
    }
}

fn is_valid_tag(s: &str) -> bool {
    s.len() >= 4
        && s.len() <= 16
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteTarget {
    Native(FsmpAddress),
    LegacySmtpBridge(String),
}

/// Maps Thunderbird/MUA recipients (`@p.fsmp`, `@<org>.o.fsmp`, `.fsmp.net`, or native `p:`/`o:`)
/// to native FSMP addresses or the Legacy SMTP Bridge.
pub fn parse_bridge_recipient(input: &str) -> Result<RouteTarget, IdentityError> {
    let trimmed = input.trim().trim_matches(|c| c == '<' || c == '>').to_lowercase();
    if trimmed.starts_with("p:") || trimmed.starts_with("o:") {
        return Ok(RouteTarget::Native(FsmpAddress::parse(&trimmed)?));
    }

    let (local, domain) = trimmed
        .split_once('@')
        .ok_or_else(|| IdentityError::InvalidAddress(input.to_string()))?;

    let normalized_domain = domain.strip_suffix(".net").unwrap_or(domain);
    if normalized_domain == "p.fsmp" {
        if let Some((alias, maybe_tag)) = local.rsplit_once('.') {
            if maybe_tag.len() == 6
                && maybe_tag[..4].bytes().all(|b| b.is_ascii_lowercase())
                && maybe_tag[4..].bytes().all(|b| b.is_ascii_digit())
            {
                return Ok(RouteTarget::Native(FsmpAddress::parse(&format!(
                    "p:{alias}#{maybe_tag}"
                ))?));
            }
        }
        return Ok(RouteTarget::Native(FsmpAddress::parse(&format!("p:{local}"))?));
    }

    if let Some(org) = normalized_domain.strip_suffix(".o.fsmp") {
        return Ok(RouteTarget::Native(FsmpAddress::parse(&format!(
            "o:{local}@{org}"
        ))?));
    }

    Ok(RouteTarget::LegacySmtpBridge(trimmed))
}

const SYLLABLES: [&str; 64] = [
    "alba", "argo", "aura", "brio", "coda", "coro", "duna", "echo", "elba", "faro", "fiat", "gala",
    "giro", "halo", "iris", "juno", "kilo", "lago", "lama", "lira", "luna", "mago", "mare", "mira",
    "modo", "mora", "moto", "nido", "nodo", "nora", "nova", "onda", "orbe", "oroa", "palo", "pila",
    "polo", "puma", "pura", "ramo", "rara", "remo", "riva", "rosa", "rota", "rupe", "sala", "selo",
    "sena", "sila", "sole", "soma", "stel", "tala", "tema", "toga", "toro", "vela", "vena", "vera",
    "viva", "volo", "zero", "zona",
];

/// Derives a memorable mnemonic tag such as `vela42` from a 32-byte public key.
pub fn derive_mnemonic_tag(ed25519_pk: &[u8; 32]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"FSMP-TAG-v1");
    hasher.update(ed25519_pk);
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();
    let word = SYLLABLES[(bytes[0] as usize) % SYLLABLES.len()];
    let num = ((u16::from(bytes[1]) << 8) | u16::from(bytes[2])) % 100;
    format!("{word}{num:02}")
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
            let x_bytes = hex::decode(parts[1])
                .map_err(|e| IdentityError::InvalidPolicy(e.to_string()))?;
            let ml_bytes = hex::decode(parts[2])
                .map_err(|e| IdentityError::InvalidPolicy(e.to_string()))?;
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
pub struct OrgRootClaim {
    pub org: String,
    pub org_root_pk_hex: String,
    pub default_policy_tag: String,
    pub epoch: u64,
    pub pow_nonce: u64,
    pub sig_hex: String,
}

impl OrgRootClaim {
    pub fn canonical_string(&self) -> Result<String, IdentityError> {
        let clean_org = self.org.trim().to_lowercase();
        if !is_valid_label(&clean_org) {
            return Err(IdentityError::InvalidAddress(self.org.clone()));
        }
        Ok(format!(
            "FSMP-ORG-ROOT-v1|{}|{}|{}|{}|{}",
            clean_org,
            self.org_root_pk_hex.to_lowercase(),
            self.default_policy_tag,
            self.epoch,
            self.pow_nonce
        ))
    }

    pub fn claim_hash(&self) -> Result<[u8; 32], IdentityError> {
        let canon = self.canonical_string()?;
        Ok(*blake3::hash(canon.as_bytes()).as_bytes())
    }

    pub fn mine_and_sign(
        org: &str,
        signing_key: &SigningKey,
        default_policy_tag: &str,
        epoch: u64,
        difficulty_bits: u32,
    ) -> Result<Self, IdentityError> {
        let clean_org = org.trim().to_lowercase();
        if !is_valid_label(&clean_org) {
            return Err(IdentityError::InvalidAddress(org.to_string()));
        }
        let mut claim = Self {
            org: clean_org,
            org_root_pk_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            default_policy_tag: default_policy_tag.to_string(),
            epoch,
            pow_nonce: 0,
            sig_hex: String::new(),
        };

        let prefix = format!(
            "FSMP-ORG-ROOT-v1|{}|{}|{}|{}|",
            claim.org, claim.org_root_pk_hex, claim.default_policy_tag, claim.epoch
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
        EnterprisePolicy::from_policy_tag(&self.default_policy_tag)?;
        let hash = self.claim_hash()?;
        if !has_leading_zero_bits(&hash, required_pow_bits) {
            return Err(IdentityError::InsufficientPow);
        }
        let pk_bytes = hex::decode(&self.org_root_pk_hex)
            .map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        let sig_bytes =
            hex::decode(&self.sig_hex).map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        let pk_arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| IdentityError::InvalidSignature)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| IdentityError::InvalidSignature)?;

        let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| IdentityError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&hash, &sig)
            .map_err(|_| IdentityError::InvalidSignature)?;
        Ok(hash)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrgCertMeta {
    pub version: u8,
    pub max_epoch: Option<u64>,
    pub expires_at_ms: Option<u64>,
}

pub fn compute_org_cert_digest(
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    org_root_pk_hex: &str,
    policy_tag: &str,
) -> Result<[u8; 32], IdentityError> {
    if !matches!(address, FsmpAddress::Organizational { .. }) {
        return Err(IdentityError::InvalidAddress(address.canonical()));
    }
    let canon = format!(
        "FSMP-ORG-CERT-v1|{}|{}|{}|{}",
        address.canonical(),
        mailbox_ed25519_pk_hex.to_lowercase(),
        org_root_pk_hex.to_lowercase(),
        policy_tag
    );
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

pub fn compute_org_cert_v2_digest(
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    org_root_pk_hex: &str,
    policy_tag: &str,
    max_epoch: u64,
    expires_at_ms: u64,
) -> Result<[u8; 32], IdentityError> {
    if !matches!(address, FsmpAddress::Organizational { .. }) || max_epoch < 1 {
        return Err(IdentityError::InvalidAddress(address.canonical()));
    }
    let canon = format!(
        "FSMP-ORG-CERT-v2|{}|{}|{}|{}|{}|{}",
        address.canonical(),
        mailbox_ed25519_pk_hex.to_lowercase(),
        org_root_pk_hex.to_lowercase(),
        policy_tag,
        max_epoch,
        expires_at_ms
    );
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

pub fn sign_org_delegation_cert(
    org_root_sk: &SigningKey,
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    policy_tag: &str,
) -> Result<(String, String), IdentityError> {
    let org_root_pk_hex = hex::encode(org_root_sk.verifying_key().to_bytes());
    let digest = compute_org_cert_digest(address, mailbox_ed25519_pk_hex, &org_root_pk_hex, policy_tag)?;
    let sig: Signature = org_root_sk.sign(&digest);
    Ok((org_root_pk_hex, hex::encode(sig.to_bytes())))
}

pub fn sign_org_delegation_cert_v2(
    org_root_sk: &SigningKey,
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    policy_tag: &str,
    max_epoch: u64,
    expires_at_ms: u64,
) -> Result<(String, String), IdentityError> {
    let org_root_pk_hex = hex::encode(org_root_sk.verifying_key().to_bytes());
    let digest = compute_org_cert_v2_digest(
        address,
        mailbox_ed25519_pk_hex,
        &org_root_pk_hex,
        policy_tag,
        max_epoch,
        expires_at_ms,
    )?;
    let sig: Signature = org_root_sk.sign(&digest);
    Ok((
        org_root_pk_hex,
        format!("cert2:{max_epoch}:{expires_at_ms}:{}", hex::encode(sig.to_bytes())),
    ))
}

pub fn compute_org_invite_digest(
    address: &FsmpAddress,
    invite_pk_hex: &str,
    org_root_pk_hex: &str,
    policy_tag: &str,
    expires_at_ms: u64,
) -> Result<[u8; 32], IdentityError> {
    if !matches!(address, FsmpAddress::Organizational { .. }) {
        return Err(IdentityError::InvalidAddress(address.canonical()));
    }
    let canon = format!(
        "FSMP-ORG-INVITE-v1|{}|{}|{}|{}|{}",
        address.canonical(),
        invite_pk_hex.to_lowercase(),
        org_root_pk_hex.to_lowercase(),
        policy_tag,
        expires_at_ms
    );
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

pub fn compute_org_invite_v2_digest(
    address: &FsmpAddress,
    invite_pk_hex: &str,
    org_root_pk_hex: &str,
    policy_tag: &str,
    max_epoch: u64,
    expires_at_ms: u64,
) -> Result<[u8; 32], IdentityError> {
    if !matches!(address, FsmpAddress::Organizational { .. }) || max_epoch < 1 {
        return Err(IdentityError::InvalidAddress(address.canonical()));
    }
    let canon = format!(
        "FSMP-ORG-INVITE-v2|{}|{}|{}|{}|{}|{}",
        address.canonical(),
        invite_pk_hex.to_lowercase(),
        org_root_pk_hex.to_lowercase(),
        policy_tag,
        max_epoch,
        expires_at_ms
    );
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

pub fn compute_invite_bind_digest(
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    invite_pk_hex: &str,
) -> Result<[u8; 32], IdentityError> {
    if !matches!(address, FsmpAddress::Organizational { .. }) {
        return Err(IdentityError::InvalidAddress(address.canonical()));
    }
    let canon = format!(
        "FSMP-INVITE-BIND-v1|{}|{}|{}",
        address.canonical(),
        mailbox_ed25519_pk_hex.to_lowercase(),
        invite_pk_hex.to_lowercase()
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
    if !matches!(address, FsmpAddress::Organizational { .. }) || max_epoch < 1 {
        return Err(IdentityError::InvalidAddress(address.canonical()));
    }
    let canon = format!(
        "FSMP-INVITE-BIND-v2|{}|{}|{}|{}|{}",
        address.canonical(),
        mailbox_ed25519_pk_hex.to_lowercase(),
        invite_pk_hex.to_lowercase(),
        max_epoch,
        expires_at_ms
    );
    Ok(*blake3::hash(canon.as_bytes()).as_bytes())
}

pub fn issue_org_invite_grant(
    org_root_sk: &SigningKey,
    address: &FsmpAddress,
    invite_pk_hex: &str,
    policy_tag: &str,
    expires_at_ms: u64,
) -> Result<(String, String), IdentityError> {
    let org_root_pk_hex = hex::encode(org_root_sk.verifying_key().to_bytes());
    let digest = compute_org_invite_digest(
        address,
        invite_pk_hex,
        &org_root_pk_hex,
        policy_tag,
        expires_at_ms,
    )?;
    let sig: Signature = org_root_sk.sign(&digest);
    Ok((org_root_pk_hex, hex::encode(sig.to_bytes())))
}

pub fn issue_org_invite_grant_v2(
    org_root_sk: &SigningKey,
    address: &FsmpAddress,
    invite_pk_hex: &str,
    policy_tag: &str,
    max_epoch: u64,
    expires_at_ms: u64,
) -> Result<(String, String), IdentityError> {
    let org_root_pk_hex = hex::encode(org_root_sk.verifying_key().to_bytes());
    let digest = compute_org_invite_v2_digest(
        address,
        invite_pk_hex,
        &org_root_pk_hex,
        policy_tag,
        max_epoch,
        expires_at_ms,
    )?;
    let sig: Signature = org_root_sk.sign(&digest);
    Ok((org_root_pk_hex, hex::encode(sig.to_bytes())))
}

pub fn bind_org_invite_voucher(
    invite_sk: &SigningKey,
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    expires_at_ms: u64,
    grant_sig_hex: &str,
) -> Result<String, IdentityError> {
    let invite_pk_hex = hex::encode(invite_sk.verifying_key().to_bytes());
    let digest = compute_invite_bind_digest(address, mailbox_ed25519_pk_hex, &invite_pk_hex)?;
    let bind_sig: Signature = invite_sk.sign(&digest);
    Ok(format!(
        "invite1:{invite_pk_hex}:{expires_at_ms}:{}:{}",
        grant_sig_hex.to_lowercase(),
        hex::encode(bind_sig.to_bytes())
    ))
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
        grant_sig_hex.to_lowercase(),
        hex::encode(bind_sig.to_bytes())
    ))
}

fn verify_ed25519_hex(digest: &[u8; 32], pk_hex: &str, sig_hex: &str) -> Result<(), IdentityError> {
    let pk_bytes = hex::decode(pk_hex).map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
    let sig_bytes = hex::decode(sig_hex).map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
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
    org_root_pk_hex: &str,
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
            org_root_pk_hex,
            policy_tag,
            max_epoch,
            expires_at_ms,
        )?;
        verify_ed25519_hex(&digest, org_root_pk_hex, sig_hex)?;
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
            org_root_pk_hex,
            policy_tag,
            max_epoch,
            expires_at_ms,
        )?;
        verify_ed25519_hex(&grant_digest, org_root_pk_hex, grant_sig_hex)?;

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

    if let Some(rest) = clean_sig.strip_prefix("invite1:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 4 {
            return Err(IdentityError::InvalidSignature);
        }
        let invite_pk_hex = parts[0];
        let expires_at_ms: u64 = parts[1]
            .parse()
            .map_err(|_| IdentityError::InvalidSignature)?;
        if expires_at_ms == 0 {
            return Err(IdentityError::InvalidSignature);
        }
        let grant_sig_hex = parts[2];
        let bind_sig_hex = parts[3];

        let grant_digest = compute_org_invite_digest(
            address,
            invite_pk_hex,
            org_root_pk_hex,
            policy_tag,
            expires_at_ms,
        )?;
        verify_ed25519_hex(&grant_digest, org_root_pk_hex, grant_sig_hex)?;

        let bind_digest =
            compute_invite_bind_digest(address, mailbox_ed25519_pk_hex, invite_pk_hex)?;
        verify_ed25519_hex(&bind_digest, invite_pk_hex, bind_sig_hex)?;
        return Ok(OrgCertMeta {
            version: 1,
            max_epoch: None,
            expires_at_ms: Some(expires_at_ms),
        });
    }

    let digest = compute_org_cert_digest(address, mailbox_ed25519_pk_hex, org_root_pk_hex, policy_tag)?;
    verify_ed25519_hex(&digest, org_root_pk_hex, clean_sig)?;
    Ok(OrgCertMeta {
        version: 1,
        max_epoch: None,
        expires_at_ms: None,
    })
}

pub fn verify_org_delegation_cert(
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    org_root_pk_hex: &str,
    policy_tag: &str,
    org_cert_sig_hex: &str,
) -> Result<(), IdentityError> {
    verify_org_delegation_cert_meta(
        address,
        mailbox_ed25519_pk_hex,
        org_root_pk_hex,
        policy_tag,
        org_cert_sig_hex,
    )?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OrgMailboxRevocation {
    pub address: String,
    pub org_root_pk_hex: String,
    pub min_valid_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_ed25519_pk_hex: Option<String>,
    pub timestamp_ms: u64,
    pub sig_hex: String,
}

impl OrgMailboxRevocation {
    pub fn canonical_digest(
        address: &str,
        org_root_pk_hex: &str,
        min_valid_epoch: u64,
        revoked_ed25519_pk_hex: Option<&str>,
        timestamp_ms: u64,
    ) -> Result<[u8; 32], IdentityError> {
        let addr = FsmpAddress::parse(address)?;
        if !matches!(addr, FsmpAddress::Organizational { .. }) || min_valid_epoch < 2 {
            return Err(IdentityError::InvalidAddress(address.to_string()));
        }
        let revoked_norm = revoked_ed25519_pk_hex
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "*".to_string());
        let canon = format!(
            "FSMP-ORG-REVOKE-v1|{}|{}|{}|{}|{}",
            addr.canonical(),
            org_root_pk_hex.trim().to_ascii_lowercase(),
            min_valid_epoch,
            revoked_norm,
            timestamp_ms
        );
        Ok(*blake3::hash(canon.as_bytes()).as_bytes())
    }

    pub fn sign(
        org_root_sk: &SigningKey,
        address: &FsmpAddress,
        min_valid_epoch: u64,
        revoked_ed25519_pk_hex: Option<&str>,
        timestamp_ms: u64,
    ) -> Result<Self, IdentityError> {
        let org_root_pk_hex = hex::encode(org_root_sk.verifying_key().to_bytes());
        let revoked_norm = revoked_ed25519_pk_hex
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "*");
        let digest = Self::canonical_digest(
            &address.canonical(),
            &org_root_pk_hex,
            min_valid_epoch,
            revoked_norm.as_deref(),
            timestamp_ms,
        )?;
        let sig: Signature = org_root_sk.sign(&digest);
        Ok(Self {
            address: address.canonical(),
            org_root_pk_hex,
            min_valid_epoch,
            revoked_ed25519_pk_hex: revoked_norm,
            timestamp_ms,
            sig_hex: hex::encode(sig.to_bytes()),
        })
    }

    pub fn verify(&self) -> Result<(), IdentityError> {
        let digest = Self::canonical_digest(
            &self.address,
            &self.org_root_pk_hex,
            self.min_valid_epoch,
            self.revoked_ed25519_pk_hex.as_deref(),
            self.timestamp_ms,
        )?;
        verify_ed25519_hex(&digest, &self.org_root_pk_hex, &self.sig_hex)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NameClaim {
    pub address: String,
    pub ed25519_pk_hex: String,
    pub x25519_pk_hex: String,
    pub mlkem768_pk_hex: String,
    pub mailbox_tag_hex: String,
    pub policy_tag: String,
    pub epoch: u64,
    pub pow_nonce: u64,
    pub sig_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_root_pk_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_cert_sig_hex: Option<String>,
}

impl NameClaim {
    pub fn canonical_string(&self) -> Result<String, IdentityError> {
        let addr = FsmpAddress::parse(&self.address)?.canonical();
        Ok(format!(
            "FSMP-CLAIM-v1|{}|{}|{}|{}|{}|{}|{}|{}",
            addr,
            self.ed25519_pk_hex.to_lowercase(),
            self.x25519_pk_hex.to_lowercase(),
            self.mlkem768_pk_hex.to_lowercase(),
            self.mailbox_tag_hex.to_lowercase(),
            self.policy_tag,
            self.epoch,
            self.pow_nonce
        ))
    }

    pub fn claim_hash(&self) -> Result<[u8; 32], IdentityError> {
        let canon = self.canonical_string()?;
        Ok(*blake3::hash(canon.as_bytes()).as_bytes())
    }

    pub fn mine_and_sign(
        address: &FsmpAddress,
        signing_key: &SigningKey,
        x25519_pk: &[u8; 32],
        mlkem768_pk: &[u8],
        mailbox_tag: &[u8; 32],
        policy: &EnterprisePolicy,
        epoch: u64,
        difficulty_bits: u32,
    ) -> Result<Self, IdentityError> {
        let mut claim = Self {
            address: address.canonical(),
            ed25519_pk_hex: hex::encode(signing_key.verifying_key().to_bytes()),
            x25519_pk_hex: hex::encode(x25519_pk),
            mlkem768_pk_hex: hex::encode(mlkem768_pk),
            mailbox_tag_hex: hex::encode(mailbox_tag),
            policy_tag: policy.to_policy_tag(),
            epoch,
            pow_nonce: 0,
            sig_hex: String::new(),
            org_root_pk_hex: None,
            org_cert_sig_hex: None,
        };

        let prefix = format!(
            "FSMP-CLAIM-v1|{}|{}|{}|{}|{}|{}|{}|",
            claim.address,
            claim.ed25519_pk_hex,
            claim.x25519_pk_hex,
            claim.mlkem768_pk_hex,
            claim.mailbox_tag_hex,
            claim.policy_tag,
            claim.epoch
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

    pub fn with_org_cert(mut self, org_root_pk_hex: String, org_cert_sig_hex: String) -> Self {
        self.org_root_pk_hex = Some(org_root_pk_hex);
        self.org_cert_sig_hex = Some(org_cert_sig_hex);
        self
    }

    pub fn verify(&self, required_pow_bits: u32) -> Result<[u8; 32], IdentityError> {
        self.verify_at(required_pow_bits, None)
    }

    pub fn verify_at(
        &self,
        required_pow_bits: u32,
        now_ms: Option<u64>,
    ) -> Result<[u8; 32], IdentityError> {
        let addr = FsmpAddress::parse(&self.address)?;
        EnterprisePolicy::from_policy_tag(&self.policy_tag)?;
        let hash = self.claim_hash()?;
        if !has_leading_zero_bits(&hash, required_pow_bits) {
            return Err(IdentityError::InsufficientPow);
        }
        let pk_bytes =
            hex::decode(&self.ed25519_pk_hex).map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        let sig_bytes =
            hex::decode(&self.sig_hex).map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
        let tag_bytes = hex::decode(&self.mailbox_tag_hex)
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
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| IdentityError::InvalidSignature)?;

        let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| IdentityError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&hash, &sig)
            .map_err(|_| IdentityError::InvalidSignature)?;

        if self.org_root_pk_hex.is_some() || self.org_cert_sig_hex.is_some() {
            let root_pk = self
                .org_root_pk_hex
                .as_deref()
                .ok_or(IdentityError::InvalidSignature)?;
            let cert_sig = self
                .org_cert_sig_hex
                .as_deref()
                .ok_or(IdentityError::InvalidSignature)?;
            let meta = verify_org_delegation_cert_meta(
                &addr,
                &self.ed25519_pk_hex,
                root_pk,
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
        Ok(hash)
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
    let root = decode_hex32(&sth.root_hex)?;
    if sth.tree_size == 0 && root != kt_empty_root() {
        return Err(IdentityError::InvalidKtProof(
            "empty KT tree root mismatch".to_string(),
        ));
    }
    let canon = format!(
        "FSMP-KT-STH-v1|{}|{}|{}",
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
    if sth.tree_size == 0 || proof.tree_size != sth.tree_size || proof.leaf_index >= sth.tree_size
    {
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
    fn parses_personal_and_organizational_addresses() {
        let p1 = FsmpAddress::parse("P:Alice").unwrap();
        assert_eq!(p1.canonical(), "p:alice");
        assert_eq!(p1.to_bridge_email(), "alice@p.fsmp");

        let p2 = FsmpAddress::parse("p:caio#vela42").unwrap();
        assert_eq!(p2.canonical(), "p:caio#vela42");
        assert_eq!(p2.to_bridge_email(), "caio.vela42@p.fsmp");

        let o1 = FsmpAddress::parse("o:Bob@Acme").unwrap();
        assert_eq!(o1.canonical(), "o:bob@acme");
        assert_eq!(o1.to_bridge_email(), "bob@acme.o.fsmp");
    }

    #[test]
    fn thunderbird_bridge_mapping_distinguishes_fsmp_vs_legacy() {
        assert_eq!(
            parse_bridge_recipient("alice@p.fsmp").unwrap(),
            RouteTarget::Native(FsmpAddress::parse("p:alice").unwrap())
        );
        assert_eq!(
            parse_bridge_recipient("caio.vela42@p.fsmp").unwrap(),
            RouteTarget::Native(FsmpAddress::parse("p:caio#vela42").unwrap())
        );
        assert_eq!(
            parse_bridge_recipient("bob@acme.o.fsmp").unwrap(),
            RouteTarget::Native(FsmpAddress::parse("o:bob@acme").unwrap())
        );
        assert_eq!(
            parse_bridge_recipient("notaio@studiolegale.it").unwrap(),
            RouteTarget::LegacySmtpBridge("notaio@studiolegale.it".to_string())
        );
    }

    #[test]
    fn mines_and_verifies_name_claim_pow() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let mbox_tag = derive_mailbox_tag(&sk.verifying_key().to_bytes());
        let addr = FsmpAddress::parse("p:alice").unwrap();
        let claim = NameClaim::mine_and_sign(
            &addr,
            &sk,
            &[1u8; 32],
            &[2u8; 1184],
            &mbox_tag,
            &EnterprisePolicy::ModelAPureZk,
            1,
            10,
        )
        .unwrap();

        assert!(claim.verify(10).is_ok());
    }

    #[test]
    fn mines_and_verifies_org_root_and_delegation_cert() {
        let org_sk = SigningKey::from_bytes(&[9u8; 32]);
        let org_claim =
            OrgRootClaim::mine_and_sign("acme-corp", &org_sk, "model-a", 1, 10).unwrap();
        assert!(org_claim.verify(10).is_ok());

        let emp_sk = SigningKey::from_bytes(&[11u8; 32]);
        let emp_mbox_tag = derive_mailbox_tag(&emp_sk.verifying_key().to_bytes());
        let emp_addr = FsmpAddress::parse("o:info@acme-corp").unwrap();
        let emp_pk_hex = hex::encode(emp_sk.verifying_key().to_bytes());
        let (root_pk_hex, cert_sig_hex) =
            sign_org_delegation_cert(&org_sk, &emp_addr, &emp_pk_hex, "model-a").unwrap();

        let claim = NameClaim::mine_and_sign(
            &emp_addr,
            &emp_sk,
            &[1u8; 32],
            &[2u8; 1184],
            &emp_mbox_tag,
            &EnterprisePolicy::ModelAPureZk,
            1,
            10,
        )
        .unwrap()
        .with_org_cert(root_pk_hex, cert_sig_hex);
        assert!(claim.verify(10).is_ok());

        let mut tampered = claim;
        tampered.policy_tag = "model-b:2-of-3:00:00".to_string();
        assert!(tampered.verify(10).is_err());
    }

    #[test]
    fn verifies_two_hop_org_invite_voucher_and_rejects_tamper() {
        let org_sk = SigningKey::from_bytes(&[21u8; 32]);
        let invite_sk = SigningKey::from_bytes(&[22u8; 32]);
        let emp_sk = SigningKey::from_bytes(&[23u8; 32]);

        let addr = FsmpAddress::parse("o:laura@acme-corp").unwrap();
        let invite_pk_hex = hex::encode(invite_sk.verifying_key().to_bytes());
        let emp_pk_hex = hex::encode(emp_sk.verifying_key().to_bytes());
        let emp_mbox_tag = derive_mailbox_tag(&emp_sk.verifying_key().to_bytes());
        let expires_ms = 2_000_000_000_000u64;

        let (root_pk_hex, grant_sig_hex) =
            issue_org_invite_grant(&org_sk, &addr, &invite_pk_hex, "model-a", expires_ms).unwrap();
        let chained_cert =
            bind_org_invite_voucher(&invite_sk, &addr, &emp_pk_hex, expires_ms, &grant_sig_hex)
                .unwrap();

        let claim = NameClaim::mine_and_sign(
            &addr,
            &emp_sk,
            &[1u8; 32],
            &[2u8; 1184],
            &emp_mbox_tag,
            &EnterprisePolicy::ModelAPureZk,
            1,
            10,
        )
        .unwrap()
        .with_org_cert(root_pk_hex, chained_cert);
        assert!(claim.verify(10).is_ok());

        let mut spoofed = claim;
        spoofed.address = "o:admin@acme-corp".to_string();
        assert!(spoofed.verify(10).is_err());
    }

    #[test]
    fn syllables_are_all_4_chars_unique_and_parse_roundtrip() {
        assert_eq!(SYLLABLES.len(), 64);
        let mut seen = std::collections::HashSet::new();
        for syl in SYLLABLES {
            assert_eq!(syl.len(), 4, "syllable `{syl}` must be exactly 4 ASCII chars");
            assert!(syl.is_ascii() && syl.bytes().all(|b| b.is_ascii_lowercase()));
            assert!(seen.insert(syl), "duplicate syllable `{syl}`");
        }

        let sk = SigningKey::from_bytes(&[77u8; 32]);
        let pk_bytes = sk.verifying_key().to_bytes();
        let tag = derive_mnemonic_tag(&pk_bytes);
        assert_eq!(tag.len(), 6);
        let bridged = format!("alice.{tag}@p.fsmp");
        let parsed = parse_bridge_recipient(&bridged).unwrap();
        assert_eq!(
            parsed,
            RouteTarget::Native(FsmpAddress::parse(&format!("p:alice#{tag}")).unwrap())
        );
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
            return if complete { Vec::new() } else { vec![kt_mth(leaves)] };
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
    fn cert2_invite2_revocation_and_confusable_skeletons() {
        let org_sk = SigningKey::from_bytes(&[31u8; 32]);
        let emp_sk = SigningKey::from_bytes(&[32u8; 32]);
        let inv_sk = SigningKey::from_bytes(&[33u8; 32]);
        let addr = FsmpAddress::parse("o:bob.rossi@acme-corp").unwrap();
        let emp_pk = hex::encode(emp_sk.verifying_key().to_bytes());
        let emp_mbox_tag = derive_mailbox_tag(&emp_sk.verifying_key().to_bytes());
        let inv_pk = hex::encode(inv_sk.verifying_key().to_bytes());

        let (root_pk, cert2) =
            sign_org_delegation_cert_v2(&org_sk, &addr, &emp_pk, "model-a", 2, 1_900_000_000_000)
                .unwrap();
        let c_ok = NameClaim::mine_and_sign(
            &addr,
            &emp_sk,
            &[1u8; 32],
            &[2u8; 1184],
            &emp_mbox_tag,
            &EnterprisePolicy::ModelAPureZk,
            2,
            8,
        )
        .unwrap()
        .with_org_cert(root_pk.clone(), cert2.clone());
        assert!(c_ok.verify(8).is_ok());

        let c_exceeds = NameClaim::mine_and_sign(
            &addr,
            &emp_sk,
            &[1u8; 32],
            &[2u8; 1184],
            &emp_mbox_tag,
            &EnterprisePolicy::ModelAPureZk,
            3,
            8,
        )
        .unwrap()
        .with_org_cert(root_pk, cert2);
        assert!(c_exceeds.verify(8).is_err());

        let (rpk2, grant2) = issue_org_invite_grant_v2(
            &org_sk,
            &addr,
            &inv_pk,
            "model-a",
            1,
            1_950_000_000_000,
        )
        .unwrap();
        let inv2_cert =
            bind_org_invite_voucher_v2(&inv_sk, &addr, &emp_pk, 1, 1_950_000_000_000, &grant2)
                .unwrap();
        let c_inv = NameClaim::mine_and_sign(
            &addr,
            &emp_sk,
            &[1u8; 32],
            &[2u8; 1184],
            &emp_mbox_tag,
            &EnterprisePolicy::ModelAPureZk,
            1,
            8,
        )
        .unwrap()
        .with_org_cert(rpk2, inv2_cert);
        assert!(c_inv.verify(8).is_ok());

        let rev = OrgMailboxRevocation::sign(&org_sk, &addr, 3, Some(&emp_pk), 1_750_000_000_000)
            .unwrap();
        assert!(rev.verify().is_ok());
        let mut bad_rev = rev;
        bad_rev.min_valid_epoch = 2;
        assert!(bad_rev.verify().is_err());

        assert_eq!(
            confusable_address_skeleton(&FsmpAddress::parse("p:alice.smith").unwrap()),
            confusable_address_skeleton(&FsmpAddress::parse("p:alice_smith").unwrap())
        );
        assert_eq!(
            confusable_org_skeleton("acme-corp").unwrap(),
            confusable_org_skeleton("acme_corp").unwrap()
        );
        assert_ne!(
            confusable_org_skeleton("acme.it").unwrap(),
            confusable_org_skeleton("acmeit").unwrap()
        );
    }

    #[test]
    fn kt_sth_inclusion_and_rfc6962_consistency_proofs() {
        let kt_sk = SigningKey::from_bytes(&[88u8; 32]);
        let kt_pk_hex = hex::encode(kt_sk.verifying_key().to_bytes());
        let mut entries = Vec::new();
        let mut leaves = Vec::new();
        for i in 0u64..13 {
            let entry = KtLogEntryMeta {
                entry_type: "claim".to_string(),
                subject: format!("p:user{i}"),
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
            let canon = format!("FSMP-KT-STH-v1|{size}|{root_hex}|{ts}");
            let sig = kt_sk.sign(blake3::hash(canon.as_bytes()).as_bytes());
            let sth = SignedTreeHead {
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
                assert!(
                    verify_kt_consistency_proof(
                        m as u64,
                        n as u64,
                        &sths[m - 1].root_hex,
                        &sths[n - 1].root_hex,
                        &proof,
                    )
                    .is_ok(),
                    "failed consistency proof m={m}, n={n}"
                );
            }
        }
        let proof_3_10: Vec<String> = kt_subproof(3, &leaves[..10], true)
            .into_iter()
            .map(hex::encode)
            .collect();
        assert!(verify_kt_consistency_proof(
            3,
            10,
            &sths[1].root_hex,
            &sths[9].root_hex,
            &proof_3_10,
        )
        .is_err());
    }

    #[test]
    fn audit_rejects_unbound_mailbox_tag_zero_invite_and_detects_homoglyphs() {
        let sk = SigningKey::from_bytes(&[71u8; 32]);
        let addr = FsmpAddress::parse("p:alice").unwrap();
        let bogus_claim = NameClaim::mine_and_sign(
            &addr,
            &sk,
            &[1u8; 32],
            &[2u8; 1184],
            &[99u8; 32],
            &EnterprisePolicy::ModelAPureZk,
            1,
            8,
        )
        .unwrap();
        assert!(bogus_claim.verify(8).is_err());

        let org_sk = SigningKey::from_bytes(&[72u8; 32]);
        let inv_sk = SigningKey::from_bytes(&[73u8; 32]);
        let emp_sk = SigningKey::from_bytes(&[74u8; 32]);
        let oaddr = FsmpAddress::parse("o:carol@acme-corp").unwrap();
        let inv_pk = hex::encode(inv_sk.verifying_key().to_bytes());
        let emp_pk = hex::encode(emp_sk.verifying_key().to_bytes());
        let (_, cert_zero) = sign_org_delegation_cert_v2(&org_sk, &oaddr, &emp_pk, "model-a", 1, 0).unwrap();
        let ok_meta = verify_org_delegation_cert_meta(
            &oaddr,
            &emp_pk,
            &hex::encode(org_sk.verifying_key().to_bytes()),
            "model-a",
            &cert_zero,
        )
        .unwrap();
        assert_eq!(ok_meta.expires_at_ms, None);
        assert!(sign_org_delegation_cert_v2(&org_sk, &oaddr, &emp_pk, "model-a", 0, 0).is_err());
        let cert_bad_epoch = format!("cert2:0:0:{}", "aa".repeat(64));
        assert!(verify_org_delegation_cert_meta(
            &oaddr,
            &emp_pk,
            &hex::encode(org_sk.verifying_key().to_bytes()),
            "model-a",
            &cert_bad_epoch,
        )
        .is_err());

        let (_, grant_zero) = issue_org_invite_grant_v2(&org_sk, &oaddr, &inv_pk, "model-a", 1, 0).unwrap();
        let cert_zero = bind_org_invite_voucher_v2(&inv_sk, &oaddr, &emp_pk, 1, 0, &grant_zero).unwrap();
        assert!(verify_org_delegation_cert_meta(
            &oaddr,
            &emp_pk,
            &hex::encode(org_sk.verifying_key().to_bytes()),
            "model-a",
            &cert_zero
        )
        .is_err());

        assert_eq!(label_skeleton("al1ce0"), label_skeleton("allceo"));
        assert_eq!(label_skeleton("arnanda"), label_skeleton("amanda"));
        assert!(FsmpAddress::parse("o:alice@a..b").is_err());
    }
}
