use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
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
            if !is_valid_label(handle) || !is_valid_label(org) {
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

fn is_valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
        && !s.starts_with('.')
        && !s.ends_with('.')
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
    "sena", "sila", "sole", "soma", "stela", "tala", "tema", "toga", "toro", "vela", "vena", "vera",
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
        vk.verify(&hash, &sig)
            .map_err(|_| IdentityError::InvalidSignature)?;
        Ok(hash)
    }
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
    vk.verify(digest, &sig)
        .map_err(|_| IdentityError::InvalidSignature)
}

pub fn verify_org_delegation_cert(
    address: &FsmpAddress,
    mailbox_ed25519_pk_hex: &str,
    org_root_pk_hex: &str,
    policy_tag: &str,
    org_cert_sig_hex: &str,
) -> Result<(), IdentityError> {
    if let Some(rest) = org_cert_sig_hex.strip_prefix("invite1:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() != 4 {
            return Err(IdentityError::InvalidSignature);
        }
        let invite_pk_hex = parts[0];
        let expires_at_ms: u64 = parts[1]
            .parse()
            .map_err(|_| IdentityError::InvalidSignature)?;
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
        return verify_ed25519_hex(&bind_digest, invite_pk_hex, bind_sig_hex);
    }

    let digest = compute_org_cert_digest(address, mailbox_ed25519_pk_hex, org_root_pk_hex, policy_tag)?;
    verify_ed25519_hex(&digest, org_root_pk_hex, org_cert_sig_hex)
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
        let addr = FsmpAddress::parse(&self.address)?;
        let hash = self.claim_hash()?;
        if !has_leading_zero_bits(&hash, required_pow_bits) {
            return Err(IdentityError::InsufficientPow);
        }
        let pk_bytes =
            hex::decode(&self.ed25519_pk_hex).map_err(|e| IdentityError::InvalidHex(e.to_string()))?;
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
        vk.verify(&hash, &sig)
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
            verify_org_delegation_cert(
                &addr,
                &self.ed25519_pk_hex,
                root_pk,
                &self.policy_tag,
                cert_sig,
            )?;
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
        let addr = FsmpAddress::parse("p:alice").unwrap();
        let claim = NameClaim::mine_and_sign(
            &addr,
            &sk,
            &[1u8; 32],
            &[2u8; 1184],
            &[3u8; 32],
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
        let emp_addr = FsmpAddress::parse("o:info@acme-corp").unwrap();
        let emp_pk_hex = hex::encode(emp_sk.verifying_key().to_bytes());
        let (root_pk_hex, cert_sig_hex) =
            sign_org_delegation_cert(&org_sk, &emp_addr, &emp_pk_hex, "model-a").unwrap();

        let claim = NameClaim::mine_and_sign(
            &emp_addr,
            &emp_sk,
            &[1u8; 32],
            &[2u8; 1184],
            &[3u8; 32],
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
            &[3u8; 32],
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
}
