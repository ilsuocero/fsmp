use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    XChaCha20Poly1305, XNonce,
};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use fips203::{
    ml_kem_768,
    traits::{KeyGen, SerDes},
};
use fsmp_crdt::{
    CrdtMutation, DeviceGrant, EncryptedCrdtOp, Folder, MailboxCrdtEngine, StoredAttachmentMeta,
    StoredMessage, SyncedPrekeySeed,
};
use fsmp_identity::{
    derive_domain_tag4, hrw_rank_relays, parse_bridge_recipient, sign_org_delegation_cert_v2,
    verify_kt_consistency_proof, verify_kt_inclusion_proof, verify_kt_sth, verify_merkle_proof,
    AddressRedirect, DomainMode, DomainRootClaim, EnterprisePolicy, FsmpAddress, FsmpDomain,
    InclusionProof, KtInclusionProof, MailboxClaim, RelayCandidate, RouteTarget, SignedTreeHead,
};
use fsmp_recovery::{split_secret, VerifiableShare};
use fsmp_wire::{
    blake3_hash, compute_content_digest, derive_org_escrow_xwing, generate_xwing_seed96,
    mine_blob_stamp, open_asymmetric_frame_any_key, pack_cover_frame, pack_crdt_frame,
    seal_envelope_with_kind, sign_delivery_receipt, sign_prekey_record, sign_relay_auth,
    unpack_crdt_frame, verify_prekey_record, verify_sender_claim_binding, xwing_from_seed96,
    AuthMode, EnvelopeContent, FrameKind, PrekeyPublicRecord, WireError, XWingKeyPair,
    CRDT_MAX_CBOR, FRAME_SIZE, MAX_TOTAL_ATTACHMENT_BYTES,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{RwLock, Semaphore};
use tokio::task::JoinSet;
use tracing::{info, warn};
use uuid::Uuid;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};

pub const BOOTSTRAP_SEED_SLOT_CAPACITY: usize = 8;
pub const DEFAULT_BOOTSTRAP_RELAYS_CSV: &str =
    "https://fsmp.costadelgrillo.com,https://fsmp.narrasite.com";
pub const DEFAULT_BOOTSTRAP_RELAYS: &[&str] = &[
    "https://fsmp.costadelgrillo.com",
    "https://fsmp.narrasite.com",
];

const SENTINEL_BODY_MIME: &str = "application/x.fsmp-body-markdown";
const SENTINEL_MANIFEST_MIME: &str = "application/x.fsmp-manifest+json";
const MAX_FANOUT_RELAYS: usize = 3;
const MAX_KNOWN_RELAYS: usize = 16;
const MAX_ATTACHMENT_LOCATORS: usize = 105;
const MAX_SENTINEL_MANIFEST_BYTES: usize = 256 * 1024;
const UNDECRYPTABLE_GRACE_MS: u64 = 300_000;
const BLOB_UPLOAD_CONCURRENCY: usize = 6;
const BLOB_UPLOAD_MAX_ATTEMPTS: u32 = 3;
const FRAME_POST_MAX_ATTEMPTS: u32 = 2;

fn is_valid_locator_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_non_public_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224
}

fn is_non_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_non_public_ipv4(v4),
        std::net::IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_public_ipv4(v4);
            }
            if let Some(v4) = v6.to_ipv4() {
                return is_non_public_ipv4(v4);
            }
            let s = v6.segments();
            // ULA fc00::/7
            if (s[0] & 0xfe00) == 0xfc00 {
                return true;
            }
            // Link-local fe80::/10
            if (s[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // NAT64 64:ff9b::/96
            if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0
            {
                let v4 = std::net::Ipv4Addr::new(
                    (s[6] >> 8) as u8,
                    s[6] as u8,
                    (s[7] >> 8) as u8,
                    s[7] as u8,
                );
                return is_non_public_ipv4(v4);
            }
            // 6to4 2002::/16
            if s[0] == 0x2002 {
                let v4 = std::net::Ipv4Addr::new(
                    (s[1] >> 8) as u8,
                    s[1] as u8,
                    (s[2] >> 8) as u8,
                    s[2] as u8,
                );
                return is_non_public_ipv4(v4);
            }
            // Teredo 2001:0000::/32 or documentation 2001:0db8::/32
            if s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0db8) {
                return true;
            }
            // Discard 100::/64
            if s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0 {
                return true;
            }
            false
        }
    }
}

struct ValidatedEndpoint {
    clean_url: String,
    host: String,
    pinned_addr: Option<std::net::SocketAddr>,
}

async fn validate_remote_endpoint(
    raw_url: &str,
    allow_private: bool,
    is_direct_p2p: bool,
) -> Result<ValidatedEndpoint, String> {
    let clean = raw_url.trim().trim_end_matches('/').to_string();
    let parsed = reqwest::Url::parse(&clean).map_err(|_| "invalid endpoint URL".to_string())?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("unsupported endpoint scheme".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("endpoint URL must not contain credentials".to_string());
    }
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| "endpoint URL missing host".to_string())?;
    let host = host_raw
        .trim_matches(|c| c == '[' || c == ']')
        .to_ascii_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(0);
    if is_direct_p2p && matches!(port, 7780 | 1143 | 1025) {
        return Err("blocked local daemon port on direct endpoint".to_string());
    }
    let mut pinned_addr: Option<std::net::SocketAddr> = None;
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        if !allow_private && is_non_public_ip(ip) {
            return Err(format!("blocked non-public IP endpoint {host}"));
        }
    } else if !allow_private {
        if host == "localhost" || host.ends_with(".local") || host.ends_with(".internal") {
            return Err(format!("blocked private/local host {host}"));
        }
        let addrs = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?;
        let mut any = false;
        for addr in addrs {
            any = true;
            if is_non_public_ip(addr.ip()) {
                return Err(format!("blocked DNS resolution to private IP for {host}"));
            }
            if pinned_addr.is_none() {
                pinned_addr = Some(addr);
            }
        }
        if !any {
            return Err(format!("no addresses resolved for {host}"));
        }
    } else if is_direct_p2p {
        let mut addrs = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| format!("DNS resolution failed for {host}: {e}"))?;
        pinned_addr = Some(
            addrs
                .next()
                .ok_or_else(|| format!("no addresses resolved for {host}"))?,
        );
    }
    Ok(ValidatedEndpoint {
        clean_url: clean,
        host,
        pinned_addr,
    })
}

fn is_verified_same_org(
    my_addr: &FsmpAddress,
    my_org_root_pk_hex: Option<&str>,
    sender_addr: &FsmpAddress,
    sender_domain_pk_hex: Option<&str>,
    sender_has_org_cert: bool,
) -> bool {
    if !sender_has_org_cert {
        return false;
    }
    match (my_org_root_pk_hex, sender_domain_pk_hex) {
        (Some(my_pk), Some(sender_pk)) => {
            !my_pk.trim().is_empty()
                && my_addr
                    .domain_str()
                    .eq_ignore_ascii_case(&sender_addr.domain_str())
                && my_pk.trim().eq_ignore_ascii_case(sender_pk.trim())
        }
        _ => false,
    }
}

fn is_transient_http_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
        || status == reqwest::StatusCode::REQUEST_TIMEOUT
        || status == reqwest::StatusCode::TOO_MANY_REQUESTS
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OverflowManifest {
    body_markdown: String,
    attachments: Vec<fsmp_wire::AttachmentPointer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CrdtOverflowPtr {
    fsmp_crdt_blob_v1: bool,
    k_blob: [u8; 32],
    locators: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct DaemonConfig {
    pub address: FsmpAddress,
    pub relay_urls: Vec<String>,
    pub relay_resolve: Vec<String>,
    pub data_dir: PathBuf,
    pub self_sync_seed: [u8; 32],
    pub claim_pow_bits: u32,
    pub stamp_pow_bits: u32,
    pub org_policy_mode: String,
    #[allow(dead_code)]
    pub http_addr: String,
    pub imap_addr: String,
    pub smtp_addr: String,
    pub cover_traffic_secs: u64,
    pub org_cert: Option<(String, String)>,
    pub org_root_seed: Option<[u8; 32]>,
    pub claim_epoch: u64,
    pub local_password: Option<String>,
    pub p2p_blobs_dir: PathBuf,
    pub direct_endpoint: Option<String>,
    pub default_inbound_policy: String,
}

#[derive(Clone, Debug)]
pub struct OutgoingAttachment {
    pub filename: String,
    pub mime_type: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CachedVerifiedClaim {
    pub claim: MailboxClaim,
    pub verified_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinnedRelaySth {
    pub relay_kt_pk_hex: String,
    pub tree_size: u64,
    pub root_hex: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinnedOrgRoot {
    pub org_root_pk_hex: String,
    pub epoch: u64,
    pub anchor_tier: String,
    #[serde(default)]
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdsConflictAlert {
    pub conflict_type: String,
    pub domain: String,
    pub subject: String,
    pub local_hash_hex: String,
    pub remote_hash_hex: String,
    pub relay_url: String,
    pub details: String,
    pub detected_at_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayDomainLookupResponse {
    domain_claim: DomainRootClaim,
    claim_hash_hex: String,
    #[serde(default)]
    anchor_tier: Option<String>,
    #[serde(default)]
    domains_sth: Option<SignedTreeHead>,
    #[serde(default)]
    domains_kt_proof: Option<KtInclusionProof>,
    #[allow(dead_code)]
    #[serde(default)]
    sth: Option<SignedTreeHead>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayClaimResponse {
    #[allow(dead_code)]
    status: String,
    claim_hash_hex: String,
    proof: InclusionProof,
    #[serde(default)]
    domain_claim: Option<DomainRootClaim>,
    #[serde(default)]
    sth: Option<SignedTreeHead>,
    #[serde(default)]
    kt_proof: Option<KtInclusionProof>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayBucketEntry {
    claim: MailboxClaim,
    claim_hash_hex: String,
    proof: InclusionProof,
    #[serde(default)]
    kt_proof: Option<KtInclusionProof>,
    #[serde(default)]
    redirect: Option<AddressRedirect>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayBucketResponse {
    #[serde(default)]
    domain_claim: Option<DomainRootClaim>,
    #[serde(default)]
    anchor_tier: Option<String>,
    #[serde(default)]
    sth: Option<SignedTreeHead>,
    entries: Vec<RelayBucketEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayKtConsistencyResponse {
    proof: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayOpenDomainSummary {
    pub domain: String,
    pub domain_pk_hex: String,
    pub mode: String,
    pub status: String,
    pub anchor_tier: String,
    pub default_policy_tag: String,
    pub origin_relay_pk_hex: String,
    #[serde(default)]
    pub tree_size: u64,
    #[serde(default)]
    pub mailbox_count: u64,
    #[serde(default)]
    pub created_at_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayDomainsListResponse {
    #[serde(default)]
    domains: Vec<RelayOpenDomainSummary>,
    #[serde(default)]
    sth: Option<SignedTreeHead>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayBindResponse {
    domain_pk_hex: String,
    cds_bind_sig_hex: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayConflictsApiResponse {
    #[serde(default)]
    conflicts: Vec<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayPrekeyFetchResponse {
    #[serde(default)]
    prekey: Option<PrekeyPublicRecord>,
    #[serde(default)]
    signed_fallback: Option<PrekeyPublicRecord>,
}

const MAX_CLIENT_CLAIM_POW_BITS: u32 = 20;
const MAX_CLIENT_STAMP_POW_BITS: u32 = 18;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RelayMeshMetric {
    pub url: String,
    pub rtt_ms: Option<u64>,
    pub region: String,
    pub subnet_key: String,
    pub healthy: bool,
    pub role: String,
}

fn normalize_macro_region(raw: Option<&str>) -> String {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some(r @ ("eu" | "na" | "sa" | "ap" | "af" | "oc")) => r.to_string(),
        _ => "unknown".to_string(),
    }
}

fn relay_subnet_key(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| {
            let h = u.host_str()?;
            if let Ok(std::net::IpAddr::V4(v4)) = h.parse::<std::net::IpAddr>() {
                let [a, b, c, _] = v4.octets();
                Some(format!("ipv4:{a}.{b}.{c}.0/24"))
            } else {
                Some(format!("host:{}", h.to_ascii_lowercase()))
            }
        })
        .unwrap_or_else(|| format!("host:{}", url.to_ascii_lowercase()))
}

/// Small-World topology selector: picks `nearest_count` (typically 3) lowest-RTT
/// healthy relays across distinct /24 (or host) subnets, plus 1 fastest healthy
/// bridge for every other known macro-region/continent (`eu|na|sa|ap|af|oc`).
pub fn select_small_world_relays(
    metrics: &[RelayMeshMetric],
    nearest_count: usize,
) -> (Vec<RelayMeshMetric>, Vec<String>) {
    let mut measured: Vec<RelayMeshMetric> = metrics
        .iter()
        .filter(|m| m.healthy && m.rtt_ms.is_some())
        .cloned()
        .collect();
    measured.sort_by(|a, b| a.rtt_ms.cmp(&b.rtt_ms).then_with(|| a.url.cmp(&b.url)));

    let mut unprobed: Vec<RelayMeshMetric> = metrics
        .iter()
        .filter(|m| m.healthy && m.rtt_ms.is_none())
        .cloned()
        .collect();
    unprobed.sort_by(|a, b| a.url.cmp(&b.url));

    let mut selected: Vec<RelayMeshMetric> = Vec::new();
    let mut selected_urls: HashSet<String> = HashSet::new();
    let mut used_subnets: HashSet<String> = HashSet::new();
    let mut covered_regions: HashSet<String> = HashSet::new();

    for m in &measured {
        if selected.len() >= nearest_count {
            break;
        }
        if used_subnets.contains(&m.subnet_key) {
            continue;
        }
        let mut entry = m.clone();
        entry.role = "nearest".to_string();
        used_subnets.insert(entry.subnet_key.clone());
        if entry.region != "unknown" {
            covered_regions.insert(entry.region.clone());
        }
        selected_urls.insert(entry.url.clone());
        selected.push(entry);
    }

    for m in &measured {
        if selected.len() >= nearest_count {
            break;
        }
        if selected_urls.contains(&m.url) {
            continue;
        }
        let mut entry = m.clone();
        entry.role = "nearest".to_string();
        if entry.region != "unknown" {
            covered_regions.insert(entry.region.clone());
        }
        selected_urls.insert(entry.url.clone());
        selected.push(entry);
    }

    for m in &measured {
        if selected_urls.contains(&m.url)
            || m.region == "unknown"
            || covered_regions.contains(&m.region)
        {
            continue;
        }
        let mut entry = m.clone();
        entry.role = "continent-bridge".to_string();
        covered_regions.insert(entry.region.clone());
        selected_urls.insert(entry.url.clone());
        selected.push(entry);
    }

    for m in &unprobed {
        if selected.len() >= nearest_count {
            break;
        }
        if selected_urls.contains(&m.url) {
            continue;
        }
        let mut entry = m.clone();
        entry.role = "nearest".to_string();
        selected_urls.insert(entry.url.clone());
        selected.push(entry);
    }

    let mut ordered_urls: Vec<String> = selected.iter().map(|m| m.url.clone()).collect();
    let mut full_metrics: Vec<RelayMeshMetric> = selected;
    for m in metrics {
        if !selected_urls.contains(&m.url) {
            ordered_urls.push(m.url.clone());
            let mut backup = m.clone();
            backup.role = "backup".to_string();
            full_metrics.push(backup);
        }
    }
    (full_metrics, ordered_urls)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayHealthResponse {
    claim_pow_bits: Option<u32>,
    #[allow(dead_code)]
    domain_pow_bits: Option<u32>,
    stamp_pow_bits: Option<u32>,
    relay_kt_pk_hex: Option<String>,
    #[serde(default)]
    region: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayPeersResponse {
    peers: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayPullFrame {
    #[serde(default)]
    seq: Option<u64>,
    #[serde(default)]
    live_token: Option<String>,
    #[serde(default)]
    lane: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    frame_kind: u8,
    data_base64: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayPullResponse {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    next_cursor: u64,
    frames: Vec<RelayPullFrame>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RelayPresenceResponse {
    #[allow(dead_code)]
    online: bool,
    #[serde(default)]
    direct_endpoint: Option<String>,
    #[allow(dead_code)]
    #[serde(default)]
    live_relay_ready: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    IngestedNew,
    HandledNoOp,
    Undecryptable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalPrekeyEntry {
    pub prekey_id: u32,
    pub kind: String,
    pub x25519_sk: [u8; 32],
    #[serde(default)]
    pub ml_d: [u8; 32],
    #[serde(default)]
    pub ml_z: [u8; 32],
    pub x25519_pk: [u8; 32],
    pub mlkem_dk: Vec<u8>,
    pub mlkem_ek: Vec<u8>,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    #[serde(default)]
    pub published: bool,
}

impl LocalPrekeyEntry {
    fn to_xwing_kp(&self) -> Result<XWingKeyPair, WireError> {
        XWingKeyPair::from_bytes(self.x25519_sk, self.mlkem_dk.clone(), self.mlkem_ek.clone())
    }

    fn to_synced_seed(&self) -> SyncedPrekeySeed {
        SyncedPrekeySeed {
            prekey_id: self.prekey_id,
            kind: self.kind.clone(),
            x25519_sk: self.x25519_sk,
            ml_d: self.ml_d,
            ml_z: self.ml_z,
            created_at_ms: self.created_at_ms,
            expires_at_ms: self.expires_at_ms,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalPrekeyVault {
    pub next_prekey_id: u32,
    #[serde(default)]
    pub signed_prekeys: Vec<LocalPrekeyEntry>,
    #[serde(default)]
    pub one_time_prekeys: Vec<LocalPrekeyEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedDevice {
    device_id: [u8; 8],
    device_sk: [u8; 32],
    #[serde(default)]
    created_at_ms: Option<u64>,
    #[serde(default)]
    grant: Option<DeviceGrant>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PersistedSyncState {
    #[serde(default)]
    mail_cursor: u64,
    #[serde(default)]
    crdt_cursor: u64,
    #[serde(default)]
    mail_cursors_by_relay: HashMap<String, u64>,
    #[serde(default)]
    crdt_cursors_by_relay: HashMap<String, u64>,
    #[serde(default)]
    verified_claims: HashMap<String, CachedVerifiedClaim>,
    #[serde(default)]
    pinned_relay_sths: HashMap<String, PinnedRelaySth>,
    #[serde(default)]
    pinned_org_roots: HashMap<String, PinnedOrgRoot>,
    #[serde(default)]
    cds_conflicts: Vec<CdsConflictAlert>,
    crdt: MailboxCrdtEngine,
    #[serde(default)]
    legacy_outbox: Vec<LegacyOutboxItem>,
    #[serde(default)]
    inbound_policy: Option<String>,
    #[serde(default)]
    issued_pass_commitments: HashSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegacyOutboxItem {
    pub msg_id: String,
    pub to: String,
    pub subject: String,
    pub queued_at_utc: String,
}

pub struct AppState {
    pub config: DaemonConfig,
    pub http: reqwest::Client,
    pub master_sk: SigningKey,
    pub xwing_kp: XWingKeyPair,
    pub policy: EnterprisePolicy,
    #[allow(dead_code)]
    pub model_b_trustee_shares: Vec<VerifiableShare>,
    pub sync_key: [u8; 32],
    pub mailbox_tag: [u8; 32],
    pub crdt_auth_sk: SigningKey,
    pub crdt_sync_tag: [u8; 32],
    pub device_id: [u8; 8],
    pub device_sk: SigningKey,
    pub mnemonic_tag: String,
    pub merkle_root: RwLock<Option<String>>,
    pub crdt: RwLock<MailboxCrdtEngine>,
    pub known_relays: RwLock<Vec<String>>,
    pub verified_claims: RwLock<HashMap<String, CachedVerifiedClaim>>,
    pub pinned_relay_sths: RwLock<HashMap<String, PinnedRelaySth>>,
    pub pinned_org_roots: RwLock<HashMap<String, PinnedOrgRoot>>,
    pub cds_conflicts: RwLock<Vec<CdsConflictAlert>>,
    pub relay_pk_map: RwLock<HashMap<String, String>>,
    pub relay_metrics: RwLock<Vec<RelayMeshMetric>>,
    pub prekeys: RwLock<LocalPrekeyVault>,
    pub mail_cursors: RwLock<HashMap<String, u64>>,
    pub crdt_cursors: RwLock<HashMap<String, u64>>,
    pub undecryptable_polls: RwLock<HashMap<(String, u64), (u32, u64)>>,
    pub contact_passes: RwLock<HashMap<String, Vec<[u8; 32]>>>,
    pub issued_pass_commitments: RwLock<HashSet<String>>,
    pub inbound_policy: RwLock<String>,
    pub legacy_outbox: RwLock<Vec<LegacyOutboxItem>>,
    pub identity_error: RwLock<Option<String>>,
    pub relay_claim_pow_bits: RwLock<u32>,
    pub relay_stamp_pow_bits: RwLock<u32>,
}

type ResolveClaimFuture<'a> = std::pin::Pin<
    Box<
        dyn std::future::Future<Output = Result<(MailboxClaim, EnterprisePolicy), String>>
            + Send
            + 'a,
    >,
>;

impl AppState {
    pub async fn init(
        config: DaemonConfig,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error + Send + Sync>> {
        crate::registry::ensure_private_dir(&config.data_dir)?;
        crate::registry::ensure_private_dir(&config.data_dir.join("attachments"))?;

        let master_sk_bytes = derive_key(b"FSMP-MASTER-SK-v1", &config.self_sync_seed);
        let master_sk = SigningKey::from_bytes(&master_sk_bytes);
        let x25519_sk = derive_key(b"FSMP-X25519-SK-v1", &config.self_sync_seed);
        let ml_d = derive_key(b"FSMP-MLKEM-D-v1", &config.self_sync_seed);
        let ml_z = derive_key(b"FSMP-MLKEM-Z-v1", &config.self_sync_seed);
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(ml_d, ml_z);
        let xwing_kp = XWingKeyPair::from_bytes(
            x25519_sk,
            dk.into_bytes().to_vec(),
            ek.into_bytes().to_vec(),
        )?;

        let sync_key = derive_key(b"FSMP-SYNC-KEY-v1", &config.self_sync_seed);
        let mailbox_tag = derive_key(b"FSMP-MBOX-TAG-v1", &master_sk.verifying_key().to_bytes());
        let crdt_auth_sk_bytes = derive_key(b"FSMP-CRDT-AUTH-SK-v2", &sync_key);
        let crdt_auth_sk = SigningKey::from_bytes(&crdt_auth_sk_bytes);
        let crdt_sync_tag = derive_key(
            b"FSMP-MBOX-TAG-v1",
            &crdt_auth_sk.verifying_key().to_bytes(),
        );
        let mnemonic_tag = match &config.address.domain {
            FsmpDomain::Sovereign { tag4, .. } => tag4.clone(),
            FsmpDomain::DnsAnchored { .. } => {
                derive_domain_tag4(&master_sk.verifying_key().to_bytes())
            }
        };

        let (policy, model_b_trustee_shares) =
            if let Ok(explicit_pol) = EnterprisePolicy::from_policy_tag(&config.org_policy_mode) {
                (explicit_pol, vec![])
            } else if config.org_policy_mode == "model-b" {
                if let Some(root_seed) = config.org_root_seed {
                    let (escrow_seed, kp) = derive_org_escrow_xwing(&root_seed)?;
                    let shares = split_secret(&escrow_seed, 3, 5)?;
                    (
                        EnterprisePolicy::ModelBThresholdEscrow {
                            threshold: 3,
                            total: 5,
                            escrow_x25519_pk_hex: hex::encode(kp.x25519_pk),
                            escrow_mlkem768_pk_hex: hex::encode(kp.mlkem_ek),
                        },
                        shares,
                    )
                } else {
                    let escrow_seed = derive_key(b"FSMP-MODEL-B-ESCROW", &config.self_sync_seed);
                    let ex_sk = XStaticSecret::from(derive_key(b"FSMP-ESCROW-X", &escrow_seed));
                    let ex_pk = XPublicKey::from(&ex_sk);
                    let (e_ek, _) = ml_kem_768::KG::keygen_from_seed(
                        derive_key(b"FSMP-ESCROW-MLD", &escrow_seed),
                        derive_key(b"FSMP-ESCROW-MLZ", &escrow_seed),
                    );
                    let shares = split_secret(&escrow_seed, 2, 3)?;
                    (
                        EnterprisePolicy::ModelBThresholdEscrow {
                            threshold: 2,
                            total: 3,
                            escrow_x25519_pk_hex: hex::encode(ex_pk.to_bytes()),
                            escrow_mlkem768_pk_hex: hex::encode(e_ek.into_bytes()),
                        },
                        shares,
                    )
                }
            } else {
                (EnterprisePolicy::ModelAPureZk, vec![])
            };

        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let device_path = config.data_dir.join("device.json");
        let mut persisted_dev: PersistedDevice = if device_path.exists() {
            serde_json::from_slice(&std::fs::read(&device_path)?)?
        } else {
            let mut rng = rand::thread_rng();
            let mut device_id = [0u8; 8];
            let mut device_sk = [0u8; 32];
            rng.fill_bytes(&mut device_id);
            rng.fill_bytes(&mut device_sk);
            PersistedDevice {
                device_id,
                device_sk,
                created_at_ms: Some(now_ms),
                grant: None,
            }
        };
        let dev_signing = SigningKey::from_bytes(&persisted_dev.device_sk);
        let dev_pk_bytes = dev_signing.verifying_key().to_bytes();
        let master_pk_bytes = master_sk.verifying_key().to_bytes();
        let needs_grant = persisted_dev.grant.as_ref().is_none_or(|g| {
            g.verify(&master_pk_bytes, now_ms).is_err() || g.device_pk != dev_pk_bytes
        });
        if needs_grant || !device_path.exists() {
            let issued_at = persisted_dev.created_at_ms.unwrap_or(now_ms);
            persisted_dev.created_at_ms = Some(issued_at);
            persisted_dev.grant = Some(DeviceGrant::sign(
                &master_sk,
                persisted_dev.device_id,
                dev_pk_bytes,
                format!("fsmpd-{}", hex::encode(&persisted_dev.device_id[..4])),
                issued_at,
                0,
            ));
            let dev_bytes = serde_json::to_vec_pretty(&persisted_dev)?;
            crate::registry::write_private_file(&device_path, &dev_bytes)
                .map_err(std::io::Error::other)?;
        }
        let local_grant = persisted_dev.grant.clone().unwrap();

        let state_path = config.data_dir.join("mailbox.json");
        let mut persisted_state: PersistedSyncState = if state_path.exists() {
            serde_json::from_slice(&std::fs::read(&state_path)?)?
        } else {
            PersistedSyncState {
                mail_cursor: 0,
                crdt_cursor: 0,
                mail_cursors_by_relay: HashMap::new(),
                crdt_cursors_by_relay: HashMap::new(),
                verified_claims: HashMap::new(),
                pinned_relay_sths: HashMap::new(),
                pinned_org_roots: HashMap::new(),
                cds_conflicts: Vec::new(),
                crdt: MailboxCrdtEngine::new(persisted_dev.device_id, now_ms),
                legacy_outbox: Vec::new(),
                inbound_policy: Some(config.default_inbound_policy.clone()),
                issued_pass_commitments: HashSet::new(),
            }
        };
        persisted_state
            .crdt
            .configure_master_auth(master_pk_bytes, local_grant);
        let prekeys_path = config.data_dir.join("prekeys.json");
        let prekey_vault: LocalPrekeyVault = if prekeys_path.exists() {
            serde_json::from_slice(&std::fs::read(&prekeys_path)?).unwrap_or_else(|_| {
                LocalPrekeyVault {
                    next_prekey_id: 1,
                    signed_prekeys: Vec::new(),
                    one_time_prekeys: Vec::new(),
                }
            })
        } else {
            LocalPrekeyVault {
                next_prekey_id: 1,
                signed_prekeys: Vec::new(),
                one_time_prekeys: Vec::new(),
            }
        };
        let inbound_policy = persisted_state
            .inbound_policy
            .clone()
            .unwrap_or_else(|| config.default_inbound_policy.clone());
        let issued_pass_commitments = persisted_state.issued_pass_commitments.clone();

        // Migrate single-relay cursors seamlessly without re-pulling old frames
        if let Some(primary) = config.relay_urls.first() {
            if persisted_state.mail_cursors_by_relay.is_empty() && persisted_state.mail_cursor > 0 {
                persisted_state
                    .mail_cursors_by_relay
                    .insert(primary.clone(), persisted_state.mail_cursor);
            }
            if persisted_state.crdt_cursors_by_relay.is_empty() && persisted_state.crdt_cursor > 0 {
                persisted_state
                    .crdt_cursors_by_relay
                    .insert(primary.clone(), persisted_state.crdt_cursor);
            }
        }

        let mut client_builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(std::time::Duration::from_secs(6))
            .timeout(std::time::Duration::from_secs(45));
        for res_spec in &config.relay_resolve {
            let parts: Vec<&str> = res_spec.split(':').collect();
            if parts.len() == 3 {
                if let Ok(sock) =
                    format!("{}:{}", parts[1], parts[2]).parse::<std::net::SocketAddr>()
                {
                    client_builder = client_builder.resolve(parts[0], sock);
                }
            }
        }
        let http = client_builder.build()?;

        let initial_relays = if config.relay_urls.is_empty() {
            DEFAULT_BOOTSTRAP_RELAYS
                .iter()
                .map(|s| (*s).to_string())
                .collect()
        } else {
            config.relay_urls.clone()
        };

        let init_claim_pow = config.claim_pow_bits;
        let init_stamp_pow = config.stamp_pow_bits;
        let app = Arc::new(Self {
            config,
            http,
            master_sk,
            xwing_kp,
            policy,
            model_b_trustee_shares,
            sync_key,
            mailbox_tag,
            crdt_auth_sk,
            crdt_sync_tag,
            device_id: persisted_dev.device_id,
            device_sk: SigningKey::from_bytes(&persisted_dev.device_sk),
            mnemonic_tag,
            merkle_root: RwLock::new(None),
            crdt: RwLock::new(persisted_state.crdt),
            known_relays: RwLock::new(initial_relays),
            verified_claims: RwLock::new(persisted_state.verified_claims),
            pinned_relay_sths: RwLock::new(persisted_state.pinned_relay_sths),
            pinned_org_roots: RwLock::new(persisted_state.pinned_org_roots),
            cds_conflicts: RwLock::new(persisted_state.cds_conflicts),
            relay_pk_map: RwLock::new(HashMap::new()),
            relay_metrics: RwLock::new(Vec::new()),
            prekeys: RwLock::new(prekey_vault),
            mail_cursors: RwLock::new(persisted_state.mail_cursors_by_relay),
            crdt_cursors: RwLock::new(persisted_state.crdt_cursors_by_relay),
            undecryptable_polls: RwLock::new(HashMap::new()),
            contact_passes: RwLock::new(HashMap::new()),
            issued_pass_commitments: RwLock::new(issued_pass_commitments),
            inbound_policy: RwLock::new(inbound_policy),
            legacy_outbox: RwLock::new(persisted_state.legacy_outbox),
            identity_error: RwLock::new(None),
            relay_claim_pow_bits: RwLock::new(init_claim_pow),
            relay_stamp_pow_bits: RwLock::new(init_stamp_pow),
        });

        Ok(app)
    }

    pub async fn active_relays(&self) -> Vec<String> {
        self.known_relays.read().await.clone()
    }

    pub async fn hrw_ranked_relays(&self, mailbox_tag: &[u8; 32]) -> Vec<String> {
        let relays = self.active_relays().await;
        if relays.len() <= 1 {
            return relays;
        }
        let pk_map = self.relay_pk_map.read().await;
        let candidates: Vec<RelayCandidate> = relays
            .iter()
            .map(|url| {
                let relay_id = pk_map
                    .get(url)
                    .cloned()
                    .unwrap_or_else(|| hex::encode(blake3::hash(url.as_bytes()).as_bytes()));
                let subnet_key = reqwest::Url::parse(url).ok().and_then(|u| {
                    let h = u.host_str()?;
                    if let Ok(std::net::IpAddr::V4(v4)) = h.parse::<std::net::IpAddr>() {
                        let [a, b, c, _] = v4.octets();
                        Some(format!("ipv4:{a}.{b}.{c}.0/24"))
                    } else {
                        Some(format!("host:{}", h.to_ascii_lowercase()))
                    }
                });
                RelayCandidate {
                    url: url.clone(),
                    relay_id,
                    subnet_key,
                }
            })
            .collect();
        let ranked = hrw_rank_relays(
            b"FSMP-TRANSPORT-v1",
            mailbox_tag,
            &candidates,
            relays.len(),
            true,
        );
        if ranked.is_empty() {
            relays
        } else {
            ranked.into_iter().map(|c| c.url).collect()
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_cds_conflict(
        &self,
        conflict_type: &str,
        domain: &str,
        subject: &str,
        local_hash_hex: &str,
        remote_hash_hex: &str,
        relay_url: &str,
        details: &str,
    ) {
        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        warn!(
            "SECURITY_CONFLICT [{}] {} ({}) via {}: {}",
            conflict_type, subject, domain, relay_url, details
        );
        let mut changed = false;
        {
            let mut list = self.cds_conflicts.write().await;
            let already = list.iter().any(|c| {
                c.conflict_type == conflict_type
                    && c.subject == subject
                    && c.local_hash_hex == local_hash_hex
                    && c.remote_hash_hex == remote_hash_hex
            });
            if !already {
                if list.len() >= 128 {
                    list.remove(0);
                }
                list.push(CdsConflictAlert {
                    conflict_type: conflict_type.to_string(),
                    domain: domain.to_string(),
                    subject: subject.to_string(),
                    local_hash_hex: local_hash_hex.to_string(),
                    remote_hash_hex: remote_hash_hex.to_string(),
                    relay_url: relay_url.to_string(),
                    details: details.to_string(),
                    detected_at_ms: now_ms,
                });
                changed = true;
            }
        }
        if changed {
            self.persist_state().await;
        }
    }

    pub async fn fetch_open_domains(&self) -> Result<Vec<RelayOpenDomainSummary>, String> {
        let relays = self.active_relays().await;
        let mut last_err = String::from("no relays available");
        for relay in relays {
            let url = format!("{relay}/api/v1/cds/domains?mode=open&status=active");
            let Ok(resp) = self.http.get(&url).send().await else {
                last_err = format!("failed querying open domains from {relay}");
                continue;
            };
            if !resp.status().is_success() {
                last_err = format!("open domains ({relay}) returned {}", resp.status());
                continue;
            }
            if let Ok(parsed) = resp.json::<RelayDomainsListResponse>().await {
                if let Some(ref sth) = parsed.sth {
                    let _ = self
                        .verify_and_pin_domain_sth("__domains__", &relay, sth)
                        .await;
                }
                return Ok(parsed.domains);
            }
        }
        Err(last_err)
    }

    pub async fn persist_state(&self) {
        let crdt = self.crdt.read().await.clone();
        let mail_cursors_by_relay = self.mail_cursors.read().await.clone();
        let crdt_cursors_by_relay = self.crdt_cursors.read().await.clone();
        let verified_claims = self.verified_claims.read().await.clone();
        let pinned_relay_sths = self.pinned_relay_sths.read().await.clone();
        let pinned_org_roots = self.pinned_org_roots.read().await.clone();
        let cds_conflicts = self.cds_conflicts.read().await.clone();
        let legacy_outbox = self.legacy_outbox.read().await.clone();
        let inbound_policy = self.inbound_policy.read().await.clone();
        let issued_pass_commitments = self.issued_pass_commitments.read().await.clone();
        let primary_mail = self
            .config
            .relay_urls
            .first()
            .and_then(|u| mail_cursors_by_relay.get(u).copied())
            .unwrap_or(0);
        let primary_crdt = self
            .config
            .relay_urls
            .first()
            .and_then(|u| crdt_cursors_by_relay.get(u).copied())
            .unwrap_or(0);

        let snapshot = PersistedSyncState {
            mail_cursor: primary_mail,
            crdt_cursor: primary_crdt,
            mail_cursors_by_relay,
            crdt_cursors_by_relay,
            verified_claims,
            pinned_relay_sths,
            pinned_org_roots,
            cds_conflicts,
            crdt,
            legacy_outbox,
            inbound_policy: Some(inbound_policy),
            issued_pass_commitments,
        };
        if let Ok(bytes) = serde_json::to_vec(&snapshot) {
            let dst = self.config.data_dir.join("mailbox.json");
            let _ = crate::registry::write_private_file(&dst, &bytes);
        }
    }

    pub async fn sync_relay_pow_difficulty(&self) {
        let relays = self.active_relays().await;
        let mut max_claim = self.config.claim_pow_bits;
        let mut max_stamp = self.config.stamp_pow_bits;
        let mut primary_origin_pk = String::new();
        for relay in &relays {
            let url = format!("{relay}/health");
            if let Ok(resp) = self.http.get(&url).send().await {
                if resp.status().is_success() {
                    if let Ok(h) = resp.json::<RelayHealthResponse>().await {
                        if let Some(cb) = h.claim_pow_bits {
                            max_claim = max_claim.max(cb.clamp(8, MAX_CLIENT_CLAIM_POW_BITS));
                        }
                        if let Some(sb) = h.stamp_pow_bits {
                            max_stamp = max_stamp.max(sb.clamp(8, MAX_CLIENT_STAMP_POW_BITS));
                        }
                        if let Some(pk) = h.relay_kt_pk_hex {
                            let clean = pk.trim().to_ascii_lowercase();
                            if !clean.is_empty() {
                                if primary_origin_pk.is_empty() {
                                    primary_origin_pk = clean.clone();
                                }
                                self.relay_pk_map.write().await.insert(relay.clone(), clean);
                            }
                        }
                    }
                }
            }
        }
        let _ = primary_origin_pk;
        *self.relay_claim_pow_bits.write().await = max_claim;
        *self.relay_stamp_pow_bits.write().await = max_stamp;
    }

    pub async fn effective_claim_pow_bits(&self) -> u32 {
        *self.relay_claim_pow_bits.read().await
    }

    pub async fn effective_stamp_pow_bits(&self) -> u32 {
        *self.relay_stamp_pow_bits.read().await
    }

    pub async fn register_claim_with_retry(&self) {
        self.sync_relay_pow_difficulty().await;
        let claim_pow_bits = self.effective_claim_pow_bits().await;
        let mut claim = match MailboxClaim::mine_and_sign(
            &self.config.address,
            &self.master_sk,
            &self.xwing_kp.x25519_pk,
            &self.xwing_kp.mlkem_ek,
            &self.mailbox_tag,
            &self.policy,
            self.config.claim_epoch.max(1),
            None,
            claim_pow_bits,
        ) {
            Ok(c) => c,
            Err(e) => {
                warn!("failed mining MailboxClaim: {e}");
                return;
            }
        };

        let dom_str = self.config.address.domain_str();
        let mut pending_domain_claim: Option<DomainRootClaim> = None;
        if let Some(root_seed) = self.config.org_root_seed {
            let root_sk = SigningKey::from_bytes(&derive_key(b"FSMP-ORG-ROOT-SK-v1", &root_seed));
            let domain_pk_hex = hex::encode(root_sk.verifying_key().to_bytes());
            let origin_relay_pk = domain_pk_hex.clone();
            let org_pow = claim_pow_bits.saturating_add(2);
            let default_org_policy = self.policy.to_policy_tag();
            let now_ms = Utc::now().timestamp_millis().max(0) as u64;
            match DomainRootClaim::mine_and_sign(
                &dom_str,
                &root_sk,
                DomainMode::Org,
                &default_org_policy,
                &origin_relay_pk,
                1,
                now_ms,
                org_pow,
            ) {
                Ok(dc) => {
                    pending_domain_claim = Some(dc);
                    if let Ok((rpk, rsig)) = sign_org_delegation_cert_v2(
                        &root_sk,
                        &self.config.address,
                        &claim.ed25519_pk_hex,
                        &claim.policy_tag,
                        claim.epoch,
                        0,
                    ) {
                        claim = claim.with_org_cert(rpk, rsig);
                    }
                }
                Err(e) => warn!("failed mining DomainRootClaim for {dom_str}: {e}"),
            }
        } else if let Some((rpk, rsig)) = &self.config.org_cert {
            claim = claim.with_org_cert(rpk.clone(), rsig.clone());
        }

        for attempt in 1..=15 {
            let relays = self.active_relays().await;
            let mut registered_any = false;
            let mut hard_rejections: usize = 0;
            let mut last_rejection: Option<String> = None;
            for relay_url in &relays {
                if let Some(ref dom_claim) = pending_domain_claim {
                    let dom_url = format!("{relay_url}/api/v1/cds/domain-claim");
                    let _ = self.http.post(&dom_url).json(dom_claim).send().await;
                    if dom_claim.domain.contains('.') {
                        let verify_url = format!("{relay_url}/api/v1/cds/domain-verify-dns");
                        let _ = self
                            .http
                            .post(&verify_url)
                            .json(&serde_json::json!({ "domain": dom_claim.domain }))
                            .send()
                            .await;
                    }
                }
                if claim.org_cert_sig_hex.is_none()
                    && claim.cds_bind_sig_hex.is_none()
                    && claim.epoch == 1
                {
                    let bind_url = format!("{relay_url}/api/v1/cds/bind");
                    if let Ok(bres) = self.http.post(&bind_url).json(&claim).send().await {
                        if bres.status().is_success() {
                            if let Ok(b) = bres.json::<RelayBindResponse>().await {
                                claim = claim
                                    .clone()
                                    .with_cds_bind(b.domain_pk_hex, b.cds_bind_sig_hex);
                            }
                        }
                    }
                }
                let url = format!("{relay_url}/api/v1/cds/claim");
                match self.http.post(&url).json(&claim).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(body) = resp.json::<RelayClaimResponse>().await {
                            if verify_merkle_proof(
                                &self.config.address.canonical(),
                                &body.claim_hash_hex,
                                &body.proof,
                            )
                            .is_ok()
                            {
                                *self.merkle_root.write().await = Some(body.proof.root_hex);
                                if let Some(ref dc) = body.domain_claim {
                                    let _ = dc;
                                }
                                if let Some(ref sth) = body.sth {
                                    let _ = self
                                        .verify_and_pin_domain_sth(&dom_str, relay_url, sth)
                                        .await;
                                    if let Some(ref ktp) = body.kt_proof {
                                        let _ = verify_kt_inclusion_proof(ktp, sth);
                                    }
                                }
                                registered_any = true;
                            }
                        }
                    }
                    Ok(resp) => {
                        let status = resp.status();
                        let status_code = status.as_u16();
                        let text = resp.text().await.unwrap_or_default();
                        warn!("CDS claim ({relay_url}) attempt {attempt} status {status}: {text}");
                        if matches!(status_code, 403 | 409) {
                            let msg = format!(
                                "Identity {} rejected by {relay_url} ({status}): {text}",
                                self.config.address
                            );
                            if !is_transient_mirror_rejection(status_code, &text) {
                                hard_rejections += 1;
                                last_rejection = Some(msg);
                            } else if last_rejection.is_none() {
                                last_rejection = Some(msg);
                            }
                        }
                    }
                    Err(e) => {
                        warn!("CDS claim ({relay_url}) attempt {attempt} waiting: {e}");
                    }
                }
            }
            if registered_any {
                *self.identity_error.write().await = None;
                self.announce_presence_once().await;
                info!(
                    "Registered {} on CDS ledger (domain tag #{}, relays={})",
                    self.config.address,
                    self.mnemonic_tag,
                    relays.len()
                );
                return;
            }
            if should_abort_with_identity_error(
                registered_any,
                hard_rejections,
                relays.len(),
                attempt == 15,
            ) {
                if let Some(msg) = last_rejection {
                    warn!("FSMP_ALERT: {msg}");
                    *self.identity_error.write().await = Some(msg);
                }
                if hard_rejections > 0 && hard_rejections == relays.len() {
                    return;
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    }

    pub async fn refresh_peers(&self) {
        let current = self.active_relays().await;
        let allow_private = std::env::var("FSMP_ALLOW_PRIVATE_PEERS").ok().as_deref() == Some("1");
        let mut discovered: Vec<String> = Vec::new();
        for relay in &current {
            let url = format!("{relay}/api/v1/peers");
            if let Ok(resp) = self.http.get(&url).send().await {
                if resp.status().is_success() {
                    if let Ok(body) = resp.json::<RelayPeersResponse>().await {
                        for p in body.peers {
                            if let Ok(ep) = validate_remote_endpoint(&p, allow_private, false).await
                            {
                                if !discovered.contains(&ep.clean_url) {
                                    discovered.push(ep.clean_url);
                                }
                            }
                        }
                    }
                }
            }
            let conf_url = format!("{relay}/api/v1/cds/conflicts?limit=50");
            if let Ok(resp) = self.http.get(&conf_url).send().await {
                if resp.status().is_success() {
                    if let Ok(cbody) = resp.json::<RelayConflictsApiResponse>().await {
                        for item in cbody.conflicts {
                            let ctype = item
                                .get("conflictType")
                                .and_then(|v| v.as_str())
                                .unwrap_or("relay_conflict");
                            let dom = item.get("domain").and_then(|v| v.as_str()).unwrap_or("");
                            let subj = item.get("subject").and_then(|v| v.as_str()).unwrap_or("");
                            let lh = item
                                .get("localHashHex")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let rh = item
                                .get("remoteHashHex")
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            self.record_cds_conflict(
                                ctype,
                                dom,
                                subj,
                                lh,
                                rh,
                                relay,
                                "Reported by relay CDS conflict log",
                            )
                            .await;
                        }
                    }
                }
            }
        }
        if !discovered.is_empty() {
            let mut w = self.known_relays.write().await;
            for p in discovered {
                if w.len() >= MAX_KNOWN_RELAYS {
                    break;
                }
                if !w.contains(&p) {
                    info!("Discovered peer relay via gossip: {p}");
                    w.push(p);
                }
            }
        }
        let all_candidates = self.active_relays().await;
        let mut probed: Vec<RelayMeshMetric> = Vec::with_capacity(all_candidates.len());
        let mut pk_updates: Vec<(String, String)> = Vec::new();
        for relay in &all_candidates {
            let h_url = format!("{relay}/health");
            let t0 = std::time::Instant::now();
            match self
                .http
                .get(&h_url)
                .timeout(std::time::Duration::from_secs(4))
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    let rtt_ms = t0.elapsed().as_millis().max(1) as u64;
                    let health = resp.json::<RelayHealthResponse>().await.ok();
                    let region =
                        normalize_macro_region(health.as_ref().and_then(|h| h.region.as_deref()));
                    if let Some(pk) = health
                        .as_ref()
                        .and_then(|h| h.relay_kt_pk_hex.as_ref())
                        .map(|s| s.to_ascii_lowercase())
                    {
                        pk_updates.push((relay.clone(), pk));
                    }
                    probed.push(RelayMeshMetric {
                        url: relay.clone(),
                        rtt_ms: Some(rtt_ms),
                        region,
                        subnet_key: relay_subnet_key(relay),
                        healthy: true,
                        role: "backup".to_string(),
                    });
                }
                _ => {
                    probed.push(RelayMeshMetric {
                        url: relay.clone(),
                        rtt_ms: None,
                        region: "unknown".to_string(),
                        subnet_key: relay_subnet_key(relay),
                        healthy: false,
                        role: "backup".to_string(),
                    });
                }
            }
        }
        if !pk_updates.is_empty() {
            let mut pk_map = self.relay_pk_map.write().await;
            for (u, pk) in pk_updates {
                pk_map.insert(u, pk);
            }
        }
        if !probed.is_empty() {
            let (full_metrics, ordered_urls) = select_small_world_relays(&probed, 3);
            *self.relay_metrics.write().await = full_metrics;
            *self.known_relays.write().await = ordered_urls;
        }
        self.sync_relay_pow_difficulty().await;
    }

    pub async fn verify_and_pin_domain_sth(
        &self,
        domain: &str,
        relay: &str,
        sth: &SignedTreeHead,
    ) -> Result<(), String> {
        let clean_dom = domain.trim().to_ascii_lowercase();
        if !sth.domain.trim().eq_ignore_ascii_case(&clean_dom) {
            return Err(format!(
                "KT STH domain mismatch on {relay}: expected {clean_dom}, got {}",
                sth.domain
            ));
        }
        verify_kt_sth(sth).map_err(|e| format!("KT STH invalid for {relay}/{clean_dom}: {e}"))?;
        let pin_key = format!("{clean_dom}||{relay}");
        let existing = { self.pinned_relay_sths.read().await.get(&pin_key).cloned() };
        if let Some(pin) = existing {
            if !pin
                .relay_kt_pk_hex
                .eq_ignore_ascii_case(&sth.relay_kt_pk_hex)
            {
                let msg = format!(
                    "SECURITY: KT relay signing key changed on {relay} for {clean_dom} (pinned {}, got {})",
                    pin.relay_kt_pk_hex, sth.relay_kt_pk_hex
                );
                self.record_cds_conflict(
                    "kt_key_changed",
                    &clean_dom,
                    &clean_dom,
                    &pin.relay_kt_pk_hex,
                    &sth.relay_kt_pk_hex,
                    relay,
                    &msg,
                )
                .await;
                return Err(msg);
            }
            if sth.tree_size < pin.tree_size {
                let msg = format!(
                    "SECURITY: KT tree size rollback detected on {relay} for {clean_dom} ({} -> {})",
                    pin.tree_size, sth.tree_size
                );
                self.record_cds_conflict(
                    "kt_rollback",
                    &clean_dom,
                    &clean_dom,
                    &pin.root_hex,
                    &sth.root_hex,
                    relay,
                    &msg,
                )
                .await;
                return Err(msg);
            }
            if sth.tree_size == pin.tree_size {
                if !pin.root_hex.eq_ignore_ascii_case(&sth.root_hex) {
                    let msg = format!(
                        "SECURITY: KT equivocation / split-view root mismatch detected on {relay} for {clean_dom}"
                    );
                    self.record_cds_conflict(
                        "kt_split_view",
                        &clean_dom,
                        &clean_dom,
                        &pin.root_hex,
                        &sth.root_hex,
                        relay,
                        &msg,
                    )
                    .await;
                    return Err(msg);
                }
            } else {
                let enc_dom = clean_dom.replace(' ', "");
                let cons_url = format!(
                    "{relay}/api/v1/cds/domain/{enc_dom}/kt/consistency?from={}&to={}",
                    pin.tree_size, sth.tree_size
                );
                let resp = self
                    .http
                    .get(&cons_url)
                    .send()
                    .await
                    .map_err(|e| format!("KT consistency fetch failed ({relay}): {e}"))?;
                if !resp.status().is_success() {
                    return Err(format!("KT consistency HTTP {}", resp.status()));
                }
                let cons: RelayKtConsistencyResponse = resp
                    .json()
                    .await
                    .map_err(|e| format!("invalid KT consistency json ({relay}): {e}"))?;
                if let Err(e) = verify_kt_consistency_proof(
                    pin.tree_size,
                    sth.tree_size,
                    &pin.root_hex,
                    &sth.root_hex,
                    &cons.proof,
                ) {
                    let msg = format!(
                        "SECURITY: KT consistency proof failed on {relay} for {clean_dom}: {e}"
                    );
                    self.record_cds_conflict(
                        "kt_inconsistency",
                        &clean_dom,
                        &clean_dom,
                        &pin.root_hex,
                        &sth.root_hex,
                        relay,
                        &msg,
                    )
                    .await;
                    return Err(msg);
                }
            }
        }

        // Cross-mirror split-view check: compare same treeSize against other pinned relays for this domain
        let prefix_needle = format!("{clean_dom}||");
        let conflicting_peer: Option<(String, String)> = {
            let pins = self.pinned_relay_sths.read().await;
            pins.iter()
                .filter(|(k, v)| {
                    k.starts_with(&prefix_needle)
                        && *k != &pin_key
                        && v.tree_size == sth.tree_size
                        && sth.tree_size > 0
                        && !v.root_hex.eq_ignore_ascii_case(&sth.root_hex)
                })
                .map(|(k, v)| (k.clone(), v.root_hex.clone()))
                .next()
        };
        if let Some((other_key, other_root)) = conflicting_peer {
            let msg = format!(
                "SECURITY: Cross-mirror KT split-view detected for {clean_dom} at treeSize={} ({relay} vs {other_key})",
                sth.tree_size
            );
            self.record_cds_conflict(
                "kt_cross_mirror_split_view",
                &clean_dom,
                &clean_dom,
                &other_root,
                &sth.root_hex,
                relay,
                &msg,
            )
            .await;
            return Err(msg);
        }

        self.pinned_relay_sths.write().await.insert(
            pin_key,
            PinnedRelaySth {
                relay_kt_pk_hex: sth.relay_kt_pk_hex.to_ascii_lowercase(),
                tree_size: sth.tree_size,
                root_hex: sth.root_hex.to_ascii_lowercase(),
                timestamp_ms: sth.timestamp_ms,
            },
        );
        self.persist_state().await;
        Ok(())
    }

    fn persist_prekeys_vault(&self, vault: &LocalPrekeyVault) {
        let dst = self.config.data_dir.join("prekeys.json");
        if let Ok(bytes) = serde_json::to_vec_pretty(vault) {
            let _ = crate::registry::write_private_file(&dst, &bytes);
        }
    }

    pub async fn active_one_time_prekeys_count(&self) -> usize {
        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let mut ids = HashSet::new();
        let consumed: HashSet<u32> = {
            let crdt = self.crdt.read().await;
            for pk in crdt.active_prekeys.values() {
                if pk.kind == "one-time"
                    && pk.expires_at_ms > now_ms
                    && !crdt.consumed_prekey_ids.contains(&pk.prekey_id)
                {
                    ids.insert(pk.prekey_id);
                }
            }
            crdt.consumed_prekey_ids.clone()
        };
        let vault = self.prekeys.read().await;
        for pk in &vault.one_time_prekeys {
            if pk.expires_at_ms > now_ms && !consumed.contains(&pk.prekey_id) {
                ids.insert(pk.prekey_id);
            }
        }
        ids.len()
    }

    pub async fn ensure_and_publish_prekeys(&self) {
        self.poll_crdt_queue().await;

        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let seven_days_ms = 7 * 86_400_000u64;
        let fourteen_days_ms = 14 * 86_400_000u64;
        let thirty_days_ms = 30 * 86_400_000u64;
        let dev_prefix = (u16::from_be_bytes([self.device_id[0], self.device_id[1]]) as u32).max(1);

        let (union_has_fresh_signed, union_otk_count, consumed_ids) = {
            let crdt = self.crdt.read().await;
            let vault = self.prekeys.read().await;
            let mut has_signed = vault.signed_prekeys.iter().any(|k| {
                k.expires_at_ms > now_ms + 86_400_000
                    && !crdt.consumed_prekey_ids.contains(&k.prekey_id)
            });
            let mut otk_ids = HashSet::new();
            for k in &vault.one_time_prekeys {
                if k.expires_at_ms > now_ms && !crdt.consumed_prekey_ids.contains(&k.prekey_id) {
                    otk_ids.insert(k.prekey_id);
                }
            }
            for k in crdt.active_prekeys.values() {
                if crdt.consumed_prekey_ids.contains(&k.prekey_id) {
                    continue;
                }
                if k.kind == "signed" && k.expires_at_ms > now_ms + 86_400_000 {
                    has_signed = true;
                } else if k.kind == "one-time" && k.expires_at_ms > now_ms {
                    otk_ids.insert(k.prekey_id);
                }
            }
            (has_signed, otk_ids.len(), crdt.consumed_prekey_ids.clone())
        };

        let (new_synced_seeds, signed_rec, otk_recs) = {
            let mut vault = self.prekeys.write().await;
            if vault.next_prekey_id == 0 {
                vault.next_prekey_id = 1;
            }
            vault.signed_prekeys.retain(|k| {
                k.expires_at_ms.saturating_add(seven_days_ms) > now_ms
                    && !consumed_ids.contains(&k.prekey_id)
            });
            vault
                .one_time_prekeys
                .retain(|k| k.expires_at_ms > now_ms && !consumed_ids.contains(&k.prekey_id));

            let mut created_seeds = Vec::new();
            let alloc_id = |next_seq: &mut u32| -> u32 {
                let seq = (*next_seq & 0xFFFF).max(1);
                *next_seq = (seq % 0xFFFF) + 1;
                (dev_prefix << 16) | seq
            };

            if !union_has_fresh_signed {
                let (x_sk, ml_d, ml_z) = generate_xwing_seed96();
                if let Ok(kp) = xwing_from_seed96(x_sk, ml_d, ml_z) {
                    let id = alloc_id(&mut vault.next_prekey_id);
                    let entry = LocalPrekeyEntry {
                        prekey_id: id,
                        kind: "signed".to_string(),
                        x25519_sk: kp.x25519_sk,
                        ml_d,
                        ml_z,
                        x25519_pk: kp.x25519_pk,
                        mlkem_dk: kp.mlkem_dk,
                        mlkem_ek: kp.mlkem_ek,
                        created_at_ms: now_ms,
                        expires_at_ms: now_ms + fourteen_days_ms,
                        published: false,
                    };
                    created_seeds.push(entry.to_synced_seed());
                    vault.signed_prekeys.push(entry);
                }
            }

            if union_otk_count < 8 {
                let mut cur_total = union_otk_count;
                while cur_total < 16 {
                    let (x_sk, ml_d, ml_z) = generate_xwing_seed96();
                    let Ok(kp) = xwing_from_seed96(x_sk, ml_d, ml_z) else {
                        break;
                    };
                    let id = alloc_id(&mut vault.next_prekey_id);
                    let entry = LocalPrekeyEntry {
                        prekey_id: id,
                        kind: "one-time".to_string(),
                        x25519_sk: kp.x25519_sk,
                        ml_d,
                        ml_z,
                        x25519_pk: kp.x25519_pk,
                        mlkem_dk: kp.mlkem_dk,
                        mlkem_ek: kp.mlkem_ek,
                        created_at_ms: now_ms,
                        expires_at_ms: now_ms + thirty_days_ms,
                        published: false,
                    };
                    created_seeds.push(entry.to_synced_seed());
                    vault.one_time_prekeys.push(entry);
                    cur_total += 1;
                }
            }

            let signed_unpublished = vault
                .signed_prekeys
                .iter()
                .rfind(|k| !k.published && k.expires_at_ms > now_ms)
                .and_then(|entry| {
                    entry.to_xwing_kp().ok().map(|kp| {
                        sign_prekey_record(
                            &self.master_sk,
                            &self.mailbox_tag,
                            entry.prekey_id,
                            "signed",
                            &kp,
                            entry.created_at_ms,
                            entry.expires_at_ms,
                        )
                    })
                });
            let otk_unpublished: Vec<PrekeyPublicRecord> = vault
                .one_time_prekeys
                .iter()
                .filter(|k| !k.published && k.expires_at_ms > now_ms)
                .filter_map(|entry| {
                    entry.to_xwing_kp().ok().map(|kp| {
                        sign_prekey_record(
                            &self.master_sk,
                            &self.mailbox_tag,
                            entry.prekey_id,
                            "one-time",
                            &kp,
                            entry.created_at_ms,
                            entry.expires_at_ms,
                        )
                    })
                })
                .collect();
            self.persist_prekeys_vault(&vault);
            (created_seeds, signed_unpublished, otk_unpublished)
        };

        if !new_synced_seeds.is_empty() {
            let _ = self
                .apply_and_broadcast_mutation(CrdtMutation::RegisterPrekeys {
                    prekeys: new_synced_seeds,
                })
                .await;
        }

        if signed_rec.is_none() && otk_recs.is_empty() {
            return;
        }

        let mut scope_parts = Vec::with_capacity(1 + otk_recs.len());
        scope_parts.push(match &signed_rec {
            Some(s) => format!("s:{}:{}", s.prekey_id, s.x25519_pk_hex),
            None => "none".to_string(),
        });
        for k in &otk_recs {
            scope_parts.push(format!("{}:{}", k.prekey_id, k.x25519_pk_hex));
        }
        let scope = hex::encode(blake3::hash(scope_parts.join(",").as_bytes()).as_bytes());
        let tag_hex = hex::encode(self.mailbox_tag);
        let relays = self.hrw_ranked_relays(&self.mailbox_tag).await;
        let body = serde_json::json!({
            "mailboxTagHex": tag_hex,
            "signedPrekey": signed_rec,
            "oneTimePrekeys": otk_recs,
        });

        let mut any_published = false;
        for relay in relays.iter().take(MAX_FANOUT_RELAYS) {
            let hdrs =
                Self::relay_auth_headers(&self.master_sk, "prekeys_publish", &tag_hex, &scope);
            if let Ok(resp) = self
                .http
                .post(format!("{relay}/api/v1/prekeys/publish"))
                .header(hdrs[0].0, &hdrs[0].1)
                .header(hdrs[1].0, &hdrs[1].1)
                .header(hdrs[2].0, &hdrs[2].1)
                .json(&body)
                .send()
                .await
            {
                if resp.status().is_success() {
                    any_published = true;
                }
            }
        }

        if any_published {
            let mut vault = self.prekeys.write().await;
            if let Some(ref s) = signed_rec {
                for entry in &mut vault.signed_prekeys {
                    if entry.prekey_id == s.prekey_id {
                        entry.published = true;
                    }
                }
            }
            let published_ids: HashSet<u32> = otk_recs.iter().map(|k| k.prekey_id).collect();
            for entry in &mut vault.one_time_prekeys {
                if published_ids.contains(&entry.prekey_id) {
                    entry.published = true;
                }
            }
            self.persist_prekeys_vault(&vault);
        }
    }

    async fn fetch_verified_recipient_prekey(
        &self,
        claim: &MailboxClaim,
    ) -> Option<([u8; 32], Vec<u8>)> {
        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let tag_bytes: [u8; 32] = hex::decode(&claim.mailbox_tag_hex)
            .ok()
            .and_then(|v| v.try_into().ok())
            .unwrap_or([0u8; 32]);
        let relays = self.hrw_ranked_relays(&tag_bytes).await;
        for relay in relays.iter().take(MAX_FANOUT_RELAYS) {
            let url = format!("{relay}/api/v1/prekeys/fetch/{}", claim.mailbox_tag_hex);
            let Ok(Ok(resp)) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                self.http.get(&url).send(),
            )
            .await
            else {
                continue;
            };
            if !resp.status().is_success() {
                continue;
            }
            let Ok(bundle) = resp.json::<RelayPrekeyFetchResponse>().await else {
                continue;
            };
            for candidate in [bundle.prekey, bundle.signed_fallback]
                .into_iter()
                .flatten()
            {
                match verify_prekey_record(
                    &candidate,
                    &claim.mailbox_tag_hex,
                    &claim.ed25519_pk_hex,
                    now_ms,
                ) {
                    Ok(keys) => return Some(keys),
                    Err(e) => {
                        warn!(
                            "SECURITY: Ignored invalid/unauthenticated prekey from {relay} for {}: {e}",
                            claim.address
                        );
                    }
                }
            }
        }
        None
    }

    async fn pin_verified_domain_root(
        &self,
        relay: &str,
        domain: &str,
        domain_claim: &DomainRootClaim,
        anchor_tier: &str,
    ) -> Result<(), String> {
        let clean_dom = domain.trim().to_ascii_lowercase();
        let min_pow = self.effective_claim_pow_bits().await + 2;
        domain_claim
            .verify(min_pow)
            .map_err(|e| format!("domain root verification failed for {clean_dom}: {e}"))?;
        if !domain_claim.domain.eq_ignore_ascii_case(&clean_dom) {
            return Err(format!("domain root name mismatch for {clean_dom}"));
        }
        let pk_lower = domain_claim.domain_pk_hex.to_ascii_lowercase();
        let mode_str = domain_claim.mode.as_str().to_string();
        {
            let mut pins = self.pinned_org_roots.write().await;
            if let Some(existing) = pins.get(&clean_dom) {
                if existing.org_root_pk_hex != pk_lower {
                    let dns_upgrade =
                        anchor_tier == "dns-verified" && existing.anchor_tier != "dns-verified";
                    if !dns_upgrade {
                        let msg =
                            format!("SECURITY: pinned domain root key changed for {clean_dom}");
                        let old_pk = existing.org_root_pk_hex.clone();
                        drop(pins);
                        self.record_cds_conflict(
                            "domain_split",
                            &clean_dom,
                            &clean_dom,
                            &old_pk,
                            &pk_lower,
                            relay,
                            &msg,
                        )
                        .await;
                        return Err(msg);
                    }
                } else if domain_claim.epoch < existing.epoch {
                    return Err(format!(
                        "SECURITY: domain root epoch rollback rejected for {clean_dom}"
                    ));
                }
            }
            pins.insert(
                clean_dom,
                PinnedOrgRoot {
                    org_root_pk_hex: pk_lower,
                    epoch: domain_claim.epoch,
                    anchor_tier: anchor_tier.to_string(),
                    mode: mode_str,
                },
            );
        }
        self.persist_state().await;
        Ok(())
    }

    async fn verify_and_pin_domain_root(
        &self,
        relay: &str,
        domain: &str,
    ) -> Result<DomainRootClaim, String> {
        let clean_dom = domain.trim().to_ascii_lowercase();
        let url = format!("{relay}/api/v1/cds/domain/{clean_dom}");
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("domain lookup failed ({relay}/{clean_dom}): {e}"))?;
        if !resp.status().is_success() {
            return Err(format!(
                "domain lookup ({clean_dom}) returned HTTP {}",
                resp.status()
            ));
        }
        let body: RelayDomainLookupResponse = resp
            .json()
            .await
            .map_err(|e| format!("invalid domain lookup json ({clean_dom}): {e}"))?;
        let d_sth = body
            .domains_sth
            .as_ref()
            .ok_or_else(|| format!("SECURITY: relay {relay} omitted __domains__ KT STH"))?;
        self.verify_and_pin_domain_sth("__domains__", relay, d_sth)
            .await?;
        let ktp = body
            .domains_kt_proof
            .as_ref()
            .ok_or_else(|| format!("SECURITY: relay {relay} omitted KT proof for {clean_dom}"))?;
        let min_pow = self.effective_claim_pow_bits().await + 2;
        let computed_dom_hash = body
            .domain_claim
            .verify(min_pow)
            .map_err(|e| format!("domain claim verification failed for {clean_dom}: {e}"))?;
        if !hex::encode(computed_dom_hash).eq_ignore_ascii_case(&body.claim_hash_hex) {
            return Err(format!("domain claim hash mismatch for {clean_dom}"));
        }
        verify_kt_inclusion_proof(ktp, d_sth)
            .map_err(|e| format!("domain KT inclusion proof invalid for {clean_dom}: {e}"))?;
        if ktp.entry.subject != clean_dom
            || !ktp
                .entry
                .pk_hex
                .eq_ignore_ascii_case(&body.domain_claim.domain_pk_hex)
            || ktp.entry.epoch != body.domain_claim.epoch
        {
            return Err(format!("domain KT entry metadata mismatch for {clean_dom}"));
        }
        let tier = body
            .anchor_tier
            .clone()
            .unwrap_or_else(|| "sovereign-pow".to_string());
        self.pin_verified_domain_root(relay, &clean_dom, &body.domain_claim, &tier)
            .await?;
        Ok(body.domain_claim)
    }

    pub async fn resolve_k_anon(
        &self,
        target: &FsmpAddress,
    ) -> Result<(MailboxClaim, EnterprisePolicy), String> {
        self.resolve_k_anon_hops(target, 0).await
    }

    fn resolve_k_anon_hops<'a>(
        &'a self,
        target: &'a FsmpAddress,
        hop: u8,
    ) -> ResolveClaimFuture<'a> {
        Box::pin(async move {
            if hop > 3 {
                return Err("address redirect loop exceeded max 3 hops".to_string());
            }
            let prefix = target.prefix_bucket_hex();
            let dom = target.domain_str();
            let canonical = target.canonical();
            let relays = self.active_relays().await;
            let now_ms = Utc::now().timestamp_millis().max(0) as u64;
            let min_pow_bits = self
                .effective_claim_pow_bits()
                .await
                .min(self.config.claim_pow_bits);

            let mut any_relay_responded = false;
            let mut last_err = String::from("no relays configured");
            let mut verification_err: Option<String> = None;

            for relay in relays {
                let url = format!("{relay}/api/v1/cds/domain/{dom}/bucket/{prefix}");
                let resp = match self.http.get(&url).send().await {
                    Ok(r) => r,
                    Err(e) => {
                        last_err = format!("relay lookup ({relay}) failed: {e}");
                        continue;
                    }
                };
                if !resp.status().is_success() {
                    last_err = format!("CDS bucket lookup ({relay}) error: {}", resp.status());
                    continue;
                }
                let bucket: RelayBucketResponse = match resp.json().await {
                    Ok(b) => b,
                    Err(e) => {
                        last_err = format!("invalid bucket json ({relay}): {e}");
                        continue;
                    }
                };
                let Some(ref sth) = bucket.sth else {
                    last_err =
                        format!("SECURITY: relay {relay} omitted mandatory KT STH for {dom}");
                    warn!("{last_err}");
                    continue;
                };
                if let Err(e) = self.verify_and_pin_domain_sth(&dom, &relay, sth).await {
                    last_err = e;
                    verification_err = Some(last_err.clone());
                    continue;
                }
                let domain_claim = match bucket.domain_claim.clone() {
                    Some(dc) => {
                        let tier = bucket.anchor_tier.as_deref().unwrap_or("sovereign-pow");
                        if let Err(e) = self.pin_verified_domain_root(&relay, &dom, &dc, tier).await
                        {
                            last_err = e;
                            verification_err = Some(last_err.clone());
                            continue;
                        }
                        dc
                    }
                    None => match self.verify_and_pin_domain_root(&relay, &dom).await {
                        Ok(dc) => dc,
                        Err(e) => {
                            last_err = e;
                            verification_err = Some(last_err.clone());
                            continue;
                        }
                    },
                };
                any_relay_responded = true;

                let mut target_claim: Option<MailboxClaim> = None;
                let mut target_redirect: Option<AddressRedirect> = None;
                let mut verified_candidates: Vec<MailboxClaim> = Vec::new();
                for entry in bucket.entries {
                    let Ok(computed_hash) = entry.claim.verify_against_domain(
                        &domain_claim,
                        None,
                        min_pow_bits,
                        Some(now_ms),
                    ) else {
                        continue;
                    };
                    if !hex::encode(computed_hash).eq_ignore_ascii_case(&entry.claim_hash_hex) {
                        continue;
                    }
                    if verify_merkle_proof(
                        &entry.claim.address,
                        &entry.claim_hash_hex,
                        &entry.proof,
                    )
                    .is_err()
                    {
                        continue;
                    }
                    let Some(ref ktp) = entry.kt_proof else {
                        continue;
                    };
                    if verify_kt_inclusion_proof(ktp, sth).is_err()
                        || ktp.entry.subject != entry.claim.address
                        || !ktp
                            .entry
                            .claim_hash_hex
                            .eq_ignore_ascii_case(&entry.claim_hash_hex)
                        || !ktp
                            .entry
                            .pk_hex
                            .eq_ignore_ascii_case(&entry.claim.ed25519_pk_hex)
                        || ktp.entry.epoch != entry.claim.epoch
                    {
                        continue;
                    }

                    if entry.claim.address == canonical {
                        target_claim = Some(entry.claim.clone());
                        target_redirect = entry.redirect.clone();
                    }
                    if domain_claim.mode == DomainMode::Open || entry.claim.address == canonical {
                        verified_candidates.push(entry.claim);
                    }
                }

                let mut cache_updated = false;
                {
                    let mut cache = self.verified_claims.write().await;
                    for c in verified_candidates {
                        if let Some(existing) = cache.get(&c.address) {
                            if existing.claim.ed25519_pk_hex != c.ed25519_pk_hex {
                                let valid_rotation = c.epoch > existing.claim.epoch
                                    && (domain_claim.mode == DomainMode::Org
                                        || (c
                                            .prev_pk_hex
                                            .eq_ignore_ascii_case(&existing.claim.ed25519_pk_hex)
                                            && c.verify_against_domain(
                                                &domain_claim,
                                                Some(&existing.claim.ed25519_pk_hex),
                                                min_pow_bits,
                                                Some(now_ms),
                                            )
                                            .is_ok()));
                                if !valid_rotation {
                                    if c.address == canonical {
                                        let existing_pk = existing.claim.ed25519_pk_hex.clone();
                                        let msg = format!(
                                        "key-pinning mismatch for {canonical}: relay returned differing Ed25519 public key"
                                    );
                                        drop(cache);
                                        self.record_cds_conflict(
                                            "mailbox_key_pin_mismatch",
                                            &dom,
                                            &canonical,
                                            &existing_pk,
                                            &c.ed25519_pk_hex,
                                            &relay,
                                            &msg,
                                        )
                                        .await;
                                        return Err(msg);
                                    }
                                    continue;
                                }
                            }
                            if c.epoch >= existing.claim.epoch {
                                cache.insert(
                                    c.address.clone(),
                                    CachedVerifiedClaim {
                                        claim: c,
                                        verified_at_ms: now_ms,
                                    },
                                );
                                cache_updated = true;
                            }
                        } else {
                            cache.insert(
                                c.address.clone(),
                                CachedVerifiedClaim {
                                    claim: c,
                                    verified_at_ms: now_ms,
                                },
                            );
                            cache_updated = true;
                        }
                    }
                }
                if cache_updated {
                    self.persist_state().await;
                }

                if let Some(claim) = target_claim {
                    if let Some(redir) = target_redirect {
                        if redir.old_address.eq_ignore_ascii_case(&canonical)
                            && redir.old_pk_hex.eq_ignore_ascii_case(&claim.ed25519_pk_hex)
                            && redir.verify().is_ok()
                        {
                            if let Ok(next_addr) = FsmpAddress::parse(&redir.new_address) {
                                info!(
                                    "Following verified AddressRedirect {} -> {}",
                                    canonical, next_addr
                                );
                                return self.resolve_k_anon_hops(&next_addr, hop + 1).await;
                            }
                        }
                    }
                    let policy = EnterprisePolicy::from_policy_tag(&claim.policy_tag)
                        .map_err(|e| format!("invalid enterprise policy: {e}"))?;
                    return Ok((claim, policy));
                }
            }

            // Offline / relay-outage fallback to locally pinned client key cache
            if !any_relay_responded {
                let cached = self.verified_claims.read().await.get(&canonical).cloned();
                if let Some(c) = cached {
                    let policy = EnterprisePolicy::from_policy_tag(&c.claim.policy_tag)
                        .map_err(|e| format!("invalid cached policy: {e}"))?;
                    warn!(
                        "Using client-side pinned key cache for {canonical} (all relays offline)"
                    );
                    return Ok((c.claim, policy));
                }
                return Err(last_err);
            }

            if let Some(err) = verification_err {
                return Err(err);
            }

            Err(format!("address {canonical} not found on CDS"))
        })
    }

    fn local_attachment_path(&self, k_blob: &[u8; 32]) -> PathBuf {
        let id = hex::encode(blake3::hash(k_blob).as_bytes());
        self.config
            .data_dir
            .join("attachments")
            .join(format!("{id}.enc"))
    }

    pub fn save_local_attachment(&self, k_blob: &[u8; 32], plaintext: &[u8]) -> Result<(), String> {
        let path = self.local_attachment_path(k_blob);
        if path.exists() {
            return Ok(());
        }
        let mut nonce = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new((&self.sync_key).into());
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), plaintext)
            .map_err(|_| "local attachment encryption failed".to_string())?;
        let mut out = Vec::with_capacity(24 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        crate::registry::write_private_file(&path, &out)
            .map_err(|e| format!("write attachment cache failed: {e}"))?;
        Ok(())
    }

    fn read_local_attachment(&self, k_blob: &[u8; 32]) -> Option<Vec<u8>> {
        let path = self.local_attachment_path(k_blob);
        let bytes = std::fs::read(path).ok()?;
        if bytes.len() < 24 {
            return None;
        }
        let cipher = XChaCha20Poly1305::new((&self.sync_key).into());
        cipher
            .decrypt(XNonce::from_slice(&bytes[..24]), &bytes[24..])
            .ok()
    }

    pub async fn fetch_blob_chunks_any_relay(
        &self,
        locators: &[String],
    ) -> Result<Vec<Vec<u8>>, String> {
        if locators.len() > MAX_ATTACHMENT_LOCATORS {
            return Err(format!(
                "locator count {} exceeds max {MAX_ATTACHMENT_LOCATORS}",
                locators.len()
            ));
        }
        let relays = self.active_relays().await;
        let mut chunks = Vec::with_capacity(locators.len());
        for raw_loc in locators {
            let loc = raw_loc.trim().to_ascii_lowercase();
            if !is_valid_locator_hex(&loc) {
                return Err(format!("invalid blob locator format: {raw_loc}"));
            }
            let local_p2p = self.config.p2p_blobs_dir.join(format!("{loc}.bin"));
            if let Ok(bytes) = std::fs::read(&local_p2p) {
                if hex::encode(blake3_hash(&bytes)) == loc {
                    chunks.push(bytes);
                    continue;
                }
                warn!("SECURITY: P2P blob {loc} failed BLAKE3 integrity check; ignoring");
            }
            let mut got: Option<Vec<u8>> = None;
            for relay in &relays {
                let url = format!("{relay}/api/v1/blobs/{loc}");
                if let Ok(r) = self.http.get(&url).send().await {
                    if r.status().is_success() {
                        if let Ok(bytes) = r.bytes().await {
                            let vec_bytes = bytes.to_vec();
                            if hex::encode(blake3_hash(&vec_bytes)) == loc {
                                got = Some(vec_bytes);
                                break;
                            }
                            warn!(
                                "SECURITY: Relay {relay} returned blob {loc} with mismatched BLAKE3 hash"
                            );
                        }
                    }
                }
            }
            match got {
                Some(c) => chunks.push(c),
                None => {
                    return Err(format!(
                        "blob locator {loc} unavailable or invalid hash on relays"
                    ))
                }
            }
        }
        Ok(chunks)
    }

    pub async fn load_attachment_bytes(
        &self,
        meta: &StoredAttachmentMeta,
    ) -> Result<Vec<u8>, String> {
        if meta.locators.len() > MAX_ATTACHMENT_LOCATORS {
            return Err(format!(
                "attachment locators exceed max {MAX_ATTACHMENT_LOCATORS}"
            ));
        }
        if let Some(cached) = self.read_local_attachment(&meta.k_blob) {
            if meta.plaintext_blake3 == [0u8; 32] || blake3_hash(&cached) == meta.plaintext_blake3 {
                return Ok(cached);
            }
        }
        let chunks = self.fetch_blob_chunks_any_relay(&meta.locators).await?;
        let plain = fsmp_wire::decrypt_blob_chunks(&meta.k_blob, &chunks)
            .map_err(|e| format!("blob decrypt failed: {e}"))?;
        if meta.plaintext_blake3 != [0u8; 32] && blake3_hash(&plain) != meta.plaintext_blake3 {
            return Err("attachment plaintext BLAKE3 integrity mismatch".to_string());
        }
        let _ = self.save_local_attachment(&meta.k_blob, &plain);
        Ok(plain)
    }

    pub async fn shred_message_and_attachments(&self, msg_id: String) -> Result<(), String> {
        let k_blobs: Vec<[u8; 32]> = {
            let crdt = self.crdt.read().await;
            crdt.messages
                .get(&msg_id)
                .map(|m| m.attachments.iter().map(|a| a.k_blob).collect())
                .unwrap_or_default()
        };
        for kb in k_blobs {
            let _ = std::fs::remove_file(self.local_attachment_path(&kb));
        }
        self.apply_and_broadcast_mutation(CrdtMutation::ShredMessage { msg_id })
            .await
    }

    async fn upload_blob_chunk_fanout_with(
        http: &reqwest::Client,
        relays: &[String],
        stamp_pow_bits: u32,
        loc: &[u8; 32],
        chunk: Vec<u8>,
    ) -> Result<String, String> {
        let nonce = mine_blob_stamp(loc, stamp_pow_bits);
        let loc_hex = hex::encode(loc);
        let mut successes = 0usize;
        let mut last_err = String::from("no relays available for blob upload");

        for relay in relays.iter().take(MAX_FANOUT_RELAYS) {
            for attempt in 1..=BLOB_UPLOAD_MAX_ATTEMPTS {
                match http
                    .post(format!("{relay}/api/v1/blobs"))
                    .header("Content-Type", "application/octet-stream")
                    .header("X-FSMP-Blob-Nonce", nonce.to_string())
                    .body(chunk.clone())
                    .send()
                    .await
                {
                    Ok(res) if res.status().is_success() => {
                        successes += 1;
                        break;
                    }
                    Ok(res) => {
                        let status = res.status();
                        last_err = format!("blob upload rejected ({relay}): {status}");
                        if is_transient_http_status(status) && attempt < BLOB_UPLOAD_MAX_ATTEMPTS {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                350 * u64::from(attempt),
                            ))
                            .await;
                            continue;
                        }
                        break;
                    }
                    Err(e) => {
                        last_err = format!("blob upload failed ({relay}): {e}");
                        if attempt < BLOB_UPLOAD_MAX_ATTEMPTS {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                350 * u64::from(attempt),
                            ))
                            .await;
                        }
                    }
                }
            }
        }
        if successes == 0 {
            return Err(last_err);
        }
        Ok(loc_hex)
    }

    async fn upload_blob_chunks_parallel(
        &self,
        chunks: Vec<([u8; 32], Vec<u8>)>,
    ) -> Result<Vec<String>, String> {
        let total = chunks.len();
        if total == 0 {
            return Ok(Vec::new());
        }
        let relays = self.active_relays().await;
        let sem = Arc::new(Semaphore::new(BLOB_UPLOAD_CONCURRENCY));
        let mut join_set = JoinSet::new();

        let stamp_pow_bits = self.effective_stamp_pow_bits().await;
        for (idx, (loc, chunk)) in chunks.into_iter().enumerate() {
            let http = self.http.clone();
            let relays_cloned = relays.clone();
            let sem_cloned = sem.clone();
            join_set.spawn(async move {
                let _permit = sem_cloned
                    .acquire_owned()
                    .await
                    .map_err(|e| format!("blob semaphore closed: {e}"))?;
                let loc_hex = Self::upload_blob_chunk_fanout_with(
                    &http,
                    &relays_cloned,
                    stamp_pow_bits,
                    &loc,
                    chunk,
                )
                .await?;
                Ok::<(usize, String), String>((idx, loc_hex))
            });
        }

        let mut locators = vec![String::new(); total];
        while let Some(joined) = join_set.join_next().await {
            let (idx, loc_hex) = joined.map_err(|e| format!("blob upload task failed: {e}"))??;
            locators[idx] = loc_hex;
        }
        Ok(locators)
    }

    fn relay_auth_headers(
        sk: &SigningKey,
        action: &str,
        tag_hex: &str,
        scope: &str,
    ) -> [(&'static str, String); 3] {
        let ts_ms = Utc::now().timestamp_millis().max(0) as u64;
        let (pk_hex, ts_str, sig_hex) = sign_relay_auth(sk, action, tag_hex, ts_ms, scope);
        [
            ("X-FSMP-Auth-Pk", pk_hex),
            ("X-FSMP-Auth-Ts", ts_str),
            ("X-FSMP-Auth-Sig", sig_hex),
        ]
    }

    pub async fn consume_local_pass_commitment(&self, commit_hex: &str) -> bool {
        let removed = self
            .issued_pass_commitments
            .write()
            .await
            .remove(&commit_hex.to_ascii_lowercase());
        if removed {
            self.persist_state().await;
        }
        removed
    }

    pub async fn ack_relay_mail(&self, relay: &str, seqs: &[u64], live_tokens: &[String]) {
        if seqs.is_empty() && live_tokens.is_empty() {
            return;
        }
        let mut sorted_seqs = seqs.to_vec();
        sorted_seqs.sort_unstable();
        sorted_seqs.dedup();
        let seqs_csv: String = sorted_seqs
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let tokens_csv = live_tokens.join(",");
        let scope = format!("{seqs_csv}|{tokens_csv}");
        let tag_hex = hex::encode(self.mailbox_tag);
        let hdrs = Self::relay_auth_headers(&self.master_sk, "relay_ack", &tag_hex, &scope);
        let body = serde_json::json!({
            "mailboxTagHex": tag_hex,
            "seqs": sorted_seqs,
            "liveTokens": live_tokens,
        });
        let _ = self
            .http
            .post(format!("{relay}/api/v1/relay/ack"))
            .header(hdrs[0].0, &hdrs[0].1)
            .header(hdrs[1].0, &hdrs[1].1)
            .header(hdrs[2].0, &hdrs[2].1)
            .json(&body)
            .send()
            .await;
    }

    pub async fn announce_presence_once(&self) {
        let relays = self.active_relays().await;
        let tag_hex = hex::encode(self.mailbox_tag);
        let scope = self.config.direct_endpoint.as_deref().unwrap_or("");
        for relay in relays.iter().take(MAX_FANOUT_RELAYS) {
            let hdrs =
                Self::relay_auth_headers(&self.master_sk, "presence_heartbeat", &tag_hex, scope);
            let body = serde_json::json!({
                "mailboxTagHex": tag_hex,
                "directEndpoint": self.config.direct_endpoint,
            });
            let _ = self
                .http
                .post(format!("{relay}/api/v1/presence/heartbeat"))
                .header(hdrs[0].0, &hdrs[0].1)
                .header(hdrs[1].0, &hdrs[1].1)
                .header(hdrs[2].0, &hdrs[2].1)
                .json(&body)
                .send()
                .await;
        }
    }

    async fn upload_blob_chunks_to_base_url(
        &self,
        http_client: &reqwest::Client,
        base_url: &str,
        chunks: &[([u8; 32], Vec<u8>)],
        direct_p2p: bool,
    ) -> Result<(), String> {
        if chunks.is_empty() {
            return Ok(());
        }
        let sem = Arc::new(Semaphore::new(BLOB_UPLOAD_CONCURRENCY));
        let mut join_set = JoinSet::new();
        let endpoint = if direct_p2p {
            format!("{base_url}/fsmp/v1/direct-blob")
        } else {
            format!("{base_url}/api/v1/blobs")
        };

        let stamp_pow_bits = self.effective_stamp_pow_bits().await;
        for (loc, chunk) in chunks.iter() {
            let http = http_client.clone();
            let ep = endpoint.clone();
            let nonce = mine_blob_stamp(loc, stamp_pow_bits);
            let data = chunk.clone();
            let sem_cloned = sem.clone();
            join_set.spawn(async move {
                let _permit = sem_cloned
                    .acquire_owned()
                    .await
                    .map_err(|e| format!("blob semaphore closed: {e}"))?;
                let mut last_err = format!("blob upload failed ({ep})");
                for attempt in 1..=BLOB_UPLOAD_MAX_ATTEMPTS {
                    match http
                        .post(&ep)
                        .header("Content-Type", "application/octet-stream")
                        .header("X-FSMP-Blob-Nonce", nonce.to_string())
                        .body(data.clone())
                        .send()
                        .await
                    {
                        Ok(res) if res.status().is_success() => return Ok(()),
                        Ok(res) => {
                            let status = res.status();
                            last_err = format!("blob upload rejected ({ep}): {status}");
                            if is_transient_http_status(status)
                                && attempt < BLOB_UPLOAD_MAX_ATTEMPTS
                            {
                                tokio::time::sleep(std::time::Duration::from_millis(
                                    300 * u64::from(attempt),
                                ))
                                .await;
                                continue;
                            }
                            break;
                        }
                        Err(e) => {
                            last_err = format!("blob upload error ({ep}): {e}");
                            if attempt < BLOB_UPLOAD_MAX_ATTEMPTS {
                                tokio::time::sleep(std::time::Duration::from_millis(
                                    300 * u64::from(attempt),
                                ))
                                .await;
                            }
                        }
                    }
                }
                Err(last_err)
            });
        }

        while let Some(joined) = join_set.join_next().await {
            joined.map_err(|e| format!("blob upload task failed: {e}"))??;
        }
        Ok(())
    }

    async fn post_frame_single_url(
        &self,
        http_client: &reqwest::Client,
        url: &str,
        frame: &[u8; FRAME_SIZE],
        fallback: Option<&[u8; FRAME_SIZE]>,
    ) -> Result<(reqwest::StatusCode, String), String> {
        let send_one = |f: &[u8; FRAME_SIZE]| {
            http_client
                .post(url)
                .header("Content-Type", "application/octet-stream")
                .body(f.to_vec())
                .send()
        };
        let mut resp = send_one(frame).await.map_err(|e| format!("{url}: {e}"))?;
        if resp.status() == reqwest::StatusCode::PAYMENT_REQUIRED {
            if let Some(fb) = fallback {
                resp = send_one(fb).await.map_err(|e| format!("{url}: {e}"))?;
            }
        }
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if status.is_success() {
            Ok((status, text))
        } else {
            Err(format!("{url} returned {status}: {text}"))
        }
    }

    async fn deliver_payload(
        &self,
        dest_mailbox_tag: &[u8; 32],
        frame: &[u8; FRAME_SIZE],
        chunks: &[([u8; 32], Vec<u8>)],
        fallback_frame_without_pass: Option<&[u8; FRAME_SIZE]>,
    ) -> Result<String, String> {
        let relays = self.hrw_ranked_relays(dest_mailbox_tag).await;
        let dest_tag_hex = hex::encode(dest_mailbox_tag);
        let mut direct_endpoint: Option<String> = None;
        let mut live_relays: Vec<String> = Vec::new();
        let mut other_relays: Vec<String> = Vec::new();

        for relay in relays.iter().take(MAX_FANOUT_RELAYS) {
            let p_url = format!("{relay}/api/v1/presence/{dest_tag_hex}");
            if let Ok(Ok(res)) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                self.http.get(&p_url).send(),
            )
            .await
            {
                if res.status().is_success() {
                    if let Ok(pres) = res.json::<RelayPresenceResponse>().await {
                        if direct_endpoint.is_none() {
                            direct_endpoint = pres.direct_endpoint.clone();
                        }
                        if pres.live_relay_ready {
                            live_relays.push(relay.clone());
                            continue;
                        }
                    }
                }
            }
            other_relays.push(relay.clone());
        }

        if let Some(ref direct_ep) = direct_endpoint {
            let allow_private =
                std::env::var("FSMP_ALLOW_PRIVATE_PEERS").ok().as_deref() == Some("1");
            if let Ok(ep) = validate_remote_endpoint(direct_ep, allow_private, true).await {
                let p2p_http = match ep.pinned_addr {
                    Some(addr) => reqwest::Client::builder()
                        .redirect(reqwest::redirect::Policy::none())
                        .connect_timeout(std::time::Duration::from_secs(6))
                        .timeout(std::time::Duration::from_secs(45))
                        .resolve(&ep.host, addr)
                        .build()
                        .ok(),
                    None => Some(self.http.clone()),
                };
                if let Some(client) = p2p_http {
                    if self
                        .upload_blob_chunks_to_base_url(&client, &ep.clean_url, chunks, true)
                        .await
                        .is_ok()
                        && self
                            .post_frame_single_url(
                                &client,
                                &format!("{}/fsmp/v1/direct-frame", ep.clean_url),
                                frame,
                                fallback_frame_without_pass,
                            )
                            .await
                            .is_ok()
                    {
                        return Ok("direct-p2p".to_string());
                    }
                }
                warn!(
                    "Direct P2P delivery to {} unavailable; falling back to single relay",
                    ep.clean_url
                );
            } else {
                warn!("SECURITY: Blocked unsafe direct P2P endpoint {direct_ep}");
            }
        }

        let mut ordered = live_relays;
        ordered.extend(other_relays);
        let mut last_err = String::from("no relays available");
        for relay in ordered {
            if let Err(e) = self
                .upload_blob_chunks_to_base_url(&self.http, &relay, chunks, false)
                .await
            {
                last_err = e;
                continue;
            }
            match self
                .post_frame_single_url(
                    &self.http,
                    &format!("{relay}/api/v1/relay/frame"),
                    frame,
                    fallback_frame_without_pass,
                )
                .await
            {
                Ok((_st, body_text)) => {
                    let parsed = serde_json::from_str::<serde_json::Value>(&body_text).ok();
                    let transport = parsed
                        .as_ref()
                        .and_then(|v| v.get("delivery"))
                        .and_then(|d| d.as_str())
                        .unwrap_or("parked-offline")
                        .to_string();
                    return Ok(transport);
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    pub async fn post_frame(&self, frame: &[u8; FRAME_SIZE]) -> Result<(), String> {
        let mut target_tag = [0u8; 32];
        target_tag.copy_from_slice(&frame[6..38]);
        let relays = self.hrw_ranked_relays(&target_tag).await;
        let mut successes = 0usize;
        let mut last_err = String::from("no relays available");

        for relay in relays.iter().take(MAX_FANOUT_RELAYS) {
            for attempt in 1..=FRAME_POST_MAX_ATTEMPTS {
                match self
                    .http
                    .post(format!("{relay}/api/v1/relay/frame"))
                    .header("Content-Type", "application/octet-stream")
                    .body(frame.to_vec())
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        successes += 1;
                        break;
                    }
                    Ok(resp) => {
                        let status = resp.status();
                        let text = resp.text().await.unwrap_or_default();
                        last_err = format!("relay ({relay}) rejected frame ({status}): {text}");
                        // Do not retry 402 so caller can fall back from Blind Contact Pass to micro-PoW
                        if is_transient_http_status(status) && attempt < FRAME_POST_MAX_ATTEMPTS {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                350 * u64::from(attempt),
                            ))
                            .await;
                            continue;
                        }
                        break;
                    }
                    Err(e) => {
                        last_err = format!("relay post ({relay}) failed: {e}");
                        if attempt < FRAME_POST_MAX_ATTEMPTS {
                            tokio::time::sleep(std::time::Duration::from_millis(
                                350 * u64::from(attempt),
                            ))
                            .await;
                        }
                    }
                }
            }
        }

        if successes == 0 {
            return Err(last_err);
        }
        Ok(())
    }

    pub async fn send_message(
        &self,
        raw_recipient: &str,
        subject: &str,
        body_markdown: &str,
        auth_mode: AuthMode,
    ) -> Result<StoredMessage, String> {
        self.send_message_with_attachments(
            raw_recipient,
            subject,
            body_markdown,
            Vec::new(),
            auth_mode,
        )
        .await
    }

    pub async fn record_oversize_bounce_once(
        &self,
        raw_recipient: &str,
        orig_subject: &str,
        total_bytes: usize,
    ) {
        let clean_subj = if orig_subject.trim().is_empty() {
            "(no subject)"
        } else {
            orig_subject.trim()
        };
        let bounce_subject = format!("Undelivered: {clean_subj} (exceeds 25 MiB limit)");
        {
            let crdt = self.crdt.read().await;
            if crdt.messages.values().any(|m| {
                !m.shredded && m.from.starts_with("postmaster@") && m.subject == bounce_subject
            }) {
                return;
            }
        }
        let actual_mib = (total_bytes as f64) / (1024.0 * 1024.0);
        let max_mib = (MAX_TOTAL_ATTACHMENT_BYTES as f64) / (1024.0 * 1024.0);
        let postmaster_addr = format!("postmaster@{}.fsmp", self.config.address.domain_str());
        let stored = StoredMessage {
            msg_id: format!("msg-{}", Uuid::new_v4()),
            thread_id: format!("thr-{}", Uuid::new_v4()),
            from: postmaster_addr,
            to: self.config.address.canonical(),
            subject: bounce_subject,
            body_markdown: format!(
                "Your message to {raw_recipient} was NOT sent because its attachments total {actual_mib:.1} MiB, which exceeds the {max_mib:.1} MiB FSMP protocol limit.\n\nPlease delete or shrink the queued message in your email client's Outbox."
            ),
            sent_at_utc: Utc::now().to_rfc3339(),
            auth_mode: AuthMode::SignedNonRepudiable,
            compliance_audited: false,
            compliance_notice: None,
            folder: Folder::Inbox,
            read: false,
            starred: false,
            labels: BTreeSet::new(),
            legacy_downgraded: false,
            shredded: false,
            content_digest_hex: None,
            request_delivery_receipt: false,
            delivery_receipt: None,
            trusted_pass: true,
            delivery_transport: None,
            attachments: Vec::new(),
        };
        let _ = self
            .apply_and_broadcast_mutation(CrdtMutation::RecordMessage { msg: stored })
            .await;
    }

    pub async fn send_message_with_attachments(
        &self,
        raw_recipient: &str,
        subject: &str,
        body_markdown: &str,
        outgoing_attachments: Vec<OutgoingAttachment>,
        auth_mode: AuthMode,
    ) -> Result<StoredMessage, String> {
        self.send_message_with_options(
            raw_recipient,
            subject,
            body_markdown,
            outgoing_attachments,
            auth_mode,
            false,
        )
        .await
    }

    pub async fn send_message_with_options(
        &self,
        raw_recipient: &str,
        subject: &str,
        body_markdown: &str,
        outgoing_attachments: Vec<OutgoingAttachment>,
        auth_mode: AuthMode,
        request_delivery_receipt: bool,
    ) -> Result<StoredMessage, String> {
        if let Some(err) = self.identity_error.read().await.clone() {
            return Err(format!("IDENTITY_REJECTED: {err}"));
        }

        let total_att_bytes: usize = outgoing_attachments.iter().map(|a| a.data.len()).sum();
        if total_att_bytes > MAX_TOTAL_ATTACHMENT_BYTES {
            let mib = (total_att_bytes as f64) / (1024.0 * 1024.0);
            warn!(
                "FSMP_ALERT: Rejected \"{subject}\" to {raw_recipient}: attachments ({mib:.1} MiB) exceed 25 MiB limit"
            );
            self.record_oversize_bounce_once(raw_recipient, subject, total_att_bytes)
                .await;
            return Err(format!(
                "SIZE_LIMIT_EXCEEDED: attachment size ({mib:.1} MiB) exceeds FSMP 25 MiB protocol limit"
            ));
        }

        let route = parse_bridge_recipient(raw_recipient).map_err(|e| e.to_string())?;
        let now_str = Utc::now().to_rfc3339();
        let msg_id = format!("msg-{}", Uuid::new_v4());
        let thread_id = format!("thr-{}", Uuid::new_v4());

        match route {
            RouteTarget::LegacySmtpBridge(legacy_addr) => {
                let item = LegacyOutboxItem {
                    msg_id: msg_id.clone(),
                    to: legacy_addr.clone(),
                    subject: subject.to_string(),
                    queued_at_utc: now_str.clone(),
                };
                self.legacy_outbox.write().await.push(item);

                let stored = StoredMessage {
                    msg_id,
                    thread_id,
                    from: self.config.address.canonical(),
                    to: legacy_addr,
                    subject: subject.to_string(),
                    body_markdown: body_markdown.to_string(),
                    sent_at_utc: now_str,
                    auth_mode,
                    compliance_audited: false,
                    compliance_notice: Some(
                        "Queued for Legacy SMTP Bridge (trust downgrade outside FSMP)".to_string(),
                    ),
                    folder: Folder::Sent,
                    read: true,
                    starred: false,
                    labels: BTreeSet::new(),
                    legacy_downgraded: true,
                    shredded: false,
                    content_digest_hex: None,
                    request_delivery_receipt: false,
                    delivery_receipt: None,
                    trusted_pass: true,
                    delivery_transport: None,
                    attachments: Vec::new(),
                };
                self.apply_and_broadcast_mutation(CrdtMutation::RecordMessage {
                    msg: stored.clone(),
                })
                .await?;
                Ok(stored)
            }
            RouteTarget::Native(target_addr) => {
                let target_canonical = target_addr.canonical();
                let already_trusted = self
                    .crdt
                    .read()
                    .await
                    .trusted_contacts
                    .contains(&target_canonical);
                if !already_trusted {
                    let _ = self
                        .apply_and_broadcast_mutation(CrdtMutation::TrustContact {
                            address: target_canonical.clone(),
                        })
                        .await;
                }

                let (claim, policy) = self.resolve_k_anon(&target_addr).await?;
                let static_x_pk: [u8; 32] = hex::decode(&claim.x25519_pk_hex)
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "invalid x25519 pk len".to_string())?;
                let static_ml_pk =
                    hex::decode(&claim.mlkem768_pk_hex).map_err(|e| e.to_string())?;
                let (x_pk, ml_pk) = self
                    .fetch_verified_recipient_prekey(&claim)
                    .await
                    .unwrap_or((static_x_pk, static_ml_pk));
                let dest_mailbox_tag: [u8; 32] = hex::decode(&claim.mailbox_tag_hex)
                    .map_err(|e| e.to_string())?
                    .try_into()
                    .map_err(|_| "invalid mailbox tag len".to_string())?;

                // Pre-register a signed, single-use Blind Contact Pass for replies
                let mut reply_pass = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut reply_pass);
                let reply_commit = hex::encode(blake3::hash(&reply_pass).as_bytes());
                {
                    self.issued_pass_commitments
                        .write()
                        .await
                        .insert(reply_commit.clone());
                    self.persist_state().await;
                }
                let self_tag_hex = hex::encode(self.mailbox_tag);
                let pass_scope = hex::encode(blake3::hash(reply_commit.as_bytes()).as_bytes());
                let relays = self.active_relays().await;
                let pass_body = serde_json::json!({
                    "mailboxTagHex": self_tag_hex,
                    "commitmentsHex": [reply_commit],
                });
                for relay in relays.iter().take(MAX_FANOUT_RELAYS) {
                    let hdrs = Self::relay_auth_headers(
                        &self.master_sk,
                        "passes_register",
                        &self_tag_hex,
                        &pass_scope,
                    );
                    let _ = self
                        .http
                        .post(format!("{relay}/api/v1/passes/register"))
                        .header(hdrs[0].0, &hdrs[0].1)
                        .header(hdrs[1].0, &hdrs[1].1)
                        .header(hdrs[2].0, &hdrs[2].1)
                        .json(&pass_body)
                        .send()
                        .await;
                }

                // Encrypt attachments locally first (deferring upload so Direct P2P skips public relays)
                let mut wire_attachments = Vec::with_capacity(outgoing_attachments.len());
                let mut stored_attachments = Vec::with_capacity(outgoing_attachments.len());
                let mut all_chunks: Vec<([u8; 32], Vec<u8>)> = Vec::new();
                for att in outgoing_attachments {
                    let pt_digest = blake3_hash(&att.data);
                    let (k_blob, chunks) =
                        fsmp_wire::encrypt_blob_chunks(&att.data).map_err(|e| e.to_string())?;
                    self.save_local_attachment(&k_blob, &att.data)?;
                    let locators: Vec<String> =
                        chunks.iter().map(|(loc, _)| hex::encode(loc)).collect();
                    all_chunks.extend(chunks);
                    wire_attachments.push(fsmp_wire::AttachmentPointer {
                        filename: att.filename.clone(),
                        mime_type: att.mime_type.clone(),
                        real_size: att.data.len() as u64,
                        k_blob,
                        plaintext_blake3: pt_digest,
                        locators: locators.clone(),
                    });
                    stored_attachments.push(StoredAttachmentMeta {
                        filename: att.filename,
                        mime_type: att.mime_type,
                        real_size: att.data.len() as u64,
                        k_blob,
                        plaintext_blake3: pt_digest,
                        locators,
                    });
                }

                let (escrow_owned, compliance_audited, compliance_notice) = match &policy {
                    EnterprisePolicy::ModelAPureZk => (None, false, None),
                    EnterprisePolicy::ModelBThresholdEscrow {
                        threshold,
                        total,
                        escrow_x25519_pk_hex,
                        escrow_mlkem768_pk_hex,
                    } => {
                        let esc_x: [u8; 32] = hex::decode(escrow_x25519_pk_hex)
                            .map_err(|e| format!("invalid escrow x25519 pk: {e}"))?
                            .try_into()
                            .map_err(|_| "invalid escrow x25519 pk len".to_string())?;
                        let esc_ml = hex::decode(escrow_mlkem768_pk_hex)
                            .map_err(|e| format!("invalid escrow mlkem ek: {e}"))?;
                        (
                            Some((esc_x, esc_ml)),
                            true,
                            Some(format!(
                                "Enterprise Model B Escrow ({threshold}-of-{total})"
                            )),
                        )
                    }
                };
                let escrow_ref = escrow_owned.as_ref().map(|(x, m)| (x, m.as_slice()));

                let mut env_content = EnvelopeContent {
                    msg_id: msg_id.clone(),
                    thread_id: thread_id.clone(),
                    in_reply_to: None,
                    sent_at_utc: now_str.clone(),
                    sender_address: self.config.address.canonical(),
                    sender_ed25519_pk: self.master_sk.verifying_key().to_bytes(),
                    sender_x25519_pk: self.xwing_kp.x25519_pk,
                    recipient_address: target_canonical.clone(),
                    subject: subject.to_string(),
                    body_markdown: body_markdown.to_string(),
                    reply_pass_token: Some(reply_pass),
                    attachments: wire_attachments,
                    request_delivery_receipt,
                    delivery_receipt: None,
                    identity_attestation: None,
                    compliance_audited,
                    compliance_notice,
                };

                let maybe_pass = {
                    let mut passes = self.contact_passes.write().await;
                    passes.get_mut(&target_canonical).and_then(|q| {
                        if q.is_empty() {
                            None
                        } else {
                            Some(q.remove(0))
                        }
                    })
                };
                let coarse_ttl_day = ((Utc::now().timestamp() / 86_400) + 14) as u16;
                let mut final_kind = FrameKind::MailDirect;

                let stamp_bits = self.effective_stamp_pow_bits().await;
                let frame = match seal_envelope_with_kind(
                    FrameKind::MailDirect,
                    env_content.clone(),
                    auth_mode,
                    &self.master_sk,
                    &self.xwing_kp.x25519_sk,
                    &x_pk,
                    &ml_pk,
                    escrow_ref,
                    dest_mailbox_tag,
                    maybe_pass,
                    coarse_ttl_day,
                    stamp_bits,
                ) {
                    Ok(frame) => frame,
                    Err(WireError::EnvelopeTooLarge(_)) => {
                        final_kind = FrameKind::BlobManifest;
                        let manifest = OverflowManifest {
                            body_markdown: env_content.body_markdown.clone(),
                            attachments: env_content.attachments.clone(),
                        };
                        let manifest_bytes =
                            serde_json::to_vec(&manifest).map_err(|e| e.to_string())?;
                        let manifest_digest = blake3_hash(&manifest_bytes);
                        let (k_blob, m_chunks) = fsmp_wire::encrypt_blob_chunks(&manifest_bytes)
                            .map_err(|e| e.to_string())?;
                        let locators: Vec<String> =
                            m_chunks.iter().map(|(loc, _)| hex::encode(loc)).collect();
                        all_chunks.extend(m_chunks);
                        env_content.body_markdown = String::new();
                        env_content.attachments = vec![fsmp_wire::AttachmentPointer {
                            filename: "__fsmp_manifest__.json".to_string(),
                            mime_type: SENTINEL_MANIFEST_MIME.to_string(),
                            real_size: manifest_bytes.len() as u64,
                            k_blob,
                            plaintext_blake3: manifest_digest,
                            locators,
                        }];
                        seal_envelope_with_kind(
                            FrameKind::BlobManifest,
                            env_content.clone(),
                            auth_mode,
                            &self.master_sk,
                            &self.xwing_kp.x25519_sk,
                            &x_pk,
                            &ml_pk,
                            escrow_ref,
                            dest_mailbox_tag,
                            maybe_pass,
                            coarse_ttl_day,
                            stamp_bits,
                        )
                        .map_err(|e| e.to_string())?
                    }
                    Err(e) => return Err(e.to_string()),
                };

                let fallback_frame = if maybe_pass.is_some() {
                    Some(
                        seal_envelope_with_kind(
                            final_kind,
                            env_content.clone(),
                            auth_mode,
                            &self.master_sk,
                            &self.xwing_kp.x25519_sk,
                            &x_pk,
                            &ml_pk,
                            escrow_ref,
                            dest_mailbox_tag,
                            None,
                            coarse_ttl_day,
                            stamp_bits,
                        )
                        .map_err(|err| err.to_string())?,
                    )
                } else {
                    None
                };

                let content_digest_hex = hex::encode(compute_content_digest(&env_content));
                let delivery_transport = self
                    .deliver_payload(
                        &dest_mailbox_tag,
                        &frame,
                        &all_chunks,
                        fallback_frame.as_ref(),
                    )
                    .await?;

                let stored = StoredMessage {
                    msg_id,
                    thread_id,
                    from: self.config.address.canonical(),
                    to: target_canonical,
                    subject: subject.to_string(),
                    body_markdown: body_markdown.to_string(),
                    sent_at_utc: now_str,
                    auth_mode,
                    compliance_audited: env_content.compliance_audited,
                    compliance_notice: env_content.compliance_notice,
                    folder: Folder::Sent,
                    read: true,
                    starred: false,
                    labels: BTreeSet::new(),
                    legacy_downgraded: false,
                    shredded: false,
                    content_digest_hex: Some(content_digest_hex),
                    request_delivery_receipt,
                    delivery_receipt: None,
                    trusted_pass: true,
                    delivery_transport: Some(delivery_transport),
                    attachments: stored_attachments,
                };
                self.apply_and_broadcast_mutation(CrdtMutation::RecordMessage {
                    msg: stored.clone(),
                })
                .await?;
                Ok(stored)
            }
        }
    }

    pub async fn apply_and_broadcast_mutation(&self, mutation: CrdtMutation) -> Result<(), String> {
        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let op = {
            let mut crdt = self.crdt.write().await;
            crdt.create_local_op(mutation, now_ms, &self.sync_key, &self.device_sk)
                .map_err(|e| e.to_string())?
        };
        self.persist_state().await;

        let mut op_cbor = Vec::new();
        ciborium::ser::into_writer(&op, &mut op_cbor).map_err(|e| e.to_string())?;
        let frame_payload = if op_cbor.len() <= CRDT_MAX_CBOR {
            op_cbor
        } else {
            let (k_blob, chunks) =
                fsmp_wire::encrypt_blob_chunks(&op_cbor).map_err(|e| e.to_string())?;
            let locators = self.upload_blob_chunks_parallel(chunks).await?;
            let ptr = CrdtOverflowPtr {
                fsmp_crdt_blob_v1: true,
                k_blob,
                locators,
            };
            let mut ptr_cbor = Vec::new();
            ciborium::ser::into_writer(&ptr, &mut ptr_cbor).map_err(|e| e.to_string())?;
            ptr_cbor
        };
        if frame_payload.len() <= CRDT_MAX_CBOR {
            let coarse_ttl_day = ((Utc::now().timestamp() / 86_400) + 14) as u16;
            let stamp_bits = self.effective_stamp_pow_bits().await;
            let frame = pack_crdt_frame(
                self.crdt_sync_tag,
                &self.sync_key,
                &frame_payload,
                None,
                coarse_ttl_day,
                stamp_bits,
            )
            .map_err(|e| e.to_string())?;
            let _ = self.post_frame(&frame).await;
        }
        Ok(())
    }

    pub async fn poll_once(&self) {
        self.poll_mail_queue().await;
        self.poll_crdt_queue().await;
    }

    async fn collect_decryption_candidates(&self) -> (Vec<XWingKeyPair>, Vec<(u32, bool)>) {
        let mut seen_ids = HashSet::new();
        let mut kps = Vec::new();
        let mut meta = Vec::new();
        let consumed: HashSet<u32> = {
            let crdt = self.crdt.read().await;
            crdt.consumed_prekey_ids.clone()
        };
        {
            let vault = self.prekeys.read().await;
            for s in &vault.signed_prekeys {
                if !consumed.contains(&s.prekey_id) && seen_ids.insert(s.prekey_id) {
                    if let Ok(kp) = s.to_xwing_kp() {
                        kps.push(kp);
                        meta.push((s.prekey_id, false));
                    }
                }
            }
            for o in &vault.one_time_prekeys {
                if !consumed.contains(&o.prekey_id) && seen_ids.insert(o.prekey_id) {
                    if let Ok(kp) = o.to_xwing_kp() {
                        kps.push(kp);
                        meta.push((o.prekey_id, true));
                    }
                }
            }
        }
        {
            let crdt = self.crdt.read().await;
            for pk in crdt.active_prekeys.values() {
                if crdt.consumed_prekey_ids.contains(&pk.prekey_id)
                    || !seen_ids.insert(pk.prekey_id)
                {
                    continue;
                }
                if let Ok(kp) = xwing_from_seed96(pk.x25519_sk, pk.ml_d, pk.ml_z) {
                    kps.push(kp);
                    meta.push((pk.prekey_id, pk.kind == "one-time"));
                }
            }
        }
        (kps, meta)
    }

    pub async fn ingest_inbound_mail_frame(
        &self,
        frame_arr: &[u8; FRAME_SIZE],
        lane_is_priority: bool,
        delivery_transport: &str,
    ) -> Result<IngestOutcome, String> {
        let mut attempt_res = {
            let (prekey_kps, prekey_meta) = self.collect_decryption_candidates().await;
            let mut key_refs: Vec<&XWingKeyPair> = Vec::with_capacity(1 + prekey_kps.len());
            key_refs.push(&self.xwing_kp);
            for kp in &prekey_kps {
                key_refs.push(kp);
            }
            open_asymmetric_frame_any_key(frame_arr, &key_refs).map(|(opened, matched_idx)| {
                let matched_info = if matched_idx > 0 {
                    Some(prekey_meta[matched_idx - 1])
                } else {
                    None
                };
                (opened, matched_info)
            })
        };

        if matches!(attempt_res, Err(WireError::Aead | WireError::Kem(_))) {
            // Pull sibling devices' synced prekeys from CRDT before declaring undecryptable
            self.poll_crdt_queue().await;
            let (prekey_kps, prekey_meta) = self.collect_decryption_candidates().await;
            let mut key_refs: Vec<&XWingKeyPair> = Vec::with_capacity(1 + prekey_kps.len());
            key_refs.push(&self.xwing_kp);
            for kp in &prekey_kps {
                key_refs.push(kp);
            }
            attempt_res =
                open_asymmetric_frame_any_key(frame_arr, &key_refs).map(|(opened, matched_idx)| {
                    let matched_info = if matched_idx > 0 {
                        Some(prekey_meta[matched_idx - 1])
                    } else {
                        None
                    };
                    (opened, matched_info)
                });
        }

        let (opened, matched_prekey) = match attempt_res {
            Ok(pair) => pair,
            Err(
                WireError::AuthenticationFailed(_)
                | WireError::Cbor(_)
                | WireError::UnknownFrameKind(_),
            ) => return Ok(IngestOutcome::HandledNoOp),
            Err(_) => return Ok(IngestOutcome::Undecryptable),
        };

        if let Some((matched_id, is_otk)) = matched_prekey {
            if is_otk {
                {
                    let mut vault = self.prekeys.write().await;
                    vault.one_time_prekeys.retain(|p| p.prekey_id != matched_id);
                    self.persist_prekeys_vault(&vault);
                }
                let _ = self
                    .apply_and_broadcast_mutation(CrdtMutation::ConsumeOneTimePrekey {
                        prekey_id: matched_id,
                    })
                    .await;
            }
        }
        if opened.kind == FrameKind::CoverTraffic {
            return Ok(IngestOutcome::HandledNoOp);
        }
        if !matches!(
            opened.kind,
            FrameKind::MailDirect | FrameKind::BlobManifest | FrameKind::DeliveryReceipt
        ) || !opened.auth_verified
        {
            return Ok(IngestOutcome::HandledNoOp);
        }
        let Some(authed) = opened.envelope else {
            return Ok(IngestOutcome::HandledNoOp);
        };

        // Mandatory mutual Sender <-> Merkle Ledger Anti-Spoofing check (Ed25519 + X25519)
        let Ok(sender_addr) = FsmpAddress::parse(&authed.content.sender_address) else {
            warn!(
                "SECURITY: Dropped envelope with invalid sender address {}",
                authed.content.sender_address
            );
            return Ok(IngestOutcome::HandledNoOp);
        };
        let sender_ed_hex = hex::encode(authed.content.sender_ed25519_pk);
        let sender_x_hex = hex::encode(authed.content.sender_x25519_pk);
        let resolved_claim = {
            let cached = self
                .verified_claims
                .read()
                .await
                .get(&sender_addr.canonical())
                .cloned();
            match cached {
                Some(c)
                    if c.claim.ed25519_pk_hex.eq_ignore_ascii_case(&sender_ed_hex)
                        && c.claim.x25519_pk_hex.eq_ignore_ascii_case(&sender_x_hex) =>
                {
                    Some(c.claim)
                }
                _ => self
                    .resolve_k_anon(&sender_addr)
                    .await
                    .ok()
                    .map(|(cl, _)| cl),
            }
        };
        let sender_claim = match resolved_claim {
            Some(cl)
                if verify_sender_claim_binding(
                    &authed.content,
                    &cl.address,
                    &cl.ed25519_pk_hex,
                    &cl.x25519_pk_hex,
                )
                .is_ok() =>
            {
                let is_org_dom = self
                    .pinned_org_roots
                    .read()
                    .await
                    .get(&sender_addr.domain_str())
                    .is_some_and(|p| p.mode == "org");
                if is_org_dom && (cl.domain_pk_hex.is_none() || cl.org_cert_sig_hex.is_none()) {
                    None
                } else {
                    Some(cl)
                }
            }
            _ => None,
        };
        let Some(sender_claim) = sender_claim else {
            warn!(
                "SECURITY: Dropped spoofed envelope claiming sender {} with unverified key {}",
                authed.content.sender_address,
                &sender_ed_hex[..16.min(sender_ed_hex.len())]
            );
            return Ok(IngestOutcome::HandledNoOp);
        };

        if opened.kind == FrameKind::DeliveryReceipt {
            if let Some(receipt) = authed.content.delivery_receipt {
                if receipt.recipient_address == sender_addr.canonical()
                    && receipt.recipient_ed25519_pk == authed.content.sender_ed25519_pk
                    && !receipt.msg_id.is_empty()
                    && receipt.msg_id.len() <= 128
                {
                    self.poll_crdt_queue().await;
                    let admit_receipt = {
                        let crdt = self.crdt.read().await;
                        if crdt.shredded_ids.contains(&receipt.msg_id) {
                            false
                        } else if let Some(m) = crdt.messages.get(&receipt.msg_id) {
                            m.folder == Folder::Sent
                                && m.to.split(',').any(|a| {
                                    a.trim().eq_ignore_ascii_case(&sender_addr.canonical())
                                })
                                && m.content_digest_hex.as_deref().is_some_and(|d| {
                                    d.eq_ignore_ascii_case(&receipt.content_digest_hex)
                                })
                        } else {
                            true
                        }
                    };
                    if admit_receipt {
                        let _ = self
                            .apply_and_broadcast_mutation(CrdtMutation::RecordDeliveryReceipt {
                                msg_id: receipt.msg_id.clone(),
                                receipt,
                            })
                            .await;
                        return Ok(IngestOutcome::IngestedNew);
                    }
                    warn!(
                        "SECURITY: Dropped spoofed/mismatched delivery receipt for msg_id {} from {}",
                        receipt.msg_id,
                        sender_addr
                    );
                }
            }
            return Ok(IngestOutcome::HandledNoOp);
        }

        // Anti-Spam Screening: same-org (with matching domainPkHex & org cert), trusted allowlist, or Blind Contact Pass -> Inbox
        let my_org_root_pk = self.own_org_root_pk_hex().await;
        let is_same_org = is_verified_same_org(
            &self.config.address,
            my_org_root_pk.as_deref(),
            &sender_addr,
            sender_claim.domain_pk_hex.as_deref(),
            sender_claim.org_cert_sig_hex.is_some(),
        );
        let is_trusted = self
            .crdt
            .read()
            .await
            .trusted_contacts
            .contains(&sender_addr.canonical());
        let trusted_pass = lane_is_priority || is_trusted || is_same_org;
        let policy = self.inbound_policy.read().await.clone();
        let dest_folder = match policy.as_str() {
            "open-pow" => Folder::Inbox,
            "strict-allowlist" => {
                if !trusted_pass {
                    warn!(
                        "ANTI-SPAM: Dropped untrusted PoW message from {} under strict-allowlist",
                        sender_addr
                    );
                    return Ok(IngestOutcome::HandledNoOp);
                }
                Folder::Inbox
            }
            _ => {
                if trusted_pass {
                    Folder::Inbox
                } else {
                    Folder::Requests
                }
            }
        };

        let msg_content_digest_hex = hex::encode(compute_content_digest(&authed.content));
        let mut body_text = authed.content.body_markdown.clone();
        let mut raw_pointers = authed.content.attachments.clone();
        if let Some(manifest_idx) = raw_pointers
            .iter()
            .position(|a| a.mime_type == SENTINEL_MANIFEST_MIME)
        {
            let mp = raw_pointers.remove(manifest_idx);
            if mp.plaintext_blake3 == [0u8; 32] || mp.locators.len() > MAX_ATTACHMENT_LOCATORS {
                warn!("SECURITY: Dropped inbound overflow manifest missing BLAKE3 digest or exceeding locator limit");
                return Ok(IngestOutcome::HandledNoOp);
            }
            let Ok(chunks) = self.fetch_blob_chunks_any_relay(&mp.locators).await else {
                warn!("SECURITY: Failed fetching inbound overflow manifest blobs");
                return Ok(IngestOutcome::HandledNoOp);
            };
            let Ok(plain) = fsmp_wire::decrypt_blob_chunks(&mp.k_blob, &chunks) else {
                warn!("SECURITY: Failed decrypting inbound overflow manifest");
                return Ok(IngestOutcome::HandledNoOp);
            };
            if plain.len() > MAX_SENTINEL_MANIFEST_BYTES
                || blake3_hash(&plain) != mp.plaintext_blake3
            {
                warn!("SECURITY: Dropped overflow manifest with invalid size or BLAKE3 digest mismatch");
                return Ok(IngestOutcome::HandledNoOp);
            }
            let Ok(manifest) = serde_json::from_slice::<OverflowManifest>(&plain) else {
                warn!("SECURITY: Dropped malformed overflow manifest JSON");
                return Ok(IngestOutcome::HandledNoOp);
            };
            body_text = manifest.body_markdown;
            raw_pointers = manifest.attachments;
        }

        let mut stored_attachments = Vec::new();
        for att in &raw_pointers {
            if att.plaintext_blake3 == [0u8; 32] || att.locators.len() > MAX_ATTACHMENT_LOCATORS {
                warn!("SECURITY: Dropped inbound attachment pointer missing BLAKE3 digest or exceeding locator limit");
                return Ok(IngestOutcome::HandledNoOp);
            }
            let is_sentinel_body = att.mime_type == SENTINEL_BODY_MIME
                || (body_text.is_empty()
                    && att.filename == "body.md"
                    && att.mime_type == "text/markdown");

            if is_sentinel_body {
                if let Ok(chunks) = self.fetch_blob_chunks_any_relay(&att.locators).await {
                    if let Ok(plain) = fsmp_wire::decrypt_blob_chunks(&att.k_blob, &chunks) {
                        if blake3_hash(&plain) == att.plaintext_blake3 {
                            body_text = String::from_utf8_lossy(&plain).to_string();
                        } else {
                            warn!("SECURITY: Dropped sentinel body with BLAKE3 digest mismatch");
                            return Ok(IngestOutcome::HandledNoOp);
                        }
                    }
                }
            } else {
                let meta = StoredAttachmentMeta {
                    filename: att.filename.clone(),
                    mime_type: att.mime_type.clone(),
                    real_size: att.real_size,
                    k_blob: att.k_blob,
                    plaintext_blake3: att.plaintext_blake3,
                    locators: att.locators.clone(),
                };
                if meta.real_size <= 20 * 1024 * 1024 {
                    if let Err(e) = self.load_attachment_bytes(&meta).await {
                        warn!("Failed pre-fetching attachment {}: {e}", meta.filename);
                    }
                }
                stored_attachments.push(meta);
            }
        }

        // Deduplicate both multi-relay fan-out copies and CRDT multi-device sync
        let already_known = {
            let crdt = self.crdt.read().await;
            crdt.messages.contains_key(&authed.content.msg_id)
                || crdt.shredded_ids.contains(&authed.content.msg_id)
        };
        if already_known {
            return Ok(IngestOutcome::HandledNoOp);
        }

        if let Some(pass) = authed.content.reply_pass_token {
            let mut map = self.contact_passes.write().await;
            map.entry(authed.content.sender_address.clone())
                .or_default()
                .push(pass);
        }
        let wants_receipt = authed.content.request_delivery_receipt && dest_folder == Folder::Inbox;
        let inbound_msg_id = authed.content.msg_id.clone();
        let inbound_thread_id = authed.content.thread_id.clone();
        let stored = StoredMessage {
            msg_id: authed.content.msg_id,
            thread_id: authed.content.thread_id,
            from: authed.content.sender_address.clone(),
            to: authed.content.recipient_address.clone(),
            subject: authed.content.subject,
            body_markdown: body_text,
            sent_at_utc: authed.content.sent_at_utc,
            auth_mode: authed.auth_mode,
            compliance_audited: authed.content.compliance_audited,
            compliance_notice: authed.content.compliance_notice,
            folder: dest_folder,
            read: false,
            starred: false,
            labels: BTreeSet::new(),
            legacy_downgraded: false,
            shredded: false,
            content_digest_hex: Some(msg_content_digest_hex.clone()),
            request_delivery_receipt: authed.content.request_delivery_receipt,
            delivery_receipt: None,
            trusted_pass,
            delivery_transport: Some(delivery_transport.to_string()),
            attachments: stored_attachments,
        };
        let _ = self
            .apply_and_broadcast_mutation(CrdtMutation::RecordMessage { msg: stored })
            .await;

        if wants_receipt {
            let delivered_at = Utc::now().to_rfc3339();
            let receipt = sign_delivery_receipt(
                &inbound_msg_id,
                &msg_content_digest_hex,
                &self.config.address.canonical(),
                &self.master_sk,
                &delivered_at,
            );
            if let (Ok(dest_x), Ok(dest_ml), Ok(dest_tag)) = (
                hex::decode(&sender_claim.x25519_pk_hex).and_then(|v| {
                    v.try_into()
                        .map_err(|_| hex::FromHexError::InvalidStringLength)
                }),
                hex::decode(&sender_claim.mlkem768_pk_hex),
                hex::decode(&sender_claim.mailbox_tag_hex).and_then(|v| {
                    v.try_into()
                        .map_err(|_| hex::FromHexError::InvalidStringLength)
                }),
            ) {
                let rcpt_content = EnvelopeContent {
                    msg_id: format!("rcpt-{}", Uuid::new_v4()),
                    thread_id: inbound_thread_id,
                    in_reply_to: Some(inbound_msg_id.clone()),
                    sent_at_utc: delivered_at,
                    sender_address: self.config.address.canonical(),
                    sender_ed25519_pk: self.master_sk.verifying_key().to_bytes(),
                    sender_x25519_pk: self.xwing_kp.x25519_pk,
                    recipient_address: sender_addr.canonical(),
                    subject: format!("Delivery Receipt: {inbound_msg_id}"),
                    body_markdown: String::new(),
                    reply_pass_token: None,
                    attachments: Vec::new(),
                    request_delivery_receipt: false,
                    delivery_receipt: Some(receipt),
                    identity_attestation: None,
                    compliance_audited: false,
                    compliance_notice: None,
                };
                let coarse_ttl_day = ((Utc::now().timestamp() / 86_400) + 7) as u16;
                let stamp_bits = self.effective_stamp_pow_bits().await;
                if let Ok(rcpt_frame) = seal_envelope_with_kind(
                    FrameKind::DeliveryReceipt,
                    rcpt_content,
                    AuthMode::SignedNonRepudiable,
                    &self.master_sk,
                    &self.xwing_kp.x25519_sk,
                    &dest_x,
                    &dest_ml,
                    None,
                    dest_tag,
                    authed.content.reply_pass_token,
                    coarse_ttl_day,
                    stamp_bits,
                ) {
                    let _ = self
                        .deliver_payload(&dest_tag, &rcpt_frame, &[], None)
                        .await;
                }
            }
        }
        Ok(IngestOutcome::IngestedNew)
    }

    pub async fn run_live_cut_through_once(&self) {
        let relays = self.hrw_ranked_relays(&self.mailbox_tag).await;
        let Some(relay) = relays.first().cloned() else {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            return;
        };
        let tag_hex = hex::encode(self.mailbox_tag);
        let hdrs = Self::relay_auth_headers(&self.master_sk, "relay_live", &tag_hex, "live");
        let url = format!("{relay}/api/v1/relay/live/{tag_hex}?timeoutMs=15000");
        let Ok(resp) = self
            .http
            .get(&url)
            .header(hdrs[0].0, &hdrs[0].1)
            .header(hdrs[1].0, &hdrs[1].1)
            .header(hdrs[2].0, &hdrs[2].1)
            .send()
            .await
        else {
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            return;
        };
        if !resp.status().is_success() {
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            return;
        }
        let Ok(pull) = resp.json::<RelayPullResponse>().await else {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            return;
        };
        if pull.frames.is_empty() {
            return;
        }
        let is_live = pull.mode.as_deref() == Some("live");
        let transport_label = if is_live {
            "live-cut-through"
        } else {
            "parked-offline"
        };
        let mut ack_seqs = Vec::new();
        let mut ack_tokens = Vec::new();
        let mut updated = false;

        for f in pull.frames {
            let Ok(raw_vec) = B64.decode(&f.data_base64) else {
                continue;
            };
            let Ok(frame_arr): Result<[u8; FRAME_SIZE], _> = raw_vec.try_into() else {
                continue;
            };
            let lane_is_priority = f.lane.as_deref() == Some("priority");
            match self
                .ingest_inbound_mail_frame(&frame_arr, lane_is_priority, transport_label)
                .await
            {
                Ok(IngestOutcome::IngestedNew) => {
                    updated = true;
                    if let Some(s) = f.seq {
                        ack_seqs.push(s);
                    }
                    if let Some(tok) = f.live_token {
                        ack_tokens.push(tok);
                    }
                }
                Ok(IngestOutcome::HandledNoOp) => {
                    if let Some(s) = f.seq {
                        ack_seqs.push(s);
                    }
                    if let Some(tok) = f.live_token {
                        ack_tokens.push(tok);
                    }
                }
                Ok(IngestOutcome::Undecryptable) | Err(_) => {
                    // Preserve frame on relay for sibling device holding matching prekey
                }
            }
        }
        self.ack_relay_mail(&relay, &ack_seqs, &ack_tokens).await;
        if let Some(max_seq) = ack_seqs.iter().max().copied() {
            let mut cursors = self.mail_cursors.write().await;
            let cur = cursors.get(&relay).copied().unwrap_or(0);
            if max_seq > cur {
                cursors.insert(relay, max_seq);
                updated = true;
            }
        }
        if updated {
            self.persist_state().await;
        }
    }

    async fn poll_mail_queue(&self) {
        let relays = self.hrw_ranked_relays(&self.mailbox_tag).await;
        let tag_hex = hex::encode(self.mailbox_tag);
        let mut updated = false;

        for relay in relays {
            let after = {
                let r = self.mail_cursors.read().await;
                r.get(&relay).copied().unwrap_or(0)
            };
            let scope = after.to_string();
            let hdrs = Self::relay_auth_headers(&self.master_sk, "relay_pull", &tag_hex, &scope);
            let url = format!("{relay}/api/v1/relay/pull/{tag_hex}?after={after}");
            let Ok(resp) = self
                .http
                .get(&url)
                .header(hdrs[0].0, &hdrs[0].1)
                .header(hdrs[1].0, &hdrs[1].1)
                .header(hdrs[2].0, &hdrs[2].1)
                .send()
                .await
            else {
                continue;
            };
            let Ok(pull) = resp.json::<RelayPullResponse>().await else {
                continue;
            };

            let mut ack_seqs = Vec::new();
            let mut max_contiguous_cursor = after;
            let mut blocked = false;
            for f in pull.frames {
                let Ok(raw_vec) = B64.decode(&f.data_base64) else {
                    if let Some(s) = f.seq {
                        ack_seqs.push(s);
                        if !blocked {
                            max_contiguous_cursor = s;
                        }
                    }
                    continue;
                };
                let Ok(frame_arr): Result<[u8; FRAME_SIZE], _> = raw_vec.try_into() else {
                    if let Some(s) = f.seq {
                        ack_seqs.push(s);
                        if !blocked {
                            max_contiguous_cursor = s;
                        }
                    }
                    continue;
                };
                let lane_is_priority = f.lane.as_deref() == Some("priority");
                match self
                    .ingest_inbound_mail_frame(&frame_arr, lane_is_priority, "parked-offline")
                    .await
                {
                    Ok(IngestOutcome::IngestedNew) => {
                        updated = true;
                        if let Some(s) = f.seq {
                            ack_seqs.push(s);
                            self.undecryptable_polls
                                .write()
                                .await
                                .remove(&(relay.clone(), s));
                            if !blocked {
                                max_contiguous_cursor = s;
                            }
                        }
                    }
                    Ok(IngestOutcome::HandledNoOp) => {
                        if let Some(s) = f.seq {
                            ack_seqs.push(s);
                            self.undecryptable_polls
                                .write()
                                .await
                                .remove(&(relay.clone(), s));
                            if !blocked {
                                max_contiguous_cursor = s;
                            }
                        }
                    }
                    Ok(IngestOutcome::Undecryptable) | Err(_) => {
                        if let Some(s) = f.seq {
                            let now_poll_ms = Utc::now().timestamp_millis().max(0) as u64;
                            let mut polls = self.undecryptable_polls.write().await;
                            let entry = polls.entry((relay.clone(), s)).or_insert((0, now_poll_ms));
                            entry.0 = entry.0.saturating_add(1);
                            if entry.0 >= 3
                                && now_poll_ms.saturating_sub(entry.1) >= UNDECRYPTABLE_GRACE_MS
                            {
                                polls.remove(&(relay.clone(), s));
                                ack_seqs.push(s);
                                if !blocked {
                                    max_contiguous_cursor = s;
                                }
                            } else {
                                blocked = true;
                            }
                        }
                    }
                }
            }

            if !ack_seqs.is_empty() {
                self.ack_relay_mail(&relay, &ack_seqs, &[]).await;
            }
            if max_contiguous_cursor > after {
                self.mail_cursors
                    .write()
                    .await
                    .insert(relay, max_contiguous_cursor);
                updated = true;
            }
        }

        if updated {
            self.persist_state().await;
        }
    }

    async fn poll_crdt_queue(&self) {
        let relays = self.active_relays().await;
        let tag_hex = hex::encode(self.crdt_sync_tag);
        let now_ms = Utc::now().timestamp_millis().max(0) as u64;
        let mut applied_any = false;

        for relay in relays {
            let after = {
                let r = self.crdt_cursors.read().await;
                r.get(&relay).copied().unwrap_or(0)
            };
            let scope = after.to_string();
            let hdrs = Self::relay_auth_headers(&self.crdt_auth_sk, "relay_pull", &tag_hex, &scope);
            let url = format!("{relay}/api/v1/relay/pull/{tag_hex}?after={after}");
            let Ok(resp) = self
                .http
                .get(&url)
                .header(hdrs[0].0, &hdrs[0].1)
                .header(hdrs[1].0, &hdrs[1].1)
                .header(hdrs[2].0, &hdrs[2].1)
                .send()
                .await
            else {
                continue;
            };
            let Ok(pull) = resp.json::<RelayPullResponse>().await else {
                continue;
            };

            for f in pull.frames {
                let Ok(raw_vec) = B64.decode(&f.data_base64) else {
                    continue;
                };
                let Ok(frame_arr): Result<[u8; FRAME_SIZE], _> = raw_vec.try_into() else {
                    continue;
                };
                let Ok((_, payload)) = unpack_crdt_frame(&frame_arr, &self.sync_key) else {
                    continue;
                };
                let op = match ciborium::de::from_reader::<EncryptedCrdtOp, _>(payload.as_slice()) {
                    Ok(op) => op,
                    Err(_) => {
                        let Ok(ptr) =
                            ciborium::de::from_reader::<CrdtOverflowPtr, _>(payload.as_slice())
                        else {
                            continue;
                        };
                        if !ptr.fsmp_crdt_blob_v1 {
                            continue;
                        }
                        let Ok(chunks) = self.fetch_blob_chunks_any_relay(&ptr.locators).await
                        else {
                            continue;
                        };
                        let Ok(op_bytes) = fsmp_wire::decrypt_blob_chunks(&ptr.k_blob, &chunks)
                        else {
                            continue;
                        };
                        let Ok(op) =
                            ciborium::de::from_reader::<EncryptedCrdtOp, _>(op_bytes.as_slice())
                        else {
                            continue;
                        };
                        op
                    }
                };
                let mut crdt = self.crdt.write().await;
                if let Ok(true) = crdt.apply_remote_op(op, now_ms, &self.sync_key) {
                    applied_any = true;
                }
            }

            if pull.next_cursor > after {
                self.crdt_cursors
                    .write()
                    .await
                    .insert(relay, pull.next_cursor);
                applied_any = true;
            }
        }

        if applied_any {
            self.persist_state().await;
        }
    }

    async fn own_org_root_pk_hex(&self) -> Option<String> {
        let my_dom = self.config.address.domain_str();
        if let Some((rpk, _)) = &self.config.org_cert {
            return Some(rpk.clone());
        }
        if let Some(root_seed) = self.config.org_root_seed {
            let root_sk = SigningKey::from_bytes(&derive_key(b"FSMP-ORG-ROOT-SK-v1", &root_seed));
            return Some(hex::encode(root_sk.verifying_key().to_bytes()));
        }
        self.pinned_org_roots
            .read()
            .await
            .get(&my_dom)
            .filter(|p| p.mode == "org")
            .map(|p| p.org_root_pk_hex.clone())
    }

    pub async fn send_cover_traffic_once(&self) {
        // Target own mailbox_tag so the active client drains & ACKs cover traffic immediately (zero relay orphans)
        let coarse_ttl_day = ((Utc::now().timestamp() / 86_400) + 1) as u16;
        let stamp_bits = self.effective_stamp_pow_bits().await;
        if let Ok(frame) = pack_cover_frame(
            self.mailbox_tag,
            &self.xwing_kp.x25519_pk,
            &self.xwing_kp.mlkem_ek,
            coarse_ttl_day,
            stamp_bits,
        ) {
            let _ = self.post_frame(&frame).await;
        }
    }
}

fn derive_key(domain_sep: &[u8], seed: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain_sep);
    h.update(seed);
    *h.finalize().as_bytes()
}

fn is_transient_mirror_rejection(status_code: u16, body: &str) -> bool {
    if status_code != 403 {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    lower.contains("burn-in probation")
        || lower.contains("is not registered")
        || lower.contains("pending-dns")
        || lower.contains("verification still pending")
        || lower.contains("setup required")
}

fn should_abort_with_identity_error(
    registered_any: bool,
    hard_rejections: usize,
    total_relays: usize,
    is_last_attempt: bool,
) -> bool {
    if registered_any {
        return false;
    }
    (total_relays > 0 && hard_rejections == total_relays) || is_last_attempt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_locators_and_private_ip_ssrf_guards() {
        assert!(is_valid_locator_hex(&"ab".repeat(32)));
        assert!(!is_valid_locator_hex("../etc/passwd"));
        assert!(!is_valid_locator_hex(&"AB".repeat(32)));

        assert!(is_non_public_ip("127.0.0.1".parse().unwrap()));
        assert!(is_non_public_ip("169.254.169.254".parse().unwrap()));
        assert!(is_non_public_ip("::1".parse().unwrap()));
        assert!(is_non_public_ip("::ffff:10.0.0.1".parse().unwrap()));
        assert!(is_non_public_ip("64:ff9b::127.0.0.1".parse().unwrap()));
        assert!(is_non_public_ip("fe80::1".parse().unwrap()));
        assert!(!is_non_public_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_non_public_ip("2606:4700:4700::1111".parse().unwrap()));

        let bob = FsmpAddress::parse("bob@acme.example.fsmp").unwrap();
        let alice_org = FsmpAddress::parse("alice@acme.example.fsmp").unwrap();
        let carol_other = FsmpAddress::parse("carol@other-a7b3.fsmp").unwrap();
        let pk_a = "aa".repeat(32);
        let pk_b = "bb".repeat(32);
        assert!(is_verified_same_org(
            &bob,
            Some(&pk_a),
            &alice_org,
            Some(&pk_a.to_uppercase()),
            true,
        ));
        assert!(!is_verified_same_org(
            &bob,
            Some(&pk_a),
            &alice_org,
            Some(&pk_a),
            false
        ));
        assert!(!is_verified_same_org(
            &bob,
            Some(&pk_a),
            &alice_org,
            Some(&pk_b),
            true
        ));
        assert!(!is_verified_same_org(
            &bob,
            None,
            &alice_org,
            Some(&pk_a),
            true
        ));
        assert!(!is_verified_same_org(
            &bob,
            Some(&pk_a),
            &carol_other,
            Some(&pk_a),
            true
        ));
    }

    #[tokio::test]
    async fn detects_kt_rollback_and_cross_mirror_split_view_conflicts() {
        let dir = std::env::temp_dir().join(format!("fsmp-kt-conflict-test-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let addr = FsmpAddress::parse("alice@celeste-aaaa.fsmp").unwrap();
        let cfg = DaemonConfig {
            address: addr,
            self_sync_seed: [0x42u8; 32],
            relay_urls: vec![
                "https://mirror-a.example".to_string(),
                "https://mirror-b.example".to_string(),
            ],
            relay_resolve: Vec::new(),
            claim_pow_bits: 8,
            stamp_pow_bits: 8,
            org_policy_mode: "model-a".to_string(),
            claim_epoch: 1,
            org_cert: None,
            org_root_seed: None,
            data_dir: dir.clone(),
            p2p_blobs_dir: dir.join("p2p"),
            http_addr: "127.0.0.1:0".to_string(),
            imap_addr: "127.0.0.1:0".to_string(),
            smtp_addr: "127.0.0.1:0".to_string(),
            direct_endpoint: None,
            cover_traffic_secs: 0,
            default_inbound_policy: "requests-triage".to_string(),
            local_password: None,
        };
        let state = AppState::init(cfg).await.unwrap();

        let sign_sth = |sk: &SigningKey, dom: &str, tree_size: u64, root_hex: &str, ts: u64| {
            let pk_hex = hex::encode(sk.verifying_key().to_bytes());
            let canon = format!("FSMP-KT-STH-v2|{dom}|{tree_size}|{root_hex}|{ts}");
            let h = blake3::hash(canon.as_bytes());
            use ed25519_dalek::Signer as _;
            let sig = sk.sign(h.as_bytes());
            SignedTreeHead {
                domain: dom.to_string(),
                tree_size,
                root_hex: root_hex.to_string(),
                timestamp_ms: ts,
                relay_kt_pk_hex: pk_hex,
                sig_hex: hex::encode(sig.to_bytes()),
            }
        };

        let sk_a = SigningKey::from_bytes(&[0x11u8; 32]);
        let sk_b = SigningKey::from_bytes(&[0x22u8; 32]);
        let root_a = "aa".repeat(32);
        let root_b = "bb".repeat(32);

        // 1. Pin valid STH at treeSize=3 on mirror-a
        let sth_a3 = sign_sth(&sk_a, "celeste-aaaa", 3, &root_a, 1_700_000_000_000);
        assert!(state
            .verify_and_pin_domain_sth("celeste-aaaa", "https://mirror-a.example", &sth_a3)
            .await
            .is_ok());

        // 2. Rollback to treeSize=2 on mirror-a must fail & record kt_rollback conflict
        let sth_a2 = sign_sth(&sk_a, "celeste-aaaa", 2, &root_a, 1_700_000_001_000);
        let err_rb = state
            .verify_and_pin_domain_sth("celeste-aaaa", "https://mirror-a.example", &sth_a2)
            .await
            .unwrap_err();
        assert!(err_rb.contains("rollback"));

        // 3. Divergent root at same treeSize=3 from mirror-b must fail & record kt_cross_mirror_split_view!
        let sth_b3 = sign_sth(&sk_b, "celeste-aaaa", 3, &root_b, 1_700_000_002_000);
        let err_sv = state
            .verify_and_pin_domain_sth("celeste-aaaa", "https://mirror-b.example", &sth_b3)
            .await
            .unwrap_err();
        assert!(err_sv.contains("split-view"));

        let conflicts = state.cds_conflicts.read().await;
        assert!(conflicts.iter().any(|c| c.conflict_type == "kt_rollback"));
        assert!(conflicts
            .iter()
            .any(|c| c.conflict_type == "kt_cross_mirror_split_view"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn small_world_selector_picks_three_nearest_plus_one_per_continent() {
        let m = |url: &str, rtt_ms: Option<u64>, region: &str, subnet: &str, healthy: bool| {
            RelayMeshMetric {
                url: url.to_string(),
                rtt_ms,
                region: region.to_string(),
                subnet_key: subnet.to_string(),
                healthy,
                role: "backup".to_string(),
            }
        };
        let input = vec![
            m(
                "https://eu1.example",
                Some(12),
                "eu",
                "ipv4:198.51.100.0/24",
                true,
            ),
            // Same /24 Sybil duplicate of eu1: must NOT consume a top-3 slot
            m(
                "https://eu1-sybil.example",
                Some(13),
                "eu",
                "ipv4:198.51.100.0/24",
                true,
            ),
            m(
                "https://eu2.example",
                Some(20),
                "eu",
                "ipv4:203.0.113.0/24",
                true,
            ),
            m(
                "https://eu3.example",
                Some(35),
                "eu",
                "ipv4:192.0.2.0/24",
                true,
            ),
            m(
                "https://eu4.example",
                Some(45),
                "eu",
                "host:eu4.example",
                true,
            ),
            m(
                "https://na1.example",
                Some(95),
                "na",
                "host:na1.example",
                true,
            ),
            m(
                "https://na2.example",
                Some(120),
                "na",
                "host:na2.example",
                true,
            ),
            m(
                "https://ap1.example",
                Some(180),
                "ap",
                "host:ap1.example",
                true,
            ),
            m(
                "https://sa-dead.example",
                Some(90),
                "sa",
                "host:sa-dead.example",
                false,
            ),
            m(
                "https://oc1.example",
                Some(250),
                "oc",
                "host:oc1.example",
                true,
            ),
        ];
        let (full, ordered) = select_small_world_relays(&input, 3);
        let nearest: Vec<&str> = full
            .iter()
            .filter(|x| x.role == "nearest")
            .map(|x| x.url.as_str())
            .collect();
        let bridges: Vec<&str> = full
            .iter()
            .filter(|x| x.role == "continent-bridge")
            .map(|x| x.url.as_str())
            .collect();
        assert_eq!(
            nearest,
            vec![
                "https://eu1.example",
                "https://eu2.example",
                "https://eu3.example"
            ]
        );
        assert_eq!(
            bridges,
            vec![
                "https://na1.example",
                "https://ap1.example",
                "https://oc1.example"
            ]
        );
        assert_eq!(ordered.len(), input.len());
    }

    #[test]
    fn probation_rejection_from_mirror_does_not_fail_registration_when_origin_accepts() {
        assert!(is_transient_mirror_rejection(
            403,
            r#"{"error":"Domain 'alba-a27y' is in burn-in probation for genesis claims"}"#
        ));
        assert!(is_transient_mirror_rejection(
            403,
            r#"{"error":"Domain 'alba-a27y' is not registered"}"#
        ));
        assert!(is_transient_mirror_rejection(
            403,
            r#"{"error":"DNS verification still pending for 'company.it'"}"#
        ));
        assert!(!is_transient_mirror_rejection(
            403,
            r#"{"error":"Revoked mailbox Ed25519 key rejected"}"#
        ));
        assert!(!is_transient_mirror_rejection(
            409,
            r#"{"error":"Address already claimed by different key"}"#
        ));

        // Relay 1 returns transient probation 403, Relay 2 (origin CDS) accepts -> never abort!
        assert!(!should_abort_with_identity_error(true, 0, 2, false));
        assert!(!should_abort_with_identity_error(true, 1, 2, true));

        // Only 1 of 2 relays returned a hard rejection -> wait for other relay before aborting.
        assert!(!should_abort_with_identity_error(false, 1, 2, false));

        // All relays returned hard rejections -> abort immediately with identity error.
        assert!(should_abort_with_identity_error(false, 2, 2, false));

        // Final attempt with zero successful registrations -> surface identity error.
        assert!(should_abort_with_identity_error(false, 0, 2, true));
    }
}
