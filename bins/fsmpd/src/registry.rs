use crate::state::{AppState, DaemonConfig};
use fsmp_identity::{parse_bridge_recipient, FsmpAddress, RouteTarget};
use fsmp_recovery::{parse_any_shamir_share_json, recover_from_shamir_share_files, SovereignShamirShareFile};
use fsmp_wire::{
    decrypt_sovereign_cert, redeem_org_invite_file, MailboxCertPayload, OrgInviteFile,
    QrPairingReceiver, SovereignCertEnvelope,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::task::JoinSet;

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_csprng_hex(byte_len: usize) -> String {
    let mut bytes = vec![0u8; byte_len];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

pub fn generate_local_password() -> String {
    format!("fsmp-{}", generate_csprng_hex(16))
}

pub fn parse_strict_seed_hex(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let bytes = hex::decode(trimmed)
        .map_err(|e| format!("invalid hex seed: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| "seed must be strictly 32 bytes (64 hex characters)".to_string())
}

pub fn parse_csv_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let cleaned = item.trim().trim_end_matches('/').to_string();
        if !cleaned.is_empty() && !out.contains(&cleaned) {
            out.push(cleaned);
        }
    }
    out
}

pub fn parse_org_cert(raw: &str) -> Option<(String, String)> {
    let cleaned = raw.trim().to_lowercase();
    let (rpk, sig) = cleaned.split_once(':')?;
    if rpk.len() != 64 || !rpk.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    if let Some(rest) = sig.strip_prefix("cert2:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() == 3
            && parts[0].parse::<u64>().is_ok_and(|v| v >= 1)
            && parts[1].parse::<u64>().is_ok()
            && parts[2].len() == 128
            && parts[2].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some((rpk.to_string(), sig.to_string()));
        }
        return None;
    }
    if let Some(rest) = sig.strip_prefix("invite2:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() == 5
            && parts[0].len() == 64
            && parts[0].bytes().all(|b| b.is_ascii_hexdigit())
            && parts[1].parse::<u64>().is_ok_and(|v| v >= 1)
            && parts[2].parse::<u64>().is_ok()
            && parts[3].len() == 128
            && parts[3].bytes().all(|b| b.is_ascii_hexdigit())
            && parts[4].len() == 128
            && parts[4].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some((rpk.to_string(), sig.to_string()));
        }
        return None;
    }
    if let Some(rest) = sig.strip_prefix("invite1:") {
        let parts: Vec<&str> = rest.split(':').collect();
        if parts.len() == 4
            && parts[0].len() == 64
            && parts[1].parse::<u64>().is_ok()
            && parts[2].len() == 128
            && parts[3].len() == 128
        {
            return Some((rpk.to_string(), sig.to_string()));
        }
        return None;
    }
    if sig.len() == 128 && sig.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some((rpk.to_string(), sig.to_string()))
    } else {
        None
    }
}

pub(crate) fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

pub(crate) fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent).map_err(|e| e.to_string())?;
    }
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!("{e}.tmp"))
        .unwrap_or_else(|| "tmp".to_string());
    let tmp = path.with_extension(ext);
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(bytes).map_err(|e| e.to_string())?;
        let _ = f.sync_all();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedAccountRecord {
    pub address: String,
    pub seed_hex: String,
    pub relay_urls: Vec<String>,
    #[serde(default)]
    pub relay_resolve: Vec<String>,
    pub org_policy_mode: String,
    pub claim_epoch: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_cert: Option<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_root_seed_hex: Option<String>,
    pub claim_pow_bits: u32,
    pub stamp_pow_bits: u32,
    pub cover_traffic_secs: u64,
    pub local_password: String,
    pub storage_subdir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct PersistedAccountsFile {
    primary_address: Option<String>,
    accounts: Vec<PersistedAccountRecord>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RedeemedInviteState {
    address: String,
    seed_hex: String,
    relay_url: String,
    policy_mode: String,
    fsmp_org_cert: String,
}

pub struct AccountEntry {
    pub record: PersistedAccountRecord,
    pub state: Arc<AppState>,
    _tasks: JoinSet<()>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSummary {
    pub address: String,
    pub bridge_email: String,
    pub mnemonic_tag: String,
    pub imap_addr: String,
    pub smtp_addr: String,
    pub local_password: String,
    pub policy: String,
    pub merkle_root: Option<String>,
    pub message_count: usize,
    pub identity_error: Option<String>,
    pub is_primary: bool,
    pub relays: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AddAccountRequest {
    pub address: Option<String>,
    pub seed_hex: Option<String>,
    pub relay_urls: Option<Vec<String>>,
    pub org_policy_mode: Option<String>,
    pub claim_epoch: Option<u64>,
    pub org_cert: Option<String>,
    pub local_password: Option<String>,
    pub cert_envelope: Option<SovereignCertEnvelope>,
    pub cert_passphrase: Option<String>,
    pub invite_file: Option<OrgInviteFile>,
    pub shamir_share_files: Option<Vec<serde_json::Value>>,
}

pub struct AccountRegistry {
    pub root_data_dir: PathBuf,
    pub http_addr: String,
    pub imap_addr: String,
    pub smtp_addr: String,
    pub admin_token: String,
    pub primary_address: RwLock<Option<String>>,
    pub accounts: RwLock<Vec<AccountEntry>>,
    pub default_relay_urls: Vec<String>,
    pub default_relay_resolve: Vec<String>,
    pub default_claim_pow_bits: u32,
    pub default_stamp_pow_bits: u32,
    pub default_cover_traffic_secs: u64,
    pub p2p_addr: Option<String>,
    pub direct_endpoint: Option<String>,
    pub default_inbound_policy: String,
    pub allow_empty_bootstrap: bool,
    pub active_pairing: RwLock<Option<QrPairingReceiver>>,
    pub http_client: reqwest::Client,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn resolve_admin_token(root_data_dir: &Path) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    if let Ok(raw) = std::env::var("FSMP_ADMIN_TOKEN") {
        let trimmed = raw.trim().to_string();
        if !trimmed.is_empty() {
            if trimmed.chars().count() < 16 {
                return Err("FSMP_ADMIN_TOKEN must be at least 16 characters".into());
            }
            return Ok(trimmed);
        }
    }
    let token_path = root_data_dir.join("admin_token");
    if token_path.exists() {
        let existing = std::fs::read_to_string(&token_path)?.trim().to_string();
        if existing.chars().count() >= 32 {
            return Ok(existing);
        }
    }
    let generated = generate_csprng_hex(32);
    write_private_file(&token_path, generated.as_bytes())?;
    Ok(generated)
}

fn resolve_bootstrap_local_password(
    root_data_dir: &Path,
) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
    if let Ok(raw) = std::env::var("FSMP_LOCAL_PASSWORD") {
        let trimmed = raw.trim().to_string();
        if trimmed.is_empty() {
            return Err("FSMP_LOCAL_PASSWORD cannot be empty when set".into());
        }
        if trimmed.chars().count() < 4 {
            return Err("FSMP_LOCAL_PASSWORD must be at least 4 characters".into());
        }
        return Ok(Some(trimmed));
    }
    let pw_path = root_data_dir.join("local_password");
    if pw_path.exists() {
        let existing = std::fs::read_to_string(&pw_path)?.trim().to_string();
        if existing.chars().count() >= 4 {
            return Ok(Some(existing));
        }
    }
    Ok(None)
}

fn resolve_bootstrap_account_from_env(
    root_data_dir: &Path,
    default_relays: &[String],
    default_resolve: &[String],
    default_claim_pow: u32,
    default_stamp_pow: u32,
    default_cover_secs: u64,
    bootstrap_local_pw: Option<&str>,
) -> Result<Option<PersistedAccountRecord>, Box<dyn std::error::Error + Send + Sync>> {
    let cert_file_env = std::env::var("FSMP_CERT_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let invite_file_env = std::env::var("FSMP_INVITE_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let seed_env = std::env::var("FSMP_SELF_SYNC_SEED_HEX")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let addr_env = std::env::var("FSMP_ADDRESS")
        .ok()
        .filter(|s| !s.trim().is_empty());

    // Reject malformed FSMP_SELF_SYNC_SEED_HEX immediately (never hash or fall back)
    if let Some(ref raw_seed) = seed_env {
        parse_strict_seed_hex(raw_seed).map_err(|e| format!("Invalid FSMP_SELF_SYNC_SEED_HEX: {e}"))?;
    }

    let org_root_seed_hex = match std::env::var("FSMP_ORG_ROOT_SEED_HEX") {
        Ok(raw) if !raw.trim().is_empty() => {
            let parsed = parse_strict_seed_hex(&raw)
                .map_err(|e| format!("Invalid FSMP_ORG_ROOT_SEED_HEX: {e}"))?;
            Some(hex::encode(parsed))
        }
        _ => None,
    };

    let local_password = bootstrap_local_pw
        .map(|s| s.to_string())
        .unwrap_or_else(generate_local_password);

    if let Some(cert_path) = cert_file_env {
        let pass = std::env::var("FSMP_CERT_PASSPHRASE")
            .map_err(|_| "FSMP_CERT_PASSPHRASE is required with FSMP_CERT_FILE")?;
        let env: SovereignCertEnvelope = serde_json::from_slice(&std::fs::read(&cert_path)?)?;
        let payload: MailboxCertPayload = decrypt_sovereign_cert(&env, &pass)?;
        let addr = FsmpAddress::parse(&payload.address)?;
        let seed = parse_strict_seed_hex(&payload.seed_hex)
            .map_err(|e| format!("Invalid seedHex in decrypted .fsmpid certificate: {e}"))?;
        let relays = if payload.relay_urls.is_empty() {
            default_relays.to_vec()
        } else {
            payload.relay_urls
        };
        let cert_pair = payload.fsmp_org_cert.as_deref().and_then(parse_org_cert);
        return Ok(Some(PersistedAccountRecord {
            address: addr.canonical(),
            seed_hex: hex::encode(seed),
            relay_urls: relays,
            relay_resolve: default_resolve.to_vec(),
            org_policy_mode: payload.policy_mode,
            claim_epoch: payload.claim_epoch.max(1),
            org_cert: cert_pair,
            org_root_seed_hex,
            claim_pow_bits: default_claim_pow,
            stamp_pow_bits: default_stamp_pow,
            cover_traffic_secs: default_cover_secs,
            local_password,
            storage_subdir: ".".to_string(),
        }));
    }

    if let Some(invite_path) = invite_file_env {
        std::fs::create_dir_all(root_data_dir)?;
        let redeemed_path = root_data_dir.join("redeemed_invite_mailbox.json");
        let redeemed = if redeemed_path.exists() {
            serde_json::from_slice::<RedeemedInviteState>(&std::fs::read(&redeemed_path)?)?
        } else {
            let invite: OrgInviteFile = serde_json::from_slice(&std::fs::read(&invite_path)?)?;
            let mut m_seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut m_seed);
            let (addr, cert_str) = redeem_org_invite_file(&invite, &m_seed)?;
            let st = RedeemedInviteState {
                address: addr.canonical(),
                seed_hex: hex::encode(m_seed),
                relay_url: invite.relay_url.trim().trim_end_matches('/').to_string(),
                policy_mode: if invite.policy_tag.starts_with("model-b:") {
                    invite.policy_tag
                } else if invite.policy_tag.starts_with("model-b") {
                    "model-b".to_string()
                } else {
                    "model-a".to_string()
                },
                fsmp_org_cert: cert_str,
            };
            write_private_file(&redeemed_path, &serde_json::to_vec_pretty(&st)?)?;
            st
        };
        let addr = FsmpAddress::parse(&redeemed.address)?;
        let seed = parse_strict_seed_hex(&redeemed.seed_hex)
            .map_err(|e| format!("Invalid redeemed seed: {e}"))?;
        let cert_pair = parse_org_cert(&redeemed.fsmp_org_cert);
        return Ok(Some(PersistedAccountRecord {
            address: addr.canonical(),
            seed_hex: hex::encode(seed),
            relay_urls: vec![redeemed.relay_url],
            relay_resolve: default_resolve.to_vec(),
            org_policy_mode: redeemed.policy_mode,
            claim_epoch: 1,
            org_cert: cert_pair,
            org_root_seed_hex,
            claim_pow_bits: default_claim_pow,
            stamp_pow_bits: default_stamp_pow,
            cover_traffic_secs: default_cover_secs,
            local_password,
            storage_subdir: ".".to_string(),
        }));
    }

    if let Some(raw_seed) = seed_env {
        let raw_addr = addr_env
            .ok_or("FSMP_ADDRESS is required when starting with FSMP_SELF_SYNC_SEED_HEX")?;
        let addr = FsmpAddress::parse(&raw_addr)?;
        let seed = parse_strict_seed_hex(&raw_seed)?;
        let cert_pair = std::env::var("FSMP_ORG_CERT")
            .ok()
            .and_then(|s| parse_org_cert(&s));
        return Ok(Some(PersistedAccountRecord {
            address: addr.canonical(),
            seed_hex: hex::encode(seed),
            relay_urls: default_relays.to_vec(),
            relay_resolve: default_resolve.to_vec(),
            org_policy_mode: env_or("FSMP_ORG_POLICY", "model-a"),
            claim_epoch: env_or("FSMP_CLAIM_EPOCH", "1").parse().unwrap_or(1).max(1),
            org_cert: cert_pair,
            org_root_seed_hex,
            claim_pow_bits: default_claim_pow,
            stamp_pow_bits: default_stamp_pow,
            cover_traffic_secs: default_cover_secs,
            local_password,
            storage_subdir: ".".to_string(),
        }));
    }

    Ok(None)
}

fn spawn_account_tasks(state: Arc<AppState>) -> JoinSet<()> {
    let mut set = JoinSet::new();

    let reg_state = state.clone();
    set.spawn(async move {
        reg_state.register_claim_with_retry().await;
        reg_state.ensure_and_publish_prekeys().await;
    });

    let peer_state = state.clone();
    set.spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        loop {
            peer_state.refresh_peers().await;
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        }
    });

    let poll_state = state.clone();
    set.spawn(async move {
        loop {
            poll_state.poll_once().await;
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        }
    });

    if state.config.cover_traffic_secs > 0 {
        let cover_state = state.clone();
        let secs = state.config.cover_traffic_secs;
        set.spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
                cover_state.send_cover_traffic_once().await;
            }
        });
    }

    let pres_state = state.clone();
    set.spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        loop {
            pres_state.announce_presence_once().await;
            pres_state.ensure_and_publish_prekeys().await;
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        }
    });

    let live_state = state.clone();
    set.spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        loop {
            live_state.run_live_cut_through_once().await;
        }
    });

    set
}

impl AccountRegistry {
    pub async fn load_or_bootstrap() -> Result<Arc<Self>, Box<dyn std::error::Error + Send + Sync>> {
        let root_data_dir = PathBuf::from(env_or("FSMP_DATA_DIR", "./data/fsmpd"));
        std::fs::create_dir_all(&root_data_dir)?;

        let http_addr = env_or("FSMP_HTTP_ADDR", "127.0.0.1:7780");
        let imap_addr = env_or("FSMP_IMAP_ADDR", "127.0.0.1:1143");
        let smtp_addr = env_or("FSMP_SMTP_ADDR", "127.0.0.1:1025");

        let raw_relays = std::env::var("FSMP_RELAYS")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                env_or(
                    "FSMP_RELAY_URL",
                    "https://fsmp.narrasite.com,https://fsmp.costadelgrillo.com",
                )
            });
        let default_relay_urls = parse_csv_list(&raw_relays);
        let default_relay_resolve = std::env::var("FSMP_RELAY_RESOLVE")
            .ok()
            .map(|s| parse_csv_list(&s))
            .unwrap_or_default();
        let default_claim_pow_bits = env_or("FSMP_POW_BITS", "14").parse().unwrap_or(14);
        let default_stamp_pow_bits = env_or("FSMP_STAMP_BITS", "12").parse().unwrap_or(12);
        let default_cover_traffic_secs = env_or("FSMP_COVER_SECS", "30").parse().unwrap_or(30);
        let direct_endpoint = std::env::var("FSMP_DIRECT_ENDPOINT")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        let p2p_addr = std::env::var("FSMP_P2P_ADDR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| direct_endpoint.as_ref().map(|_| "0.0.0.0:7790".to_string()));
        let default_inbound_policy = env_or("FSMP_INBOUND_POLICY", "requests-triage");
        let allow_empty_bootstrap = env_or("FSMP_ALLOW_EMPTY_BOOTSTRAP", "0") == "1";

        let admin_token = resolve_admin_token(&root_data_dir)?;
        let bootstrap_local_pw = resolve_bootstrap_local_password(&root_data_dir)?;
        let bootstrap_rec = resolve_bootstrap_account_from_env(
            &root_data_dir,
            &default_relay_urls,
            &default_relay_resolve,
            default_claim_pow_bits,
            default_stamp_pow_bits,
            default_cover_traffic_secs,
            bootstrap_local_pw.as_deref(),
        )?;

        let accounts_path = root_data_dir.join("accounts.json");
        let mut persisted: PersistedAccountsFile = if accounts_path.exists() {
            serde_json::from_slice(&std::fs::read(&accounts_path)?)?
        } else {
            PersistedAccountsFile::default()
        };

        if let Some(mut rec) = bootstrap_rec {
            if let Some(existing) = persisted
                .accounts
                .iter_mut()
                .find(|a| a.address == rec.address)
            {
                existing.seed_hex = rec.seed_hex;
                existing.relay_urls = rec.relay_urls;
                existing.relay_resolve = rec.relay_resolve;
                existing.org_policy_mode = rec.org_policy_mode;
                existing.claim_epoch = rec.claim_epoch;
                if rec.org_cert.is_some() {
                    existing.org_cert = rec.org_cert;
                }
                if rec.org_root_seed_hex.is_some() {
                    existing.org_root_seed_hex = rec.org_root_seed_hex;
                }
                if let Some(ref explicit_pw) = bootstrap_local_pw {
                    existing.local_password = explicit_pw.clone();
                } else if existing.local_password.is_empty() {
                    existing.local_password = generate_local_password();
                }
            } else {
                let use_root_dir =
                    persisted.accounts.is_empty() || root_data_dir.join("mailbox.json").exists();
                rec.storage_subdir = if use_root_dir && !persisted.accounts.iter().any(|a| a.storage_subdir == ".") {
                    ".".to_string()
                } else {
                    let addr = FsmpAddress::parse(&rec.address)?;
                    format!("accounts/{}", &hex::encode(addr.address_hash())[..16])
                };
                if persisted.primary_address.is_none() {
                    persisted.primary_address = Some(rec.address.clone());
                }
                persisted.accounts.push(rec);
            }
        }

        if persisted.accounts.is_empty() && !allow_empty_bootstrap {
            return Err(
                "No FSMP identity configured: provide FSMP_SELF_SYNC_SEED_HEX (64 hex chars) + FSMP_ADDRESS, FSMP_CERT_FILE, FSMP_INVITE_FILE, or an initialized accounts.json"
                    .into(),
            );
        }

        if persisted.primary_address.is_none() && !persisted.accounts.is_empty() {
            persisted.primary_address = Some(persisted.accounts[0].address.clone());
        }

        let mut client_builder = reqwest::Client::builder()
            .connect_timeout(std::time::Duration::from_secs(6))
            .timeout(std::time::Duration::from_secs(20));
        for res_spec in &default_relay_resolve {
            let parts: Vec<&str> = res_spec.split(':').collect();
            if parts.len() == 3 {
                if let Ok(sock) =
                    format!("{}:{}", parts[1], parts[2]).parse::<std::net::SocketAddr>()
                {
                    client_builder = client_builder.resolve(parts[0], sock);
                }
            }
        }
        let http_client = client_builder.build()?;

        let registry = Arc::new(Self {
            root_data_dir: root_data_dir.clone(),
            http_addr,
            imap_addr,
            smtp_addr,
            admin_token,
            primary_address: RwLock::new(persisted.primary_address.clone()),
            accounts: RwLock::new(Vec::new()),
            default_relay_urls: default_relay_urls.clone(),
            default_relay_resolve: default_relay_resolve.clone(),
            default_claim_pow_bits,
            default_stamp_pow_bits,
            default_cover_traffic_secs,
            p2p_addr,
            direct_endpoint,
            default_inbound_policy,
            allow_empty_bootstrap,
            active_pairing: RwLock::new(None),
            http_client,
        });

        let cover_override = std::env::var("FSMP_COVER_SECS").is_ok();
        let relays_override = std::env::var("FSMP_RELAYS")
            .ok()
            .is_some_and(|s| !s.trim().is_empty());
        let resolve_override = std::env::var("FSMP_RELAY_RESOLVE").is_ok();
        for mut rec in persisted.accounts {
            if cover_override {
                rec.cover_traffic_secs = default_cover_traffic_secs;
            }
            if relays_override && !default_relay_urls.is_empty() {
                rec.relay_urls = default_relay_urls.clone();
            }
            if resolve_override {
                rec.relay_resolve = default_relay_resolve.clone();
            }
            registry.activate_record(rec).await?;
        }
        registry.persist_accounts().await?;

        Ok(registry)
    }

    async fn build_app_state(
        &self,
        rec: &PersistedAccountRecord,
    ) -> Result<Arc<AppState>, Box<dyn std::error::Error + Send + Sync>> {
        let addr = FsmpAddress::parse(&rec.address)?;
        let seed = parse_strict_seed_hex(&rec.seed_hex)?;
        let org_root_seed = match rec.org_root_seed_hex.as_deref() {
            Some(s) if !s.trim().is_empty() => Some(parse_strict_seed_hex(s)?),
            _ => None,
        };
        let data_dir = if rec.storage_subdir == "." {
            self.root_data_dir.clone()
        } else {
            self.root_data_dir.join(&rec.storage_subdir)
        };
        let cfg = DaemonConfig {
            address: addr,
            relay_urls: if rec.relay_urls.is_empty() {
                self.default_relay_urls.clone()
            } else {
                rec.relay_urls.clone()
            },
            relay_resolve: rec.relay_resolve.clone(),
            data_dir,
            self_sync_seed: seed,
            claim_pow_bits: rec.claim_pow_bits,
            stamp_pow_bits: rec.stamp_pow_bits,
            org_policy_mode: rec.org_policy_mode.clone(),
            http_addr: self.http_addr.clone(),
            imap_addr: self.imap_addr.clone(),
            smtp_addr: self.smtp_addr.clone(),
            cover_traffic_secs: rec.cover_traffic_secs,
            org_cert: rec.org_cert.clone(),
            org_root_seed,
            claim_epoch: rec.claim_epoch.max(1),
            local_password: Some(rec.local_password.clone()),
            p2p_blobs_dir: self.root_data_dir.join("p2p_blobs"),
            direct_endpoint: self.direct_endpoint.clone(),
            default_inbound_policy: self.default_inbound_policy.clone(),
        };
        AppState::init(cfg).await
    }

    async fn activate_record(
        &self,
        rec: PersistedAccountRecord,
    ) -> Result<Arc<AppState>, Box<dyn std::error::Error + Send + Sync>> {
        let state = self.build_app_state(&rec).await?;
        let tasks = spawn_account_tasks(state.clone());
        let mut accounts = self.accounts.write().await;
        accounts.push(AccountEntry {
            record: rec,
            state: state.clone(),
            _tasks: tasks,
        });
        Ok(state)
    }

    pub async fn persist_accounts(&self) -> Result<(), String> {
        let primary = self.primary_address.read().await.clone();
        let records: Vec<PersistedAccountRecord> = {
            let guard = self.accounts.read().await;
            guard.iter().map(|e| e.record.clone()).collect()
        };
        let file = PersistedAccountsFile {
            primary_address: primary,
            accounts: records,
        };
        let json = serde_json::to_vec_pretty(&file).map_err(|e| e.to_string())?;
        write_private_file(&self.root_data_dir.join("accounts.json"), &json)
    }

    pub async fn resolve_account(&self, requested: Option<&str>) -> Option<Arc<AppState>> {
        let guard = self.accounts.read().await;
        if let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) {
            let norm = raw.to_ascii_lowercase();
            if let Some(hit) = guard.iter().find(|e| e.record.address == norm) {
                return Some(hit.state.clone());
            }
            if let Ok(RouteTarget::Native(parsed)) = parse_bridge_recipient(&norm) {
                let canon = parsed.canonical();
                if let Some(hit) = guard.iter().find(|e| e.record.address == canon) {
                    return Some(hit.state.clone());
                }
            }
            return None;
        }
        let primary = self.primary_address.read().await.clone();
        if let Some(p) = primary {
            if let Some(hit) = guard.iter().find(|e| e.record.address == p) {
                return Some(hit.state.clone());
            }
        }
        guard.first().map(|e| e.state.clone())
    }

    pub async fn list_summaries(&self) -> Vec<AccountSummary> {
        let primary = self.primary_address.read().await.clone();
        let guard = self.accounts.read().await;
        let mut out = Vec::with_capacity(guard.len());
        for entry in guard.iter() {
            let st = &entry.state;
            let crdt = st.crdt.read().await;
            let merkle_root = st.merkle_root.read().await.clone();
            let identity_error = st.identity_error.read().await.clone();
            let relays = st.active_relays().await;
            let policy = match &st.policy {
                fsmp_identity::EnterprisePolicy::ModelAPureZk => {
                    "Model A (Pure Zero-Knowledge)".to_string()
                }
                fsmp_identity::EnterprisePolicy::ModelBThresholdEscrow {
                    threshold,
                    total,
                    ..
                } => format!("Model B (Transparent {threshold}-of-{total} Legal Escrow)"),
            };
            out.push(AccountSummary {
                address: st.config.address.canonical(),
                bridge_email: st.config.address.to_bridge_email(),
                mnemonic_tag: format!("#{}", st.mnemonic_tag),
                imap_addr: self.imap_addr.clone(),
                smtp_addr: self.smtp_addr.clone(),
                local_password: entry.record.local_password.clone(),
                policy,
                merkle_root,
                message_count: crdt.messages.len(),
                identity_error,
                is_primary: primary.as_deref() == Some(entry.record.address.as_str()),
                relays,
            });
        }
        out
    }

    pub async fn add_account(&self, req: AddAccountRequest) -> Result<AccountSummary, String> {
        let requested_pw = match req.local_password.as_deref().map(str::trim) {
            Some(p) if !p.is_empty() => {
                if p.chars().count() < 12 {
                    return Err("localPassword must be at least 12 characters".to_string());
                }
                p.to_string()
            }
            _ => generate_local_password(),
        };

        let (addr, seed, relay_urls, org_policy_mode, claim_epoch, org_cert) =
            if let Some(env) = req.cert_envelope {
                let pass = req
                    .cert_passphrase
                    .as_deref()
                    .ok_or("certPassphrase is required with certEnvelope")?;
                let payload: MailboxCertPayload =
                    decrypt_sovereign_cert(&env, pass).map_err(|e| e.to_string())?;
                let addr = FsmpAddress::parse(&payload.address).map_err(|e| e.to_string())?;
                let seed = parse_strict_seed_hex(&payload.seed_hex)?;
                let relays = if payload.relay_urls.is_empty() {
                    self.default_relay_urls.clone()
                } else {
                    payload.relay_urls
                };
                let cert = payload.fsmp_org_cert.as_deref().and_then(parse_org_cert);
                (
                    addr,
                    seed,
                    relays,
                    payload.policy_mode,
                    payload.claim_epoch.max(1),
                    cert,
                )
            } else if let Some(invite) = req.invite_file {
                let mut m_seed = [0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut m_seed);
                let (addr, cert_str) =
                    redeem_org_invite_file(&invite, &m_seed).map_err(|e| e.to_string())?;
                let policy = if invite.policy_tag.starts_with("model-b:") {
                    invite.policy_tag
                } else if invite.policy_tag.starts_with("model-b") {
                    "model-b".to_string()
                } else {
                    "model-a".to_string()
                };
                let relay = invite.relay_url.trim().trim_end_matches('/').to_string();
                let relays = if relay.is_empty() {
                    self.default_relay_urls.clone()
                } else {
                    vec![relay]
                };
                (
                    addr,
                    m_seed,
                    relays,
                    policy,
                    1,
                    parse_org_cert(&cert_str),
                )
            } else if let Some(raw_shares) = req.shamir_share_files {
                let mut parsed_shares: Vec<SovereignShamirShareFile> =
                    Vec::with_capacity(raw_shares.len());
                for val in raw_shares {
                    let s = serde_json::to_string(&val).map_err(|e| e.to_string())?;
                    parsed_shares.push(
                        parse_any_shamir_share_json(&s).map_err(|e| e.to_string())?,
                    );
                }
                let (target, share_relays, seed) =
                    recover_from_shamir_share_files(&parsed_shares).map_err(|e| e.to_string())?;
                let addr_str = req.address.unwrap_or(target);
                let addr = FsmpAddress::parse(&addr_str).map_err(|e| e.to_string())?;
                let relays = req
                    .relay_urls
                    .filter(|r| !r.is_empty())
                    .or_else(|| {
                        if share_relays.is_empty() {
                            None
                        } else {
                            Some(share_relays)
                        }
                    })
                    .unwrap_or_else(|| self.default_relay_urls.clone());
                let cert = req.org_cert.as_deref().and_then(parse_org_cert);
                (
                    addr,
                    seed,
                    relays,
                    req.org_policy_mode.unwrap_or_else(|| "model-a".to_string()),
                    req.claim_epoch.unwrap_or(1).max(1),
                    cert,
                )
            } else {
                let raw_addr = req
                    .address
                    .as_deref()
                    .ok_or("address is required")?;
                let addr = FsmpAddress::parse(raw_addr).map_err(|e| e.to_string())?;
                let seed = match req.seed_hex.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    Some(s) => parse_strict_seed_hex(s)?,
                    None => {
                        let mut s = [0u8; 32];
                        rand::rngs::OsRng.fill_bytes(&mut s);
                        s
                    }
                };
                let relays = req
                    .relay_urls
                    .filter(|r| !r.is_empty())
                    .unwrap_or_else(|| self.default_relay_urls.clone());
                let cert = req.org_cert.as_deref().and_then(parse_org_cert);
                (
                    addr,
                    seed,
                    relays,
                    req.org_policy_mode.unwrap_or_else(|| "model-a".to_string()),
                    req.claim_epoch.unwrap_or(1).max(1),
                    cert,
                )
            };

        let canonical = addr.canonical();
        {
            let guard = self.accounts.read().await;
            if guard.iter().any(|e| e.record.address == canonical) {
                return Err(format!("Account {canonical} is already active"));
            }
        }

        let storage_subdir = format!("accounts/{}", &hex::encode(addr.address_hash())[..16]);
        let rec = PersistedAccountRecord {
            address: canonical.clone(),
            seed_hex: hex::encode(seed),
            relay_urls,
            relay_resolve: self.default_relay_resolve.clone(),
            org_policy_mode,
            claim_epoch,
            org_cert,
            org_root_seed_hex: None,
            claim_pow_bits: self.default_claim_pow_bits,
            stamp_pow_bits: self.default_stamp_pow_bits,
            cover_traffic_secs: self.default_cover_traffic_secs,
            local_password: requested_pw,
            storage_subdir,
        };

        self.activate_record(rec)
            .await
            .map_err(|e| e.to_string())?;
        {
            let mut p = self.primary_address.write().await;
            if p.is_none() {
                *p = Some(canonical.clone());
            }
        }
        self.persist_accounts().await?;

        let summaries = self.list_summaries().await;
        summaries
            .into_iter()
            .find(|s| s.address == canonical)
            .ok_or_else(|| "failed to load newly added account".to_string())
    }

    pub async fn remove_account(&self, address: &str) -> Result<(), String> {
        let addr = FsmpAddress::parse(address).map_err(|e| e.to_string())?.canonical();
        {
            let mut guard = self.accounts.write().await;
            if guard.len() <= 1 {
                return Err("Cannot remove the last active FSMP account".to_string());
            }
            let pos = guard
                .iter()
                .position(|e| e.record.address == addr)
                .ok_or_else(|| format!("Account {addr} not found"))?;
            guard.remove(pos);
        }
        {
            let mut p = self.primary_address.write().await;
            if p.as_deref() == Some(addr.as_str()) {
                let guard = self.accounts.read().await;
                *p = guard.first().map(|e| e.record.address.clone());
            }
        }
        self.persist_accounts().await
    }

    pub async fn set_primary_account(&self, address: &str) -> Result<Vec<AccountSummary>, String> {
        let addr = FsmpAddress::parse(address).map_err(|e| e.to_string())?.canonical();
        {
            let guard = self.accounts.read().await;
            if !guard.iter().any(|e| e.record.address == addr) {
                return Err(format!("Account {addr} not found"));
            }
        }
        {
            let mut p = self.primary_address.write().await;
            *p = Some(addr);
        }
        self.persist_accounts().await?;
        Ok(self.list_summaries().await)
    }

    pub async fn export_account_payloads(
        &self,
        filter_addr: Option<&str>,
    ) -> Result<Vec<MailboxCertPayload>, String> {
        let filter_clean = filter_addr
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "*")
            .map(|s| FsmpAddress::parse(s).map(|a| a.canonical()))
            .transpose()
            .map_err(|e| e.to_string())?;

        let guard = self.accounts.read().await;
        let mut out = Vec::new();
        for entry in guard.iter() {
            if let Some(ref target) = filter_clean {
                if &entry.record.address != target {
                    continue;
                }
            }
            let st = &entry.state;
            let fsmp_org_cert = st
                .config
                .org_cert
                .as_ref()
                .map(|(pk, sig)| format!("{pk}:{sig}"));
            out.push(MailboxCertPayload {
                version: 1,
                address: st.config.address.canonical(),
                seed_hex: hex::encode(st.config.self_sync_seed),
                relay_urls: st.active_relays().await,
                policy_mode: st.config.org_policy_mode.clone(),
                claim_epoch: st.config.claim_epoch,
                fsmp_org_cert,
            });
        }
        if out.is_empty() {
            return Err("No matching active mailboxes to export".to_string());
        }
        Ok(out)
    }

    pub async fn import_account_payloads(
        &self,
        payloads: Vec<MailboxCertPayload>,
    ) -> Result<(Vec<String>, Vec<String>), String> {
        let mut imported = Vec::new();
        let mut skipped_existing = Vec::new();
        for payload in payloads {
            let parsed = FsmpAddress::parse(&payload.address).map_err(|e| e.to_string())?;
            let canonical = parsed.canonical();
            let already = {
                let guard = self.accounts.read().await;
                guard.iter().any(|e| e.record.address == canonical)
            };
            if already {
                skipped_existing.push(canonical);
                continue;
            }
            let seed = parse_strict_seed_hex(&payload.seed_hex)?;
            let addr = parsed;
            let relays: Vec<String> = payload
                .relay_urls
                .into_iter()
                .map(|u| u.trim().trim_end_matches('/').to_string())
                .filter(|u| !u.is_empty())
                .collect();
            let relay_urls = if relays.is_empty() {
                self.default_relay_urls.clone()
            } else {
                relays
            };
            let org_cert = payload.fsmp_org_cert.as_deref().and_then(parse_org_cert);
            let storage_subdir = format!("accounts/{}", &hex::encode(addr.address_hash())[..16]);
            let rec = PersistedAccountRecord {
                address: canonical.clone(),
                seed_hex: hex::encode(seed),
                relay_urls,
                relay_resolve: self.default_relay_resolve.clone(),
                org_policy_mode: payload.policy_mode,
                claim_epoch: payload.claim_epoch.max(1),
                org_cert,
                org_root_seed_hex: None,
                claim_pow_bits: self.default_claim_pow_bits,
                stamp_pow_bits: self.default_stamp_pow_bits,
                cover_traffic_secs: self.default_cover_traffic_secs,
                local_password: generate_local_password(),
                storage_subdir,
            };
            self.activate_record(rec)
                .await
                .map_err(|e| e.to_string())?;
            {
                let mut p = self.primary_address.write().await;
                if p.is_none() {
                    *p = Some(canonical.clone());
                }
            }
            imported.push(canonical);
        }
        if !imported.is_empty() {
            self.persist_accounts().await?;
        }
        Ok((imported, skipped_existing))
    }

    pub async fn update_network_settings(
        &self,
        relay_urls: Vec<String>,
        cover_secs: Option<u64>,
    ) -> Result<Vec<String>, String> {
        let mut clean_relays = Vec::new();
        for r in relay_urls {
            let trimmed = r.trim().trim_end_matches('/').to_string();
            if (trimmed.starts_with("http://") || trimmed.starts_with("https://"))
                && !clean_relays.contains(&trimmed)
            {
                clean_relays.push(trimmed);
            }
        }
        if clean_relays.is_empty() {
            return Err("At least one valid http(s) relay URL is required".to_string());
        }
        {
            let mut guard = self.accounts.write().await;
            for entry in guard.iter_mut() {
                entry.record.relay_urls = clean_relays.clone();
                if let Some(secs) = cover_secs {
                    entry.record.cover_traffic_secs = secs.min(3600);
                }
                {
                    let mut kr = entry.state.known_relays.write().await;
                    *kr = clean_relays.clone();
                }
                entry.state.persist_state().await;
            }
        }
        self.persist_accounts().await?;
        Ok(clean_relays)
    }

    /// Resolves an IMAP/SMTP username + password against all active accounts using constant-time comparison.
    pub async fn authenticate_mua(&self, username: &str, password: &str) -> Option<Arc<AppState>> {
        if password.is_empty() {
            return None;
        }
        let cleaned_user = username
            .trim()
            .trim_matches('"')
            .trim_matches(|c| c == '<' || c == '>')
            .to_ascii_lowercase();
        if cleaned_user.is_empty() {
            return None;
        }

        let guard = self.accounts.read().await;
        for entry in guard.iter() {
            if !constant_time_eq(entry.record.local_password.as_bytes(), password.as_bytes()) {
                continue;
            }
            if Self::address_matches_account(
                &cleaned_user,
                &entry.state.config.address,
                &entry.state.mnemonic_tag,
            ) {
                return Some(entry.state.clone());
            }
        }
        None
    }

    pub fn address_matches_account(
        raw_input: &str,
        account_addr: &FsmpAddress,
        mnemonic_tag: &str,
    ) -> bool {
        let cleaned = raw_input
            .trim()
            .trim_matches('"')
            .trim_matches(|c| c == '<' || c == '>')
            .to_ascii_lowercase();
        if cleaned.is_empty() {
            return false;
        }
        let target = match parse_bridge_recipient(&cleaned) {
            Ok(RouteTarget::Native(a)) => a,
            _ => return false,
        };
        if &target == account_addr {
            return true;
        }
        match (&target, account_addr) {
            (
                FsmpAddress::Personal { alias: u_alias, tag: None },
                FsmpAddress::Personal { alias: a_alias, tag: Some(_) },
            ) => u_alias == a_alias,
            (
                FsmpAddress::Personal { alias: u_alias, tag: Some(u_tag) },
                FsmpAddress::Personal { alias: a_alias, tag: None },
            ) => u_alias == a_alias && u_tag == mnemonic_tag,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_seed_rejects_malformed_and_accepts_32_bytes() {
        assert!(parse_strict_seed_hex("").is_err());
        assert!(parse_strict_seed_hex("not-hex").is_err());
        assert!(parse_strict_seed_hex("11".repeat(31).as_str()).is_err());
        let ok = parse_strict_seed_hex(&"ab".repeat(32)).unwrap();
        assert_eq!(ok, [0xABu8; 32]);
    }

    #[test]
    fn constant_time_eq_checks_length_and_contents() {
        assert!(constant_time_eq(b"secret-token-123", b"secret-token-123"));
        assert!(!constant_time_eq(b"secret-token-123", b"secret-token-124"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn matches_mua_bridge_and_native_addresses() {
        let p_plain = FsmpAddress::parse("p:alice").unwrap();
        assert!(AccountRegistry::address_matches_account("alice@p.fsmp", &p_plain, "vela42"));
        assert!(AccountRegistry::address_matches_account("alice.vela42@p.fsmp", &p_plain, "vela42"));
        assert!(!AccountRegistry::address_matches_account("alice.alba01@p.fsmp", &p_plain, "vela42"));
        assert!(!AccountRegistry::address_matches_account("bob@p.fsmp", &p_plain, "vela42"));

        let o_addr = FsmpAddress::parse("o:bob@acme").unwrap();
        assert!(AccountRegistry::address_matches_account("bob@acme.o.fsmp", &o_addr, "vela42"));
        assert!(AccountRegistry::address_matches_account("o:bob@acme", &o_addr, "vela42"));
        assert!(!AccountRegistry::address_matches_account("alice@acme.o.fsmp", &o_addr, "vela42"));
    }
}
