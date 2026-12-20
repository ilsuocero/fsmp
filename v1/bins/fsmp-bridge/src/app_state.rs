//! Encrypted multi-account state, managed Org console store, and SVG QR helper.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fsmp_crypto::{random_bytes, Argon2Params, Ed25519Keypair};
use fsmp_vault::{read_encrypted_file, write_encrypted_file, MailboxDb};
use qrcode::{render::svg, QrCode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::BridgeProfile;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AccountsStore {
    pub accounts: Vec<BridgeProfile>,
    #[serde(default)]
    pub self_card_uris: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedOrg {
    pub fqdn: String,
    pub dir_url: String,
    pub dbx_url: String,
    pub ohttp_url: String,
    pub admin_token: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AdminOrgsStore {
    pub orgs: Vec<ManagedOrg>,
}

/// Active Desktop pairing session waiting for the Phone to scan Desktop's QR code.
pub struct PendingReceiveSession {
    pub created_at_s: u64,
    pub expires_at_s: u64,
    pub dropbox_url: String,
    pub ohttp_url: String,
    pub resp_blob_id: [u8; 32],
    pub qr_secret: [u8; 32],
    pub pin: String,
    pub device_id: [u8; 16],
    pub device_sign_seed: Zeroizing<[u8; 32]>,
    pub device_spk_sk: Zeroizing<Vec<u8>>,
    pub device_spk_pk: fsmp_crypto::XWingPublicKey,
}

#[derive(Clone)]
pub struct AppRuntime {
    pub data_dir: PathBuf,
    pub vault_pass: Zeroizing<Vec<u8>>,
    pub admin_token: String,
    pub shell_kind: String,
    pub smtp_addr: SocketAddr,
    pub imap_addr: SocketAddr,
    pub strict_dnssec: bool,
    pub allow_local: bool,
    pub accounts: Arc<Mutex<AccountsStore>>,
    pub admin_orgs: Arc<Mutex<AdminOrgsStore>>,
    pub pending_receive: Arc<Mutex<Option<PendingReceiveSession>>>,
    pub poll_notify: Arc<tokio::sync::Notify>,
}

impl AppRuntime {
    #[allow(clippy::too_many_arguments)]
    pub fn load_or_init(
        data_dir: PathBuf,
        explicit_pass: Option<String>,
        explicit_admin_token: Option<String>,
        shell_kind: String,
        smtp_addr: SocketAddr,
        imap_addr: SocketAddr,
        strict_dnssec: bool,
        allow_local: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        std::fs::create_dir_all(&data_dir)?;
        std::fs::create_dir_all(data_dir.join("roots"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700));
            let _ = std::fs::set_permissions(
                data_dir.join("roots"),
                std::fs::Permissions::from_mode(0o700),
            );
        }
        let vault_pass = load_or_create_device_pass(&data_dir, explicit_pass)?;
        let admin_token = explicit_admin_token
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| hex::encode(random_bytes::<32>()));

        let accounts_path = data_dir.join("accounts.vault");
        let accounts: AccountsStore = if accounts_path.exists() {
            let raw = Zeroizing::new(read_encrypted_file(&accounts_path, &vault_pass)?);
            serde_json::from_slice(&raw)?
        } else {
            AccountsStore::default()
        };

        let orgs_path = data_dir.join("admin_orgs.vault");
        let admin_orgs: AdminOrgsStore = if orgs_path.exists() {
            let raw = Zeroizing::new(read_encrypted_file(&orgs_path, &vault_pass)?);
            serde_json::from_slice(&raw)?
        } else {
            AdminOrgsStore::default()
        };

        Ok(Self {
            data_dir,
            vault_pass,
            admin_token,
            shell_kind,
            smtp_addr,
            imap_addr,
            strict_dnssec,
            allow_local,
            accounts: Arc::new(Mutex::new(accounts)),
            admin_orgs: Arc::new(Mutex::new(admin_orgs)),
            pending_receive: Arc::new(Mutex::new(None)),
            poll_notify: Arc::new(tokio::sync::Notify::new()),
        })
    }

    pub fn save_accounts(&self, store: &AccountsStore) -> Result<(), String> {
        let path = self.data_dir.join("accounts.vault");
        let json = Zeroizing::new(serde_json::to_vec(store).map_err(|e| e.to_string())?);
        write_encrypted_file(&path, &self.vault_pass, Argon2Params::production(), &json)
            .map_err(|e| e.to_string())
    }

    pub fn save_admin_orgs(&self, store: &AdminOrgsStore) -> Result<(), String> {
        let path = self.data_dir.join("admin_orgs.vault");
        let json = Zeroizing::new(serde_json::to_vec(store).map_err(|e| e.to_string())?);
        write_encrypted_file(&path, &self.vault_pass, Argon2Params::production(), &json)
            .map_err(|e| e.to_string())
    }

    pub fn account_hash(address: &str) -> String {
        let h = blake3::hash(address.trim().to_ascii_lowercase().as_bytes());
        hex::encode(&h.as_bytes()[..8])
    }

    pub fn open_account_db(&self, profile: &BridgeProfile) -> Result<MailboxDb, String> {
        let db_path = self.data_dir.join(format!(
            "db_{}.sqlite",
            Self::account_hash(&profile.address)
        ));
        let mk = profile.vault_master_key().map_err(|e| e.to_string())?;
        MailboxDb::open(&db_path, &mk).map_err(|e| e.to_string())
    }

    pub fn save_user_root_vault(&self, address: &str, kp: &Ed25519Keypair) -> Result<(), String> {
        let path = self
            .data_dir
            .join("roots")
            .join(format!("{}.root", Self::account_hash(address)));
        let json = Zeroizing::new(
            serde_json::to_vec(&serde_json::json!({
                "address": address,
                "user_root_seed_hex": hex::encode(kp.seed_bytes()),
            }))
            .map_err(|e| e.to_string())?,
        );
        write_encrypted_file(&path, &self.vault_pass, Argon2Params::production(), &json)
            .map_err(|e| e.to_string())
    }

    pub fn load_user_root_kp(&self, address: &str) -> Result<Ed25519Keypair, String> {
        let path = self
            .data_dir
            .join("roots")
            .join(format!("{}.root", Self::account_hash(address)));
        let raw = Zeroizing::new(
            read_encrypted_file(&path, &self.vault_pass).map_err(|e| e.to_string())?,
        );
        let val: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        let seed_hex = val["user_root_seed_hex"]
            .as_str()
            .ok_or("missing user_root_seed_hex")?;
        let seed_vec = Zeroizing::new(hex::decode(seed_hex.trim()).map_err(|e| e.to_string())?);
        let seed: [u8; 32] = seed_vec
            .as_slice()
            .try_into()
            .map_err(|_| "invalid user_root_seed_hex length")?;
        Ok(Ed25519Keypair::from_seed(seed))
    }

    pub fn find_account(&self, address: &str) -> Option<BridgeProfile> {
        let target = address.trim().to_ascii_lowercase();
        let guard = self.accounts.lock().ok()?;
        guard
            .accounts
            .iter()
            .find(|a| a.address.eq_ignore_ascii_case(&target))
            .cloned()
    }
}

fn load_or_create_device_pass(
    data_dir: &Path,
    explicit: Option<String>,
) -> Result<Zeroizing<Vec<u8>>, Box<dyn std::error::Error>> {
    if let Some(p) = explicit {
        if !p.trim().is_empty() {
            return Ok(Zeroizing::new(p.into_bytes()));
        }
    }
    let key_file = data_dir.join("device.key");
    if key_file.exists() {
        let raw = Zeroizing::new(std::fs::read_to_string(&key_file)?);
        let trimmed = raw.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(Zeroizing::new(trimmed.into_bytes()));
        }
    }
    let generated = Zeroizing::new(hex::encode(random_bytes::<32>()));
    write_secret_file(&key_file, generated.as_bytes())?;
    Ok(Zeroizing::new(generated.as_bytes().to_vec()))
}

fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Pure-Rust SVG QR code generator (no external JS libraries needed).
pub fn render_qr_svg(data: &str) -> Result<String, String> {
    let code = QrCode::new(data.as_bytes()).map_err(|e| e.to_string())?;
    let svg = code
        .render::<svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(svg::Color("#0f172a"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(svg)
}
