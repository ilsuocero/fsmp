//! Isolated local runtime state and encrypted vault for `FSMP Domain Admin`.
//! Stored separately from `FSMP Mail` (`org.fsmp.admin` vs `org.fsmp.mail`).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use fsmp_crypto::{random_bytes, Argon2Params};
use fsmp_vault::{read_encrypted_file, write_encrypted_file};
use qrcode::{render::svg, QrCode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

fn default_policy() -> String {
    "org_only".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedOrg {
    pub fqdn: String,
    pub dir_url: String,
    pub dbx_url: String,
    pub ohttp_url: String,
    #[serde(default)]
    pub witness_url: String,
    pub admin_token: String,
    #[serde(default)]
    pub dropbox_admin_token: Option<String>,
    #[serde(default = "default_policy")]
    pub policy: String,
    #[serde(default)]
    pub totp_required: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AdminOrgsStore {
    pub orgs: Vec<ManagedOrg>,
}

#[derive(Clone)]
pub struct AdminRuntime {
    pub data_dir: PathBuf,
    pub vault_pass: Zeroizing<Vec<u8>>,
    pub session_token: String,
    pub allow_local: bool,
    pub orgs: Arc<Mutex<AdminOrgsStore>>,
}

pub fn default_admin_data_dir() -> PathBuf {
    if let Ok(explicit) = std::env::var("FSMP_ADMIN_DATA_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = std::env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("org.fsmp.admin");
        }
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("org.fsmp.admin");
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return PathBuf::from(xdg).join("org.fsmp.admin");
            }
        }
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("org.fsmp.admin");
        }
    }
    PathBuf::from("./fsmp-admin-data")
}

impl AdminRuntime {
    pub fn load_or_init(
        data_dir: PathBuf,
        explicit_pass: Option<String>,
        explicit_session_token: Option<String>,
        allow_local: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        std::fs::create_dir_all(&data_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&data_dir, std::fs::Permissions::from_mode(0o700));
        }
        let vault_pass = load_or_create_device_key(&data_dir, explicit_pass)?;
        let session_token = explicit_session_token
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| hex::encode(random_bytes::<32>()));

        let vault_path = data_dir.join("admin_orgs.vault");
        let store: AdminOrgsStore = if vault_path.exists() {
            let raw = Zeroizing::new(read_encrypted_file(&vault_path, &vault_pass)?);
            serde_json::from_slice(&raw)?
        } else {
            AdminOrgsStore::default()
        };

        Ok(Self {
            data_dir,
            vault_pass,
            session_token,
            allow_local,
            orgs: Arc::new(Mutex::new(store)),
        })
    }

    pub fn save_orgs(&self, store: &AdminOrgsStore) -> Result<(), String> {
        let path = self.data_dir.join("admin_orgs.vault");
        let json = Zeroizing::new(serde_json::to_vec(store).map_err(|e| e.to_string())?);
        write_encrypted_file(&path, &self.vault_pass, Argon2Params::production(), &json)
            .map_err(|e| e.to_string())
    }
}

fn load_or_create_device_key(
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
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&key_file)?;
    f.write_all(generated.as_bytes())?;
    f.sync_all()?;
    Ok(Zeroizing::new(generated.as_bytes().to_vec()))
}

pub fn render_qr_svg(data: &str) -> Result<String, String> {
    let code = QrCode::new(data.as_bytes()).map_err(|e| e.to_string())?;
    Ok(code
        .render::<svg::Color>()
        .min_dimensions(200, 200)
        .dark_color(svg::Color("#0f172a"))
        .light_color(svg::Color("#ffffff"))
        .build())
}

pub fn open_system_browser(url: &str) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(url).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("cmd")
        .args(["/C", "start", "", url])
        .spawn();
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    let _ = std::process::Command::new("xdg-open").arg(url).spawn();
}
