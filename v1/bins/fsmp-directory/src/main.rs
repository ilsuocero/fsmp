use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use fsmp_admin::commands::DomainVault;
use fsmp_crypto::{Ed25519Keypair, Ed25519PublicKey, XWingKeypair};
use fsmp_directory::{build_router, db::DirectoryDb, DirectoryState};
use fsmp_identity::{ComplianceMode, DomainManifest, DomainPolicy};
use fsmp_transport::SsrfPolicy;
use fsmp_vault::read_encrypted_file;
use zeroize::Zeroizing;

struct LoadedDomainVault {
    domain_kp: Ed25519Keypair,
    fqdn: String,
    policy: DomainPolicy,
    compliance: ComplianceMode,
    archive_pk: Option<fsmp_crypto::XWingPublicKey>,
}

fn load_domain_from_vault() -> Result<Option<LoadedDomainVault>, Box<dyn std::error::Error>> {
    let Ok(path) = std::env::var("FSMP_DOMAIN_VAULT_PATH") else {
        return Ok(None);
    };
    if path.trim().is_empty() {
        return Ok(None);
    }
    let pass = std::env::var("FSMP_VAULT_PASS")?;
    let raw = Zeroizing::new(read_encrypted_file(
        std::path::Path::new(path.trim()),
        pass.as_bytes(),
    )?);
    let vault: DomainVault = serde_json::from_slice(&raw)?;
    let seed: [u8; 32] = Zeroizing::new(hex::decode(vault.domain_seed_hex.trim())?)
        .as_slice()
        .try_into()
        .map_err(|_| "domain_seed_hex must be 32 bytes")?;
    let archive_pk = match vault.archive_sk_hex {
        Some(h) => {
            let sk = Zeroizing::new(hex::decode(h.trim())?);
            Some(XWingKeypair::from_secret_bytes(&sk)?.public_key())
        }
        None => None,
    };
    Ok(Some(LoadedDomainVault {
        domain_kp: Ed25519Keypair::from_seed(seed),
        fqdn: vault.fqdn,
        policy: vault.policy,
        compliance: vault.compliance,
        archive_pk,
    }))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let bind: SocketAddr = std::env::var("FSMP_BIND_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8101".to_string())
        .parse()?;
    let data_dir =
        PathBuf::from(std::env::var("FSMP_DATA_DIR").unwrap_or_else(|_| "./data".into()));
    let admin_token = std::env::var("FSMP_ADMIN_TOKEN")
        .unwrap_or_else(|_| hex::encode(fsmp_crypto::random_bytes::<32>()));

    let (domain_kp, fqdn, policy, compliance, archive_pk) = match load_domain_from_vault()? {
        Some(loaded) => (
            loaded.domain_kp,
            loaded.fqdn,
            loaded.policy,
            loaded.compliance,
            loaded.archive_pk,
        ),
        None => {
            let fqdn = std::env::var("FSMP_DOMAIN").unwrap_or_else(|_| "fsmpmail.me".to_string());
            let policy = match std::env::var("FSMP_POLICY").as_deref() {
                Ok("org_only") => DomainPolicy::OrgOnly,
                _ => DomainPolicy::OpenProvider,
            };
            let kp = Ed25519Keypair::generate();
            (kp, fqdn, policy, ComplianceMode::ModelA, None)
        }
    };

    let dir_url = std::env::var("FSMP_DIR_URL").unwrap_or_else(|_| format!("https://dir.{fqdn}"));
    let witnesses: Vec<Ed25519PublicKey> = std::env::var("FSMP_WITNESS_PKS")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .map(Ed25519PublicKey::from_hex)
        .collect::<Result<Vec<_>, _>>()?;
    let witness_quorum: u8 = std::env::var("FSMP_WITNESS_QUORUM")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(witnesses.len() as u8);

    let now_s = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let manifest = DomainManifest {
        fqdn: fqdn.clone(),
        domain_root_pk: domain_kp.public_key(),
        directory_url: dir_url,
        policy,
        compliance,
        archive_pk,
        witnesses,
        witness_quorum,
        seq: 1,
        issued_at_s: now_s,
        sig: fsmp_crypto::Ed25519Signature([0u8; 64]),
    }
    .sign(&domain_kp)?;

    let admin_totp_secret = match std::env::var("FSMP_ADMIN_TOTP_SECRET") {
        Ok(raw) if !raw.trim().is_empty() => {
            let trimmed = raw.trim().to_string();
            let _ = fsmp_crypto::totp_code_at(&trimmed, 0)
                .map_err(|e| format!("invalid FSMP_ADMIN_TOTP_SECRET: {e}"))?;
            Some(Zeroizing::new(trimmed))
        }
        _ => None,
    };

    let db_path = data_dir.join("directory.sqlite");
    let db = DirectoryDb::open(&db_path, &fqdn)?;
    let ops_log = fsmp_transport::OpsLogRing::new();
    let policy_str = match policy {
        DomainPolicy::OrgOnly => "org_only",
        DomainPolicy::OpenProvider => "open_provider",
    };
    ops_log.push(
        "info",
        format!("fsmp-directory started (policy={policy_str})"),
    );
    let state = DirectoryState {
        fqdn: fqdn.clone(),
        domain_kp,
        manifest,
        admin_token,
        admin_totp_secret,
        used_totp_steps: Arc::new(Mutex::new(std::collections::HashSet::new())),
        db: Arc::new(Mutex::new(db)),
        witness_notify: Arc::new(tokio::sync::Notify::new()),
        started_at_s: now_s,
        data_dir: Some(data_dir),
        db_path: Some(db_path),
        ops_log,
    };

    let allow_local = std::env::var("FSMP_ALLOW_LOCAL_WITNESS").as_deref() == Ok("1");
    let ssrf_policy = if allow_local {
        SsrfPolicy::for_local_tests()
    } else {
        SsrfPolicy::default()
    };
    let mut witness_urls = Vec::new();
    for raw in std::env::var("FSMP_WITNESS_URLS")
        .unwrap_or_default()
        .split(',')
    {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        ssrf_policy.validate_url(trimmed)?;
        witness_urls.push(trimmed.trim_end_matches('/').to_string());
    }
    fsmp_directory::cosigner::spawn_witness_cosigner(state.clone(), witness_urls);

    tracing::info!(domain = %fqdn, %bind, ?policy, "starting fsmp-directory");
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
