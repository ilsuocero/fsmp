use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use fsmp_crypto::Ed25519Keypair;
use fsmp_directory::{build_router, db::DirectoryDb, DirectoryState};
use fsmp_identity::{ComplianceMode, DomainManifest, DomainPolicy};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let bind: SocketAddr = std::env::var("FSMP_BIND_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8101".to_string())
        .parse()?;
    let fqdn = std::env::var("FSMP_DOMAIN").unwrap_or_else(|_| "example.org".to_string());
    let dir_url = std::env::var("FSMP_DIR_URL").unwrap_or_else(|_| format!("https://dir.{fqdn}"));
    let data_dir =
        PathBuf::from(std::env::var("FSMP_DATA_DIR").unwrap_or_else(|_| "./data".into()));
    let admin_token = std::env::var("FSMP_ADMIN_TOKEN")
        .unwrap_or_else(|_| hex::encode(fsmp_crypto::random_bytes::<32>()));
    let policy = match std::env::var("FSMP_POLICY").as_deref() {
        Ok("open_provider") => DomainPolicy::OpenProvider,
        _ => DomainPolicy::OrgOnly,
    };

    let domain_kp = match std::env::var("FSMP_DOMAIN_SEED_HEX") {
        Ok(h) if !h.trim().is_empty() => {
            let bytes = hex::decode(h.trim())?;
            let seed: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "FSMP_DOMAIN_SEED_HEX must be 32 bytes")?;
            Ed25519Keypair::from_seed(seed)
        }
        _ => Ed25519Keypair::generate(),
    };
    let now_s = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let manifest = DomainManifest {
        fqdn: fqdn.clone(),
        domain_root_pk: domain_kp.public_key(),
        directory_url: dir_url,
        policy,
        compliance: ComplianceMode::ModelA,
        archive_pk: None,
        witnesses: Vec::new(),
        witness_quorum: 0,
        seq: 1,
        issued_at_s: now_s,
        sig: fsmp_crypto::Ed25519Signature([0u8; 64]),
    }
    .sign(&domain_kp)?;

    let db = DirectoryDb::open(&data_dir.join("directory.sqlite"), &fqdn)?;
    let state = DirectoryState {
        fqdn: fqdn.clone(),
        domain_kp,
        manifest,
        admin_token,
        db: Arc::new(Mutex::new(db)),
    };
    tracing::info!(domain = %fqdn, %bind, "starting fsmp-directory");
    let listener = tokio::net::TcpListener::bind(bind).await?;
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}
