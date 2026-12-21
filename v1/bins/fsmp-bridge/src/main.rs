use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use fsmp_bridge::{
    config::BridgeProfile,
    serve::{run_bridge_daemon, ServeArgs},
    ui_server::{start_app_daemon, AppDaemonConfig},
};
use fsmp_crypto::{cbor_encode, random_bytes, Argon2Params, Ed25519Keypair, XWingKeypair};
use fsmp_identity::{ContactCard, DeviceGrant, DomainPolicy, FsmpAddress, MembershipAttestation};
use fsmp_vault::{write_encrypted_file, MailboxDb};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "fsmp-bridge",
    about = "Local FSMP 0.10.0 MUA Bridge for Thunderbird"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    InitSelfCert {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        local: String,
        #[arg(long)]
        hint: Option<String>,
        #[arg(long)]
        dropbox_url: String,
        #[arg(long)]
        ohttp_url: String,
        #[arg(long)]
        local_password: String,
        #[arg(long, env = "FSMP_VAULT_PASS")]
        passphrase: String,
    },
    InitOpenUser {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        root_vault: PathBuf,
        #[arg(long)]
        address: String,
        #[arg(long)]
        directory_url: String,
        #[arg(long)]
        dropbox_url: String,
        #[arg(long)]
        ohttp_url: String,
        #[arg(long)]
        local_password: String,
        #[arg(long, env = "FSMP_VAULT_PASS")]
        passphrase: String,
    },
    InitOrgUser {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        root_vault: PathBuf,
        #[arg(long)]
        address: String,
        #[arg(long)]
        directory_url: String,
        #[arg(long)]
        dropbox_url: String,
        #[arg(long)]
        ohttp_url: String,
        #[arg(long, env = "FSMP_ADMIN_TOKEN")]
        admin_token: String,
        #[arg(long)]
        local_password: String,
        #[arg(long, env = "FSMP_VAULT_PASS")]
        passphrase: String,
    },
    ImportCard {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        db: PathBuf,
        #[arg(long)]
        uri: String,
        #[arg(long, env = "FSMP_VAULT_PASS")]
        passphrase: String,
    },
    Serve {
        #[arg(long)]
        profile: PathBuf,
        #[arg(long)]
        db: PathBuf,
        #[arg(long, default_value = "127.0.0.1:1025")]
        smtp_addr: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:1143")]
        imap_addr: SocketAddr,
        #[arg(long, default_value_t = false)]
        allow_local: bool,
        #[arg(long, default_value_t = false)]
        strict_dnssec: bool,
        #[arg(long = "doh")]
        doh_endpoints: Vec<String>,
        #[arg(long, env = "FSMP_VAULT_PASS")]
        passphrase: String,
    },
    App {
        #[arg(long)]
        data_dir: PathBuf,
        #[arg(long, default_value = "127.0.0.1:7780")]
        http_addr: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:1143")]
        imap_addr: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:1025")]
        smtp_addr: SocketAddr,
        #[arg(long, default_value_t = false)]
        strict_dnssec: bool,
        #[arg(long, default_value_t = false)]
        allow_local: bool,
        #[arg(long, env = "FSMP_APP_SHELL", default_value = "cli")]
        shell: String,
        #[arg(long, env = "FSMP_ADMIN_TOKEN")]
        admin_token: Option<String>,
        #[arg(long, env = "FSMP_VAULT_PASS")]
        passphrase: Option<String>,
        #[arg(long, default_value_t = false)]
        open_browser: bool,
    },
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn open_register_sig(
    user_root: &Ed25519Keypair,
    fqdn: &str,
    canonical_address: &str,
    logical_time_s: u64,
) -> Result<fsmp_crypto::Ed25519Signature, Box<dyn std::error::Error>> {
    #[derive(Serialize)]
    struct Body<'a> {
        tag: &'static str,
        fqdn: &'a str,
        address: &'a str,
        user_root_pk: &'a fsmp_crypto::Ed25519PublicKey,
        logical_time_s: u64,
    }
    let pk = user_root.public_key();
    let msg = cbor_encode(&Body {
        tag: "FSMP-V1-OPEN-REGISTER",
        fqdn,
        address: canonical_address,
        user_root_pk: &pk,
        logical_time_s,
    })?;
    Ok(user_root.sign(&msg))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    let cli = Cli::parse();
    match cli.cmd {
        Commands::InitSelfCert {
            profile,
            local,
            hint,
            dropbox_url,
            ohttp_url,
            local_password,
            passphrase,
        } => {
            let now = now_s();
            let user_root = Ed25519Keypair::generate();
            let dev_sign = Ed25519Keypair::generate();
            let dev_spk = XWingKeypair::generate()?;
            let dev_id = random_bytes::<16>();
            let grant = DeviceGrant::issue(
                &user_root,
                dev_id,
                dev_sign.public_key(),
                dev_spk.public_key(),
                dropbox_url.clone(),
                now,
                now + 365 * 86_400,
            )?;
            let card = ContactCard::issue(
                &user_root,
                &local,
                hint.as_deref(),
                vec![grant.clone()],
                vec![dropbox_url.clone()],
                now,
                now + 365 * 86_400,
            )?;
            let prof = BridgeProfile {
                address: card.address.clone(),
                device_id: dev_id,
                user_root_pk: user_root.public_key(),
                device_sign_seed_hex: hex::encode(dev_sign.seed_bytes()),
                device_spk_sk_hex: hex::encode(&*dev_spk.to_secret_bytes()),
                device_grant: grant,
                membership_attestation: None,
                dropbox_url,
                ohttp_relay_url: ohttp_url,
                directory_url: None,
                domain_policy: Some(DomainPolicy::OpenProvider),
                local_password,
                vault_master_key_hex: hex::encode(random_bytes::<32>()),
                next_otk_id: 1,
            };
            prof.save_encrypted(&profile, passphrase.as_bytes(), Argon2Params::production())?;
            println!("Initialized self-certifying profile: {}", prof.address);
            println!("Share this QR ContactCard URI:\n{}", card.to_uri()?);
        }
        Commands::InitOpenUser {
            profile,
            root_vault,
            address,
            directory_url,
            dropbox_url,
            ohttp_url,
            local_password,
            passphrase,
        } => {
            let parsed = FsmpAddress::parse(&address)?;
            let fqdn = parsed
                .fqdn()
                .ok_or("init-open-user requires a domain-anchored .fsmp.alt address")?
                .to_string();
            let canonical = parsed.canonical();
            let now = now_s();
            let user_root = Ed25519Keypair::generate();
            let dev_sign = Ed25519Keypair::generate();
            let dev_spk = XWingKeypair::generate()?;
            let dev_id = random_bytes::<16>();
            let grant = DeviceGrant::issue(
                &user_root,
                dev_id,
                dev_sign.public_key(),
                dev_spk.public_key(),
                dropbox_url.clone(),
                now,
                now + 365 * 86_400,
            )?;
            let reg_sig = open_register_sig(&user_root, &fqdn, &canonical, now)?;
            let client = fsmp_transport::build_http_client(15)?;
            let resp = client
                .post(format!(
                    "{}/v1/register",
                    directory_url.trim_end_matches('/')
                ))
                .json(&serde_json::json!({
                    "address": canonical,
                    "user_root_pk": user_root.public_key(),
                    "devices": [grant],
                    "logical_time_s": now,
                    "register_sig": reg_sig
                }))
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(format!("open registration failed: HTTP {}", resp.status()).into());
            }
            // Store offline root seed SEPARATELY from the device BridgeProfile!
            let root_json = Zeroizing::new(serde_json::to_vec(&serde_json::json!({
                "address": canonical,
                "user_root_seed_hex": hex::encode(user_root.seed_bytes()),
            }))?);
            write_encrypted_file(
                &root_vault,
                passphrase.as_bytes(),
                Argon2Params::production(),
                &root_json,
            )?;
            let prof = BridgeProfile {
                address: canonical.clone(),
                device_id: dev_id,
                user_root_pk: user_root.public_key(),
                device_sign_seed_hex: hex::encode(dev_sign.seed_bytes()),
                device_spk_sk_hex: hex::encode(&*dev_spk.to_secret_bytes()),
                device_grant: grant,
                membership_attestation: None,
                dropbox_url,
                ohttp_relay_url: ohttp_url,
                directory_url: Some(directory_url),
                domain_policy: Some(DomainPolicy::OpenProvider),
                local_password,
                vault_master_key_hex: hex::encode(random_bytes::<32>()),
                next_otk_id: 1,
            };
            prof.save_encrypted(&profile, passphrase.as_bytes(), Argon2Params::production())?;
            println!("Registered and initialized open-provider profile: {canonical}");
            println!("Store offline root vault safely: {}", root_vault.display());
        }
        Commands::InitOrgUser {
            profile,
            root_vault,
            address,
            directory_url,
            dropbox_url,
            ohttp_url,
            admin_token,
            local_password,
            passphrase,
        } => {
            let parsed = FsmpAddress::parse(&address)?;
            let _fqdn = parsed
                .fqdn()
                .ok_or("init-org-user requires a domain-anchored .fsmp.alt address")?;
            let canonical = parsed.canonical();
            let now = now_s();
            let user_root = Ed25519Keypair::generate();
            let dev_sign = Ed25519Keypair::generate();
            let dev_spk = XWingKeypair::generate()?;
            let dev_id = random_bytes::<16>();
            let grant = DeviceGrant::issue(
                &user_root,
                dev_id,
                dev_sign.public_key(),
                dev_spk.public_key(),
                dropbox_url.clone(),
                now,
                now + 365 * 86_400,
            )?;
            let dir_base = directory_url.trim_end_matches('/');
            let client = fsmp_transport::build_http_client(15)?;
            let reg_resp = client
                .post(format!("{dir_base}/v1/register"))
                .bearer_auth(&admin_token)
                .json(&serde_json::json!({
                    "address": canonical,
                    "user_root_pk": user_root.public_key(),
                    "devices": [grant],
                    "logical_time_s": now
                }))
                .send()
                .await?;
            if !reg_resp.status().is_success() {
                return Err(format!("org registration failed: HTTP {}", reg_resp.status()).into());
            }
            let att_resp = client
                .post(format!("{dir_base}/v1/attest/renew"))
                .bearer_auth(&admin_token)
                .json(&serde_json::json!({
                    "address": canonical,
                    "ttl_s": 259_200u64
                }))
                .send()
                .await?;
            if !att_resp.status().is_success() {
                return Err(
                    format!("org attestation renewal failed: HTTP {}", att_resp.status()).into(),
                );
            }
            let att: MembershipAttestation = att_resp.json().await?;
            let root_json = Zeroizing::new(serde_json::to_vec(&serde_json::json!({
                "address": canonical,
                "user_root_seed_hex": hex::encode(user_root.seed_bytes()),
            }))?);
            write_encrypted_file(
                &root_vault,
                passphrase.as_bytes(),
                Argon2Params::production(),
                &root_json,
            )?;
            let prof = BridgeProfile {
                address: canonical.clone(),
                device_id: dev_id,
                user_root_pk: user_root.public_key(),
                device_sign_seed_hex: hex::encode(dev_sign.seed_bytes()),
                device_spk_sk_hex: hex::encode(&*dev_spk.to_secret_bytes()),
                device_grant: grant,
                membership_attestation: Some(att),
                dropbox_url,
                ohttp_relay_url: ohttp_url,
                directory_url: Some(directory_url),
                domain_policy: Some(DomainPolicy::OrgOnly),
                local_password,
                vault_master_key_hex: hex::encode(random_bytes::<32>()),
                next_otk_id: 1,
            };
            prof.save_encrypted(&profile, passphrase.as_bytes(), Argon2Params::production())?;
            println!("Registered and initialized org-only profile: {canonical}");
            println!("Store offline root vault safely: {}", root_vault.display());
        }
        Commands::ImportCard {
            profile,
            db,
            uri,
            passphrase,
        } => {
            let prof = BridgeProfile::load_encrypted(&profile, passphrase.as_bytes())?;
            let mk = prof.vault_master_key()?;
            let mdb = MailboxDb::open(&db, &mk)?;
            let card = ContactCard::from_uri(&uri)?;
            card.verify(now_s())?;
            if let FsmpAddress::SelfCertifying { key_id, .. } = FsmpAddress::parse(&card.address)? {
                mdb.put_contact_card(&key_id, &card)?;
                println!("Imported verified ContactCard: {}", card.address);
            }
        }
        Commands::Serve {
            profile,
            db,
            smtp_addr,
            imap_addr,
            allow_local,
            strict_dnssec,
            doh_endpoints,
            passphrase,
        } => {
            run_bridge_daemon(ServeArgs {
                profile_path: profile,
                db_path: db,
                passphrase,
                smtp_addr,
                imap_addr,
                allow_local,
                strict_dnssec,
                doh_endpoints,
                pow_m_kib: fsmp_crypto::DEFAULT_POW_M_KIB,
                pow_t_cost: fsmp_crypto::DEFAULT_POW_T_COST,
                pow_bits: fsmp_crypto::DEFAULT_POW_BITS,
            })
            .await?;
        }
        Commands::App {
            data_dir,
            http_addr,
            imap_addr,
            smtp_addr,
            strict_dnssec,
            allow_local,
            shell,
            admin_token,
            passphrase,
            open_browser,
        } => {
            let handle = start_app_daemon(AppDaemonConfig {
                data_dir,
                http_addr,
                imap_addr,
                smtp_addr,
                shell_kind: shell,
                vault_pass: passphrase,
                admin_token,
                strict_dnssec,
                allow_local,
            })
            .await?;
            let url = format!("http://{}/", handle.http_addr);
            tracing::info!(%url, "app UI listening");
            if open_browser {
                let launch = format!("{url}#token={}", handle.admin_token);
                #[cfg(target_os = "macos")]
                let _ = std::process::Command::new("open").arg(&launch).spawn();
                #[cfg(target_os = "windows")]
                let _ = std::process::Command::new("cmd")
                    .args(["/C", "start", "", &launch])
                    .spawn();
                #[cfg(not(any(target_os = "macos", target_os = "windows")))]
                let _ = std::process::Command::new("xdg-open").arg(&launch).spawn();
            }
            std::future::pending::<()>().await;
        }
    }
    Ok(())
}
