use std::path::PathBuf;

use clap::{Parser, Subcommand};
use fsmp_admin::commands;
use fsmp_crypto::Argon2Params;
use fsmp_identity::{ComplianceMode, DomainPolicy};

#[derive(Parser)]
#[command(
    name = "fsmp-admin",
    about = "Offline air-gapped FSMP v1.0 domain custody CLI"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    InitDomain {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        fqdn: String,
        #[arg(long)]
        dir_url: String,
        #[arg(long, default_value = "org_only")]
        policy: String,
        #[arg(long, default_value = "model_a")]
        compliance: String,
        #[arg(long)]
        witness: Vec<String>,
        #[arg(long, default_value_t = 1)]
        quorum: u8,
        #[arg(long, env = "FSMP_VAULT_PASS")]
        passphrase: String,
    },
    SplitVss {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long)]
        threshold: u8,
        #[arg(long = "guardian-pass")]
        guardian_passes: Vec<String>,
        #[arg(long, env = "FSMP_VAULT_PASS")]
        passphrase: String,
    },
    SignMember {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        address: String,
        #[arg(long)]
        user_pk: String,
        #[arg(long, default_value_t = 24)]
        ttl_hours: u64,
        #[arg(long, default_value_t = 1)]
        serial: u64,
        #[arg(long, env = "FSMP_VAULT_PASS")]
        passphrase: String,
    },
    GenWitness {
        #[arg(long)]
        out_env: PathBuf,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let params = Argon2Params::production();
    match cli.cmd {
        Commands::InitDomain {
            vault,
            fqdn,
            dir_url,
            policy,
            compliance,
            witness,
            quorum,
            passphrase,
        } => {
            let pol = if policy == "open_provider" {
                DomainPolicy::OpenProvider
            } else {
                DomainPolicy::OrgOnly
            };
            let comp = if compliance == "archive_required" {
                ComplianceMode::ArchiveRequired
            } else {
                ComplianceMode::ModelA
            };
            let txt = commands::init_domain_vault(
                &vault,
                passphrase.as_bytes(),
                params,
                &fqdn,
                &dir_url,
                pol,
                comp,
                &witness,
                quorum,
            )?;
            println!("Encrypted vault written to {}", vault.display());
            println!("Publish DNSSEC TXT at _fsmp.{fqdn}:");
            println!("{txt}");
        }
        Commands::SplitVss {
            vault,
            out_dir,
            threshold,
            guardian_passes,
            passphrase,
        } => {
            let gpasses: Vec<Vec<u8>> = guardian_passes
                .into_iter()
                .map(String::into_bytes)
                .collect();
            commands::split_domain_vss(
                &vault,
                passphrase.as_bytes(),
                &out_dir,
                &gpasses,
                threshold,
                params,
            )?;
            println!(
                "Encrypted individual Feldman VSS shares written under {}",
                out_dir.display()
            );
        }
        Commands::SignMember {
            vault,
            address,
            user_pk,
            ttl_hours,
            serial,
            passphrase,
        } => {
            let att = commands::sign_member_attestation(
                &vault,
                passphrase.as_bytes(),
                &address,
                &user_pk,
                ttl_hours,
                serial,
            )?;
            println!("{}", serde_json::to_string_pretty(&att)?);
        }
        Commands::GenWitness { out_env } => {
            let pk = commands::gen_witness_env(&out_env)?;
            println!("witness_pk={pk}");
        }
    }
    Ok(())
}
