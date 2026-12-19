use ed25519_dalek::SigningKey;
use fsmp_identity::{
    sign_domain_dns_proof, sign_org_delegation_cert_v2, DomainMailboxRevocation, DomainMode,
    DomainRootClaim, FsmpAddress, FsmpDomain,
};
use fsmp_recovery::{split_secret, VerifiableShare};
use fsmp_wire::{derive_org_escrow_xwing, derive_org_model_b_policy};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgRootVault {
    domain: String,
    relay_url: String,
    default_policy_tag: String,
    org_root_seed_hex: String,
    domain_pk_hex: String,
    shamir_3_of_5_shares: Vec<VerifiableShare>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    escrow_shamir_3_of_5_shares: Vec<VerifiableShare>,
    domain_claim: DomainRootClaim,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IssuedMailboxBundle {
    address: String,
    bridge_email: String,
    policy_tag: String,
    ed25519_pk_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mailbox_seed_hex: Option<String>,
    org_root_pk_hex: String,
    org_cert_sig_hex: String,
    fsmp_org_cert: String,
}

fn derive_key(domain_sep: &[u8], seed: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(domain_sep);
    h.update(seed);
    *h.finalize().as_bytes()
}

fn parse_hex32(raw: &str, name: &str) -> Result<[u8; 32], String> {
    let bytes = hex::decode(raw.trim()).map_err(|e| format!("invalid {name}: {e}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{name} must be 32 bytes (64 hex chars)"))
}

fn write_secret_json<T: Serialize>(path: &PathBuf, value: &T) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, bytes).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn get_arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn print_usage() {
    eprintln!(
        "FSMP Organizational Domain Authority Tool (v0.9.2)\n\
         Usage:\n  \
           fsmp-org init --org <fqdn> --relay <url> --vault <path.json> [--pow-bits 16] [--policy model-a|model-b] [--origin-relay-pk <64hex>]\n  \
           fsmp-org verify-dns --vault <path.json>\n  \
           fsmp-org issue --vault <path.json> --handle <handle> [--policy model-a] [--max-epoch 1] [--valid-days 365] [--mailbox-pubkey-hex <64hex>] [--out <mailbox.json>]\n  \
           fsmp-org revoke --vault <path.json> --handle <handle> --min-epoch <n> [--revoked-pubkey-hex <64hex>]"
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        std::process::exit(1);
    }

    match args[1].as_str() {
        "init" => cmd_init(&args[2..]).await?,
        "verify-dns" => cmd_verify_dns(&args[2..]).await?,
        "issue" => cmd_issue(&args[2..])?,
        "revoke" => cmd_revoke(&args[2..]).await?,
        _ => {
            print_usage();
            std::process::exit(1);
        }
    }
    Ok(())
}

async fn cmd_init(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let raw_dom = get_arg(args, "--org")
        .or_else(|| get_arg(args, "--domain"))
        .ok_or("missing --org / --domain")?
        .trim()
        .trim_end_matches(".fsmp")
        .to_lowercase();
    let relay = get_arg(args, "--relay")
        .ok_or("missing --relay")?
        .trim()
        .trim_end_matches('/')
        .to_string();
    let vault_path = PathBuf::from(get_arg(args, "--vault").ok_or("missing --vault")?);
    let pow_bits: u32 = get_arg(args, "--pow-bits")
        .and_then(|s| s.parse().ok())
        .unwrap_or(16);
    let raw_policy = get_arg(args, "--policy").unwrap_or_else(|| "model-a".to_string());

    let (seed, shares) = if vault_path.exists() {
        let raw = std::fs::read(&vault_path)?;
        let existing: OrgRootVault = serde_json::from_slice(&raw)?;
        (
            parse_hex32(&existing.org_root_seed_hex, "orgRootSeedHex")?,
            existing.shamir_3_of_5_shares,
        )
    } else {
        let mut s = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut s);
        let sh = split_secret(&s, 3, 5).map_err(|e| format!("shamir split failed: {e}"))?;
        (s, sh)
    };

    let (default_policy, escrow_shares) = if raw_policy == "model-b" {
        let (escrow_seed, _) = derive_org_escrow_xwing(&seed)?;
        let pol = derive_org_model_b_policy(&seed, 3, 5)?.to_policy_tag();
        let esh =
            split_secret(&escrow_seed, 3, 5).map_err(|e| format!("escrow shamir failed: {e}"))?;
        (pol, esh)
    } else {
        (raw_policy, Vec::new())
    };

    let root_sk = SigningKey::from_bytes(&derive_key(b"FSMP-ORG-ROOT-SK-v1", &seed));
    let domain_pk_bytes = root_sk.verifying_key().to_bytes();
    let parsed_dom = FsmpDomain::parse(&raw_dom)?;
    if !parsed_dom.is_dns_anchored() {
        return Err(
            "organizational domains (mode=org) MUST use an official DNS domain FQDN (e.g. company.it or acme.example)".into(),
        );
    }
    let domain = parsed_dom.as_str();
    let dns_sig_hex = sign_domain_dns_proof(&root_sk, &domain, DomainMode::Org)?;
    let dns_txt_host = format!("_fsmp.{domain}");
    let dns_txt_value = format!(
        "v=fsmp1; domain={domain}; mode=org; pk={}; sig={dns_sig_hex}",
        hex::encode(domain_pk_bytes)
    );

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()?;
    let origin_relay_pk = if let Some(pk) = get_arg(args, "--origin-relay-pk") {
        pk.trim().to_ascii_lowercase()
    } else {
        hex::encode(domain_pk_bytes)
    };

    let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
    let domain_claim = DomainRootClaim::mine_and_sign(
        &domain,
        &root_sk,
        DomainMode::Org,
        &default_policy,
        &origin_relay_pk,
        1,
        now_ms,
        pow_bits,
    )?;

    let resp = client
        .post(format!("{relay}/api/v1/cds/domain-claim"))
        .json(&domain_claim)
        .send()
        .await?;
    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("relay rejected domain-claim ({status}): {body_text}").into());
    }

    let dns_verify_resp = client
        .post(format!("{relay}/api/v1/cds/domain-verify-dns"))
        .json(&serde_json::json!({ "domain": domain }))
        .send()
        .await;
    let dns_verified = dns_verify_resp
        .as_ref()
        .map(|r| r.status().is_success())
        .unwrap_or(false);

    let vault = OrgRootVault {
        domain: domain.clone(),
        relay_url: relay.clone(),
        default_policy_tag: default_policy,
        org_root_seed_hex: hex::encode(seed),
        domain_pk_hex: domain_claim.domain_pk_hex.clone(),
        shamir_3_of_5_shares: shares,
        escrow_shamir_3_of_5_shares: escrow_shares,
        domain_claim,
    };
    write_secret_json(&vault_path, &vault)?;

    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "status": if dns_verified { "active" } else { "pending-dns" },
            "anchorTier": if dns_verified { "dns-verified" } else { "pending-dns" },
            "domain": domain,
            "domainPkHex": vault.domain_pk_hex,
            "relayUrl": relay,
            "vaultPath": vault_path.display().to_string(),
            "dnsTxtHost": dns_txt_host,
            "dnsTxtValue": dns_txt_value,
        }))?
    );
    Ok(())
}

async fn cmd_verify_dns(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let vault_path = PathBuf::from(get_arg(args, "--vault").ok_or("missing --vault")?);
    let raw = std::fs::read(&vault_path)?;
    let vault: OrgRootVault = serde_json::from_slice(&raw)?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()?;
    let resp = client
        .post(format!(
            "{}/api/v1/cds/domain-verify-dns",
            vault.relay_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({ "domain": vault.domain }))
        .send()
        .await?;
    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("DNS TXT verification failed ({status}): {body_text}").into());
    }
    println!("{body_text}");
    Ok(())
}

fn cmd_issue(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let vault_path = PathBuf::from(get_arg(args, "--vault").ok_or("missing --vault")?);
    let handle = get_arg(args, "--handle")
        .ok_or("missing --handle")?
        .trim()
        .to_lowercase();
    let raw = std::fs::read(&vault_path)?;
    let vault: OrgRootVault = serde_json::from_slice(&raw)?;

    let policy_tag = get_arg(args, "--policy").unwrap_or_else(|| vault.default_policy_tag.clone());
    let max_epoch: u64 = get_arg(args, "--max-epoch")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1);
    let valid_days: u64 = get_arg(args, "--valid-days")
        .and_then(|s| s.parse().ok())
        .unwrap_or(365);
    let expires_at_ms = if valid_days == 0 {
        0
    } else {
        chrono::Utc::now().timestamp_millis().max(0) as u64 + valid_days * 86_400_000
    };
    let seed = parse_hex32(&vault.org_root_seed_hex, "orgRootSeedHex")?;
    let root_sk = SigningKey::from_bytes(&derive_key(b"FSMP-ORG-ROOT-SK-v1", &seed));

    let address = FsmpAddress::parse(&format!("{handle}@{}.fsmp", vault.domain))?;
    let (mailbox_seed_hex, ed25519_pk_hex) = match get_arg(args, "--mailbox-pubkey-hex") {
        Some(pk_hex) => {
            let pk_bytes = parse_hex32(&pk_hex, "mailbox-pubkey-hex")?;
            (None, hex::encode(pk_bytes))
        }
        None => {
            let mut m_seed = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut m_seed);
            let m_sk = SigningKey::from_bytes(&derive_key(b"FSMP-MASTER-SK-v1", &m_seed));
            (
                Some(hex::encode(m_seed)),
                hex::encode(m_sk.verifying_key().to_bytes()),
            )
        }
    };

    let (org_root_pk_hex, org_cert_sig_hex) = sign_org_delegation_cert_v2(
        &root_sk,
        &address,
        &ed25519_pk_hex,
        &policy_tag,
        max_epoch,
        expires_at_ms,
    )?;
    let fsmp_org_cert = format!("{org_root_pk_hex}:{org_cert_sig_hex}");

    let bundle = IssuedMailboxBundle {
        address: address.canonical(),
        bridge_email: address.to_bridge_email(),
        policy_tag,
        ed25519_pk_hex: ed25519_pk_hex.clone(),
        mailbox_seed_hex,
        org_root_pk_hex: org_root_pk_hex.clone(),
        org_cert_sig_hex: org_cert_sig_hex.clone(),
        fsmp_org_cert: fsmp_org_cert.clone(),
    };

    if let Some(out_str) = get_arg(args, "--out") {
        let out_path = PathBuf::from(out_str);
        write_secret_json(&out_path, &bundle)?;
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "status": "issued",
                "address": bundle.address,
                "bridgeEmail": bundle.bridge_email,
                "ed25519PkHex": bundle.ed25519_pk_hex,
                "orgRootPkHex": bundle.org_root_pk_hex,
                "outPath": out_path.display().to_string(),
            }))?
        );
    } else {
        println!("{}", serde_json::to_string_pretty(&bundle)?);
    }
    Ok(())
}

async fn cmd_revoke(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let vault_path = PathBuf::from(get_arg(args, "--vault").ok_or("missing --vault")?);
    let handle = get_arg(args, "--handle")
        .ok_or("missing --handle")?
        .trim()
        .to_lowercase();
    let min_epoch: u64 = get_arg(args, "--min-epoch")
        .ok_or("missing --min-epoch")?
        .parse()?;
    let revoked_pk = get_arg(args, "--revoked-pubkey-hex");

    let raw = std::fs::read(&vault_path)?;
    let vault: OrgRootVault = serde_json::from_slice(&raw)?;
    let seed = parse_hex32(&vault.org_root_seed_hex, "orgRootSeedHex")?;
    let root_sk = SigningKey::from_bytes(&derive_key(b"FSMP-ORG-ROOT-SK-v1", &seed));
    let addr = FsmpAddress::parse(&format!("{handle}@{}.fsmp", vault.domain))?;
    let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
    let rev =
        DomainMailboxRevocation::sign(&root_sk, &addr, min_epoch, revoked_pk.as_deref(), now_ms)?;

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()?;
    let resp = client
        .post(format!("{}/api/v1/cds/org-revoke", vault.relay_url))
        .json(&rev)
        .send()
        .await?;
    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("relay rejected org-revoke ({status}): {body_text}").into());
    }
    println!("{body_text}");
    Ok(())
}
