//! Offline air-gapped domain custody and Feldman VSS operations.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use fsmp_crypto::{
    reconstruct_secret_32, split_secret_32, verify_share, Argon2Params, Ed25519Keypair,
    GuardianShare, VssCommitment, XWingKeypair,
};
use fsmp_identity::{
    ComplianceMode, DnsTxtAnchor, DomainPolicy, DomainRootRotation, MembershipAttestation,
};
use fsmp_vault::{read_encrypted_file, write_encrypted_file};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Serialize, Deserialize)]
pub struct DomainVault {
    pub fqdn: String,
    pub domain_seed_hex: String,
    pub archive_sk_hex: Option<String>,
    pub compliance: ComplianceMode,
    pub policy: DomainPolicy,
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
pub fn init_domain_vault(
    out_path: &Path,
    passphrase: &[u8],
    params: Argon2Params,
    fqdn: &str,
    dir_url: &str,
    policy: DomainPolicy,
    compliance: ComplianceMode,
    witnesses_hex: &[String],
    quorum: u8,
) -> Result<String, Box<dyn std::error::Error>> {
    let domain_kp = Ed25519Keypair::generate();
    let (archive_sk_hex, archive_pk) = if compliance == ComplianceMode::ArchiveRequired {
        let akp = XWingKeypair::generate()?;
        (
            Some(hex::encode(&*akp.to_secret_bytes())),
            Some(akp.public_key()),
        )
    } else {
        (None, None)
    };
    let mut witnesses = Vec::new();
    for wh in witnesses_hex {
        witnesses.push(fsmp_crypto::Ed25519PublicKey::from_hex(wh)?);
    }

    let vault = DomainVault {
        fqdn: fqdn.to_ascii_lowercase(),
        domain_seed_hex: hex::encode(domain_kp.seed_bytes()),
        archive_sk_hex,
        compliance,
        policy,
    };
    let plain = Zeroizing::new(serde_json::to_vec(&vault)?);
    write_encrypted_file(out_path, passphrase, params, &plain)?;

    let anchor = DnsTxtAnchor {
        domain_root_pk: domain_kp.public_key(),
        directory_url: dir_url.to_string(),
        policy,
        compliance,
        archive_pk,
        witnesses,
        witness_quorum: quorum,
    };
    Ok(anchor.to_txt_record())
}

/// Splits `K_domain` into `n` SEPARATELY encrypted guardian share files.
/// Never writes a combined plaintext file containing all shares.
pub fn split_domain_vss(
    vault_path: &Path,
    vault_pass: &[u8],
    out_dir: &Path,
    guardian_passphrases: &[Vec<u8>],
    threshold: u8,
    params: Argon2Params,
) -> Result<VssCommitment, Box<dyn std::error::Error>> {
    let raw = Zeroizing::new(read_encrypted_file(vault_path, vault_pass)?);
    let vault: DomainVault = serde_json::from_slice(&raw)?;
    let seed_vec = Zeroizing::new(hex::decode(vault.domain_seed_hex.trim())?);
    let seed: [u8; 32] = seed_vec
        .as_slice()
        .try_into()
        .map_err(|_| "domain seed must be 32 bytes")?;

    let total = guardian_passphrases.len() as u8;
    let (shares, commitment) = split_secret_32(&seed, threshold, total)?;
    std::fs::create_dir_all(out_dir)?;

    let commit_path = out_dir.join("vss-commitment.json");
    std::fs::write(&commit_path, serde_json::to_vec_pretty(&commitment)?)?;

    for (share, gpass) in shares.iter().zip(guardian_passphrases.iter()) {
        let share_bytes = Zeroizing::new(serde_json::to_vec(share)?);
        let share_path = out_dir.join(format!("guardian-{}.fsmp-share", share.index));
        write_encrypted_file(&share_path, gpass, params, &share_bytes)?;
    }
    Ok(commitment)
}

pub fn reconstruct_domain_seed(
    commitment_path: &Path,
    share_files: &[(std::path::PathBuf, Vec<u8>)],
) -> Result<Zeroizing<[u8; 32]>, Box<dyn std::error::Error>> {
    let commitment: VssCommitment = serde_json::from_slice(&std::fs::read(commitment_path)?)?;
    let mut shares = Vec::with_capacity(share_files.len());
    for (path, pass) in share_files {
        let plain = Zeroizing::new(read_encrypted_file(path, pass)?);
        let share: GuardianShare = serde_json::from_slice(&plain)?;
        verify_share(&share, &commitment)?;
        shares.push(share);
    }
    Ok(reconstruct_secret_32(&shares, &commitment)?)
}

pub fn rotate_domain_key(
    vault_path: &Path,
    passphrase: &[u8],
    params: Argon2Params,
    seq: u64,
    reason: &str,
) -> Result<DomainRootRotation, Box<dyn std::error::Error>> {
    let raw = Zeroizing::new(read_encrypted_file(vault_path, passphrase)?);
    let mut vault: DomainVault = serde_json::from_slice(&raw)?;
    let old_seed: [u8; 32] = Zeroizing::new(hex::decode(vault.domain_seed_hex.trim())?)
        .as_slice()
        .try_into()
        .map_err(|_| "domain seed must be 32 bytes")?;
    let old_kp = Ed25519Keypair::from_seed(old_seed);
    let new_kp = Ed25519Keypair::generate();
    let rotation = DomainRootRotation::sign(
        vault.fqdn.clone(),
        &old_kp,
        &new_kp,
        seq,
        now_s(),
        reason.to_string(),
    )?;
    vault.domain_seed_hex = hex::encode(new_kp.seed_bytes());
    let updated = Zeroizing::new(serde_json::to_vec(&vault)?);
    write_encrypted_file(vault_path, passphrase, params, &updated)?;
    Ok(rotation)
}

pub fn sign_member_attestation(
    vault_path: &Path,
    passphrase: &[u8],
    address: &str,
    user_root_pk_hex: &str,
    ttl_hours: u64,
    serial: u64,
) -> Result<MembershipAttestation, Box<dyn std::error::Error>> {
    let raw = Zeroizing::new(read_encrypted_file(vault_path, passphrase)?);
    let vault: DomainVault = serde_json::from_slice(&raw)?;
    let seed: [u8; 32] = Zeroizing::new(hex::decode(vault.domain_seed_hex.trim())?)
        .as_slice()
        .try_into()
        .map_err(|_| "domain seed must be 32 bytes")?;
    let domain_kp = Ed25519Keypair::from_seed(seed);
    let user_pk = fsmp_crypto::Ed25519PublicKey::from_hex(user_root_pk_hex)?;
    let issued = now_s();
    let ttl_s = ttl_hours.saturating_mul(3600);
    Ok(MembershipAttestation::issue(
        &domain_kp,
        vault.fqdn,
        address.to_ascii_lowercase(),
        user_pk,
        issued,
        issued + ttl_s,
        serial,
    )?)
}

/// Generates a fresh Ed25519 witness keypair and writes `FSMP_WITNESS_SEED_HEX`
/// to `out_env` with mode `0600` (refusing to overwrite an existing file).
pub fn gen_witness_env(out_env: &Path) -> Result<String, Box<dyn std::error::Error>> {
    use std::io::Write;
    if out_env.exists() {
        return Err(format!(
            "refusing to overwrite existing witness env file: {}",
            out_env.display()
        )
        .into());
    }
    if let Some(parent) = out_env.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let kp = Ed25519Keypair::generate();
    let content = Zeroizing::new(format!(
        "FSMP_WITNESS_SEED_HEX={}\n",
        hex::encode(kp.seed_bytes())
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(out_env)?;
    file.write_all(content.as_bytes())?;
    file.sync_all()?;
    Ok(kp.public_key().to_hex())
}
