//! Argon2id + XChaCha20-Poly1305 encrypted file storage with atomic `0600` writes.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use fsmp_crypto::{
    cbor_encode, derive_password_key, open_xchacha, random_bytes, seal_xchacha, Argon2Params,
    NONCE_SIZE,
};
use serde::{Deserialize, Serialize};

use crate::VaultError;

const VAULT_MAGIC: [u8; 4] = *b"FSV1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedVaultFile {
    pub magic: [u8; 4],
    pub params: Argon2Params,
    pub salt: [u8; 16],
    pub nonce: [u8; NONCE_SIZE],
    pub ciphertext: Vec<u8>,
}

pub fn write_encrypted_file(
    path: &Path,
    passphrase: &[u8],
    params: Argon2Params,
    plaintext: &[u8],
) -> Result<(), VaultError> {
    let salt = random_bytes::<16>();
    let nonce = random_bytes::<NONCE_SIZE>();
    let key = derive_password_key(passphrase, &salt, params)?;
    let aad = vault_aad(&params, &salt);
    let ciphertext = seal_xchacha(&key, &nonce, plaintext, &aad)?;
    let env = EncryptedVaultFile {
        magic: VAULT_MAGIC,
        params,
        salt,
        nonce,
        ciphertext,
    };
    let encoded = cbor_encode(&env)?;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_path = path.with_extension(format!("tmp-{}", hex::encode(random_bytes::<6>())));
    {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        set_owner_only_mode(&tmp_path)?;
        f.write_all(&encoded)?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, path)?;
    set_owner_only_mode(path)?;
    Ok(())
}

pub fn read_encrypted_file(path: &Path, passphrase: &[u8]) -> Result<Vec<u8>, VaultError> {
    let raw = fs::read(path)?;
    let env: EncryptedVaultFile =
        ciborium::from_reader(raw.as_slice()).map_err(|e| VaultError::Encoding(e.to_string()))?;
    if env.magic != VAULT_MAGIC {
        return Err(VaultError::DecryptFailed);
    }
    let key = derive_password_key(passphrase, &env.salt, env.params)?;
    let aad = vault_aad(&env.params, &env.salt);
    open_xchacha(&key, &env.nonce, &env.ciphertext, &aad).map_err(|_| VaultError::DecryptFailed)
}

fn vault_aad(params: &Argon2Params, salt: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + 12 + 16);
    aad.extend_from_slice(&VAULT_MAGIC);
    aad.extend_from_slice(&params.m_cost_kib.to_le_bytes());
    aad.extend_from_slice(&params.t_cost.to_le_bytes());
    aad.extend_from_slice(&params.p_cost.to_le_bytes());
    aad.extend_from_slice(salt);
    aad
}

#[cfg(unix)]
fn set_owner_only_mode(path: &Path) -> Result<(), VaultError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_owner_only_mode(_path: &Path) -> Result<(), VaultError> {
    Ok(())
}
