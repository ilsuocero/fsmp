//! Encrypted local bridge profile persisted via `fsmp-vault` (Argon2id + XChaCha20-Poly1305).

use std::path::Path;

use fsmp_crypto::{Argon2Params, Ed25519Keypair, Ed25519PublicKey, XWingKeypair};
use fsmp_envelope::DeviceKeyState;
use fsmp_identity::{DeviceGrant, DomainPolicy, MembershipAttestation};
use fsmp_vault::{read_encrypted_file, write_encrypted_file, VaultError};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeProfile {
    pub address: String,
    pub device_id: [u8; 16],
    pub user_root_pk: Ed25519PublicKey,
    pub device_sign_seed_hex: String,
    pub device_spk_sk_hex: String,
    pub device_grant: DeviceGrant,
    pub membership_attestation: Option<MembershipAttestation>,
    pub dropbox_url: String,
    pub ohttp_relay_url: String,
    pub directory_url: Option<String>,
    pub domain_policy: Option<DomainPolicy>,
    pub local_password: String,
    pub vault_master_key_hex: String,
    pub next_otk_id: u64,
}

impl BridgeProfile {
    pub fn device_state(&self) -> Result<DeviceKeyState, Box<dyn std::error::Error>> {
        let sign_bytes = Zeroizing::new(hex::decode(self.device_sign_seed_hex.trim())?);
        let sign_seed: [u8; 32] = sign_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "device_sign_seed_hex must be 32 bytes")?;
        let spk_bytes = Zeroizing::new(hex::decode(self.device_spk_sk_hex.trim())?);
        let spk = XWingKeypair::from_secret_bytes(&spk_bytes)?;
        Ok(DeviceKeyState::from_parts(
            self.device_id,
            Ed25519Keypair::from_seed(sign_seed),
            spk,
        ))
    }

    pub fn vault_master_key(&self) -> Result<Zeroizing<[u8; 32]>, Box<dyn std::error::Error>> {
        let raw = Zeroizing::new(hex::decode(self.vault_master_key_hex.trim())?);
        let arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| "vault_master_key_hex must be 32 bytes")?;
        Ok(Zeroizing::new(arr))
    }

    pub fn save_encrypted(
        &self,
        path: &Path,
        passphrase: &[u8],
        params: Argon2Params,
    ) -> Result<(), VaultError> {
        let plain = Zeroizing::new(
            serde_json::to_vec(self).map_err(|e| VaultError::Encoding(e.to_string()))?,
        );
        write_encrypted_file(path, passphrase, params, &plain)
    }

    pub fn load_encrypted(path: &Path, passphrase: &[u8]) -> Result<Self, VaultError> {
        let plain = Zeroizing::new(read_encrypted_file(path, passphrase)?);
        serde_json::from_slice(&plain).map_err(|e| VaultError::Encoding(e.to_string()))
    }
}
