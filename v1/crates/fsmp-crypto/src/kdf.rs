//! Domain-separated BLAKE3 KDF, canonical CBOR serialization, and Argon2id.

use argon2::{Algorithm, Argon2, Params, Version};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::CryptoError;

/// Production Argon2id floor: 64 MiB memory, 3 iterations, 1 lane.
pub const PRODUCTION_ARGON2_M_KIB: u32 = 65_536;
pub const PRODUCTION_ARGON2_T_COST: u32 = 3;
pub const PRODUCTION_ARGON2_P_COST: u32 = 1;

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Argon2Params {
    pub fn production() -> Self {
        Self {
            m_cost_kib: PRODUCTION_ARGON2_M_KIB,
            t_cost: PRODUCTION_ARGON2_T_COST,
            p_cost: PRODUCTION_ARGON2_P_COST,
        }
    }

    pub fn validate_production(&self) -> Result<(), CryptoError> {
        if self.m_cost_kib < PRODUCTION_ARGON2_M_KIB
            || self.t_cost < PRODUCTION_ARGON2_T_COST
            || self.p_cost < PRODUCTION_ARGON2_P_COST
        {
            return Err(CryptoError::Kdf(
                "argon2id parameters below production floor".to_string(),
            ));
        }
        Ok(())
    }

    #[cfg(any(test, feature = "test-kdf"))]
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 1024,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

pub fn derive_key(context: &str, material: &[u8]) -> [u8; 32] {
    blake3::derive_key(context, material)
}

pub fn derive_keyed_mac(key: &[u8; 32], context: &[u8], data: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(&(context.len() as u32).to_le_bytes());
    hasher.update(context);
    hasher.update(&(data.len() as u64).to_le_bytes());
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

pub fn derive_password_key(
    passphrase: &[u8],
    salt: &[u8; 16],
    params: Argon2Params,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if params.m_cost_kib < 1024 || params.t_cost == 0 || params.p_cost == 0 {
        return Err(CryptoError::Kdf("invalid argon2id parameters".to_string()));
    }
    let a2_params = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(32))
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, a2_params);
    let mut out = Zeroizing::new([0u8; 32]);
    a2.hash_password_into(passphrase, salt, &mut *out)
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(out)
}

/// Encodes a value into deterministic CBOR bytes using `ciborium`.
pub fn cbor_encode<T: Serialize>(value: &T) -> Result<Vec<u8>, CryptoError> {
    let mut buf = Vec::new();
    ciborium::into_writer(value, &mut buf).map_err(|e| CryptoError::Encoding(e.to_string()))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kdf_domain_separation() {
        let a = derive_key("FSMP-V1-TEST-A", b"seed");
        let b = derive_key("FSMP-V1-TEST-B", b"seed");
        assert_ne!(a, b);
    }

    #[test]
    fn argon2_validates_floor() {
        assert!(Argon2Params::production().validate_production().is_ok());
        assert!(Argon2Params::fast_for_tests()
            .validate_production()
            .is_err());
    }
}
