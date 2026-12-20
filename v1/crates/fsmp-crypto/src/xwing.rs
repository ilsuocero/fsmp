//! IETF CFRG X-Wing hybrid KEM (`ML-KEM-768` + `X25519`).

use fips203::{
    ml_kem_768,
    traits::{Decaps, Encaps, KeyGen, SerDes},
};
use sha3::{Digest, Sha3_256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as XPublicKey, StaticSecret as XStaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{derive_key, random_bytes, CryptoError};

/// Exact IETF `draft-connolly-cfrg-xwing-kem` 6-byte domain label (`\.//^\`).
pub const XWING_LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

pub const XWING_MLKEM_PK_SIZE: usize = 1184;
pub const XWING_MLKEM_DK_SIZE: usize = 2400;
pub const XWING_MLKEM_CT_SIZE: usize = 1088;
pub const XWING_PK_SIZE: usize = XWING_MLKEM_PK_SIZE + 32; // 1216
pub const XWING_CT_SIZE: usize = XWING_MLKEM_CT_SIZE + 32; // 1120
pub const XWING_SK_SIZE: usize = XWING_MLKEM_DK_SIZE + 32; // 2432

/// Derives the opaque routing `mailbox_id` from a device's X-Wing public key.
pub fn derive_mailbox_id(device_xwing_pk: &XWingPublicKey) -> [u8; 32] {
    derive_key("FSMP-V1-MAILBOX-ID", &device_xwing_pk.to_bytes())
}

#[derive(Clone, PartialEq, Eq)]
pub struct XWingPublicKey {
    pub mlkem_pk: [u8; XWING_MLKEM_PK_SIZE],
    pub x25519_pk: [u8; 32],
}

impl std::fmt::Debug for XWingPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "XWingPk({})", hex::encode(&self.x25519_pk[..6]))
    }
}

pub type XWingEncapsWithEphem = (XWingCiphertext, Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>);

impl XWingPublicKey {
    pub fn to_bytes(&self) -> [u8; XWING_PK_SIZE] {
        let mut out = [0u8; XWING_PK_SIZE];
        out[..XWING_MLKEM_PK_SIZE].copy_from_slice(&self.mlkem_pk);
        out[XWING_MLKEM_PK_SIZE..].copy_from_slice(&self.x25519_pk);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != XWING_PK_SIZE {
            return Err(CryptoError::InvalidLength {
                field: "xwing_pk",
                expected: XWING_PK_SIZE,
                got: bytes.len(),
            });
        }
        let mut mlkem_pk = [0u8; XWING_MLKEM_PK_SIZE];
        let mut x25519_pk = [0u8; 32];
        mlkem_pk.copy_from_slice(&bytes[..XWING_MLKEM_PK_SIZE]);
        x25519_pk.copy_from_slice(&bytes[XWING_MLKEM_PK_SIZE..]);
        Ok(Self {
            mlkem_pk,
            x25519_pk,
        })
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, CryptoError> {
        let raw = hex::decode(s.trim()).map_err(|e| CryptoError::Encoding(e.to_string()))?;
        Self::from_bytes(&raw)
    }

    pub fn encapsulate(&self) -> Result<(XWingCiphertext, Zeroizing<[u8; 32]>), CryptoError> {
        let (ct, ss, _ephem) = self.encapsulate_with_ephem()?;
        Ok((ct, ss))
    }

    /// Encapsulates and also returns the zeroizing ephemeral X25519 secret key
    /// so the sender can derive the masked key selector for `FSM1`.
    pub fn encapsulate_with_ephem(&self) -> Result<XWingEncapsWithEphem, CryptoError> {
        let ek = ml_kem_768::EncapsKey::try_from_bytes(self.mlkem_pk)
            .map_err(|e| CryptoError::Kem(format!("invalid ml-kem ek: {e:?}")))?;
        let (ss_m, ct_m) = ek
            .try_encaps()
            .map_err(|e| CryptoError::Kem(format!("ml-kem encaps failed: {e:?}")))?;

        let ephem_sk = Zeroizing::new(random_bytes::<32>());
        let x_sec = XStaticSecret::from(*ephem_sk);
        let ephem_pk = XPublicKey::from(&x_sec).to_bytes();
        let recipient_x = XPublicKey::from(self.x25519_pk);
        let ss_x = Zeroizing::new(x_sec.diffie_hellman(&recipient_x).to_bytes());
        reject_all_zero_x25519(&ss_x)?;

        let ss = combine_xwing_ss(&ss_m.into_bytes(), &ss_x, &ephem_pk, &self.x25519_pk);
        let ct = XWingCiphertext {
            mlkem_ct: ct_m.into_bytes(),
            ephem_x25519_pk: ephem_pk,
        };
        Ok((ct, ss, ephem_sk))
    }
}

impl serde::Serialize for XWingPublicKey {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.to_bytes())
        }
    }
}

impl<'de> serde::Deserialize<'de> for XWingPublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_hex(&s).map_err(serde::de::Error::custom)
        } else {
            let b: Vec<u8> = serde::Deserialize::deserialize(deserializer)?;
            Self::from_bytes(&b).map_err(serde::de::Error::custom)
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct XWingCiphertext {
    pub mlkem_ct: [u8; XWING_MLKEM_CT_SIZE],
    pub ephem_x25519_pk: [u8; 32],
}

impl XWingCiphertext {
    pub fn to_bytes(&self) -> [u8; XWING_CT_SIZE] {
        let mut out = [0u8; XWING_CT_SIZE];
        out[..XWING_MLKEM_CT_SIZE].copy_from_slice(&self.mlkem_ct);
        out[XWING_MLKEM_CT_SIZE..].copy_from_slice(&self.ephem_x25519_pk);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != XWING_CT_SIZE {
            return Err(CryptoError::InvalidLength {
                field: "xwing_ct",
                expected: XWING_CT_SIZE,
                got: bytes.len(),
            });
        }
        let mut mlkem_ct = [0u8; XWING_MLKEM_CT_SIZE];
        let mut ephem_x25519_pk = [0u8; 32];
        mlkem_ct.copy_from_slice(&bytes[..XWING_MLKEM_CT_SIZE]);
        ephem_x25519_pk.copy_from_slice(&bytes[XWING_MLKEM_CT_SIZE..]);
        Ok(Self {
            mlkem_ct,
            ephem_x25519_pk,
        })
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct XWingKeypair {
    mlkem_dk: Vec<u8>,
    mlkem_pk: [u8; XWING_MLKEM_PK_SIZE],
    x25519_sk: [u8; 32],
    x25519_pk: [u8; 32],
}

impl XWingKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let (ek, dk) = ml_kem_768::KG::try_keygen()
            .map_err(|e| CryptoError::Kem(format!("ml-kem keygen failed: {e:?}")))?;
        let x25519_sk = random_bytes::<32>();
        let x_sec = XStaticSecret::from(x25519_sk);
        let x25519_pk = XPublicKey::from(&x_sec).to_bytes();
        Ok(Self {
            mlkem_dk: dk.into_bytes().to_vec(),
            mlkem_pk: ek.into_bytes(),
            x25519_sk,
            x25519_pk,
        })
    }

    pub fn to_secret_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(XWING_SK_SIZE));
        out.extend_from_slice(&self.mlkem_dk);
        out.extend_from_slice(&self.x25519_sk);
        out
    }

    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != XWING_SK_SIZE {
            return Err(CryptoError::InvalidLength {
                field: "xwing_sk",
                expected: XWING_SK_SIZE,
                got: bytes.len(),
            });
        }
        let dk_arr: [u8; XWING_MLKEM_DK_SIZE] = bytes[..XWING_MLKEM_DK_SIZE]
            .try_into()
            .map_err(|_| CryptoError::Kem("invalid ml-kem dk slice".to_string()))?;
        let _dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|e| CryptoError::Kem(format!("invalid ml-kem dk: {e:?}")))?;
        // Per FIPS 203 (K=3), dk = dk_PKE(1152) || ek(1184) || H(ek)(32) || z(32).
        let mut mlkem_pk = [0u8; XWING_MLKEM_PK_SIZE];
        mlkem_pk.copy_from_slice(&dk_arr[1152..1152 + XWING_MLKEM_PK_SIZE]);
        let mut x25519_sk = [0u8; 32];
        x25519_sk.copy_from_slice(&bytes[XWING_MLKEM_DK_SIZE..]);
        let x_sec = XStaticSecret::from(x25519_sk);
        let x25519_pk = XPublicKey::from(&x_sec).to_bytes();
        Ok(Self {
            mlkem_dk: dk_arr.to_vec(),
            mlkem_pk,
            x25519_sk,
            x25519_pk,
        })
    }

    pub fn public_key(&self) -> XWingPublicKey {
        XWingPublicKey {
            mlkem_pk: self.mlkem_pk,
            x25519_pk: self.x25519_pk,
        }
    }

    pub fn x25519_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.x25519_sk)
    }

    pub fn dh_x25519(&self, peer_x25519_pk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let sk = XStaticSecret::from(self.x25519_sk);
        let pk = XPublicKey::from(*peer_x25519_pk);
        let ss = Zeroizing::new(sk.diffie_hellman(&pk).to_bytes());
        reject_all_zero_x25519(&ss)?;
        Ok(ss)
    }

    pub fn decapsulate(&self, ct: &XWingCiphertext) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let dk_arr: [u8; XWING_MLKEM_DK_SIZE] = self
            .mlkem_dk
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::Kem("invalid ml-kem dk length".to_string()))?;
        let dk = ml_kem_768::DecapsKey::try_from_bytes(dk_arr)
            .map_err(|e| CryptoError::Kem(format!("dk parse failed: {e:?}")))?;
        let ml_ct = ml_kem_768::CipherText::try_from_bytes(ct.mlkem_ct)
            .map_err(|e| CryptoError::Kem(format!("ct parse failed: {e:?}")))?;
        let ss_m = dk
            .try_decaps(&ml_ct)
            .map_err(|e| CryptoError::Kem(format!("ml-kem decaps failed: {e:?}")))?;
        let ss_x = self.dh_x25519(&ct.ephem_x25519_pk)?;
        Ok(combine_xwing_ss(
            &ss_m.into_bytes(),
            &ss_x,
            &ct.ephem_x25519_pk,
            &self.x25519_pk,
        ))
    }
}

pub fn reject_all_zero_x25519(ss_x: &[u8; 32]) -> Result<(), CryptoError> {
    let zero = [0u8; 32];
    if bool::from(ss_x.ct_eq(&zero)) {
        return Err(CryptoError::AllZeroSharedSecret);
    }
    Ok(())
}

/// Computes raw X25519 Diffie-Hellman with constant-time all-zero rejection.
pub fn x25519_dh(sk: &[u8; 32], pk: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let secret = XStaticSecret::from(*sk);
    let public = XPublicKey::from(*pk);
    let ss = Zeroizing::new(secret.diffie_hellman(&public).to_bytes());
    reject_all_zero_x25519(&ss)?;
    Ok(ss)
}

fn combine_xwing_ss(
    ss_m: &[u8; 32],
    ss_x: &[u8; 32],
    ct_x: &[u8; 32],
    pk_x: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha3_256::new();
    hasher.update(ss_m);
    hasher.update(ss_x);
    hasher.update(ct_x);
    hasher.update(pk_x);
    hasher.update(XWING_LABEL);
    let digest = hasher.finalize();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xwing_roundtrip_and_zero_reject() {
        let kp = XWingKeypair::generate().unwrap();
        let pk = kp.public_key();
        let (ct, ss_s) = pk.encapsulate().unwrap();
        let ss_r = kp.decapsulate(&ct).unwrap();
        assert_eq!(*ss_s, *ss_r);

        let mut bad_ct = ct;
        bad_ct.ephem_x25519_pk = [0u8; 32];
        assert!(matches!(
            kp.decapsulate(&bad_ct),
            Err(CryptoError::AllZeroSharedSecret)
        ));
    }
}
