//! True Feldman Verifiable Secret Sharing (VSS) over Ristretto255.
//!
//! Splits a 32-byte secret into two exact 128-bit scalars (`s_lo`, `s_hi`),
//! both strictly less than the Ristretto255 prime order `L`. Every guardian
//! can verify their share publicly against `C_j = a_j * B`.

use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::CryptoError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VssCommitment {
    pub threshold: u8,
    pub total_shares: u8,
    pub commit_lo: Vec<[u8; 32]>,
    pub commit_hi: Vec<[u8; 32]>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuardianShare {
    pub index: u8,
    pub threshold: u8,
    pub total_shares: u8,
    pub y_lo: [u8; 32],
    pub y_hi: [u8; 32],
    pub commitment: VssCommitment,
}

impl std::fmt::Debug for GuardianShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardianShare")
            .field("index", &self.index)
            .field("threshold", &self.threshold)
            .field("total_shares", &self.total_shares)
            .finish()
    }
}

fn scalar_from_u128_bytes(bytes: &[u8]) -> Result<Scalar, CryptoError> {
    if bytes.len() != 16 {
        return Err(CryptoError::Vss("expected 16-byte half-secret".to_string()));
    }
    let mut padded = [0u8; 32];
    padded[..16].copy_from_slice(bytes);
    Ok(Scalar::from_bytes_mod_order(padded))
}

fn scalar_from_canonical(bytes: &[u8; 32]) -> Result<Scalar, CryptoError> {
    Option::from(Scalar::from_canonical_bytes(*bytes))
        .ok_or_else(|| CryptoError::Vss("non-canonical scalar in share".to_string()))
}

fn eval_poly(coeffs: &[Scalar], x: Scalar) -> Scalar {
    let mut acc = Scalar::ZERO;
    for c in coeffs.iter().rev() {
        acc = acc * x + c;
    }
    acc
}

fn eval_commitment(commits: &[[u8; 32]], x: Scalar) -> Result<RistrettoPoint, CryptoError> {
    let mut acc = RistrettoPoint::default();
    for raw in commits.iter().rev() {
        let pt = CompressedRistretto(*raw)
            .decompress()
            .ok_or_else(|| CryptoError::Vss("invalid ristretto commitment point".to_string()))?;
        acc = acc * x + pt;
    }
    Ok(acc)
}

pub fn split_secret_32(
    secret: &[u8; 32],
    threshold: u8,
    total_shares: u8,
) -> Result<(Vec<GuardianShare>, VssCommitment), CryptoError> {
    if threshold < 2 || threshold > total_shares || total_shares > 16 {
        return Err(CryptoError::Vss(
            "require 2 <= threshold <= total_shares <= 16".to_string(),
        ));
    }
    let t = threshold as usize;
    let s_lo = scalar_from_u128_bytes(&secret[..16])?;
    let s_hi = scalar_from_u128_bytes(&secret[16..])?;

    let mut coeffs_lo = Vec::with_capacity(t);
    let mut coeffs_hi = Vec::with_capacity(t);
    coeffs_lo.push(s_lo);
    coeffs_hi.push(s_hi);

    for _ in 1..t {
        coeffs_lo.push(Scalar::random(&mut rand::rngs::OsRng));
        coeffs_hi.push(Scalar::random(&mut rand::rngs::OsRng));
    }

    let commit_lo: Vec<[u8; 32]> = coeffs_lo
        .iter()
        .map(|c| (c * RISTRETTO_BASEPOINT_POINT).compress().to_bytes())
        .collect();
    let commit_hi: Vec<[u8; 32]> = coeffs_hi
        .iter()
        .map(|c| (c * RISTRETTO_BASEPOINT_POINT).compress().to_bytes())
        .collect();

    let commitment = VssCommitment {
        threshold,
        total_shares,
        commit_lo,
        commit_hi,
    };

    let mut shares = Vec::with_capacity(total_shares as usize);
    for idx in 1..=total_shares {
        let x = Scalar::from(idx as u64);
        let y_lo = eval_poly(&coeffs_lo, x).to_bytes();
        let y_hi = eval_poly(&coeffs_hi, x).to_bytes();
        shares.push(GuardianShare {
            index: idx,
            threshold,
            total_shares,
            y_lo,
            y_hi,
            commitment: commitment.clone(),
        });
    }
    Ok((shares, commitment))
}

pub fn verify_share(share: &GuardianShare, expected: &VssCommitment) -> Result<(), CryptoError> {
    if share.index == 0 || share.index > expected.total_shares {
        return Err(CryptoError::Vss("share index out of range".to_string()));
    }
    if share.threshold != expected.threshold
        || share.total_shares != expected.total_shares
        || expected.commit_lo.len() != expected.threshold as usize
        || expected.commit_hi.len() != expected.threshold as usize
    {
        return Err(CryptoError::Vss("commitment metadata mismatch".to_string()));
    }
    if share.commitment != *expected {
        return Err(CryptoError::Vss("embedded commitment mismatch".to_string()));
    }
    let x = Scalar::from(share.index as u64);
    let y_lo = scalar_from_canonical(&share.y_lo)?;
    let y_hi = scalar_from_canonical(&share.y_hi)?;

    let lhs_lo = y_lo * RISTRETTO_BASEPOINT_POINT;
    let rhs_lo = eval_commitment(&expected.commit_lo, x)?;
    if lhs_lo != rhs_lo {
        return Err(CryptoError::Vss(
            "feldman commitment check failed for lo half".to_string(),
        ));
    }

    let lhs_hi = y_hi * RISTRETTO_BASEPOINT_POINT;
    let rhs_hi = eval_commitment(&expected.commit_hi, x)?;
    if lhs_hi != rhs_hi {
        return Err(CryptoError::Vss(
            "feldman commitment check failed for hi half".to_string(),
        ));
    }
    Ok(())
}

pub fn reconstruct_secret_32(
    shares: &[GuardianShare],
    expected: &VssCommitment,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if shares.len() < expected.threshold as usize {
        return Err(CryptoError::Vss(
            "insufficient shares for threshold".to_string(),
        ));
    }
    let used = &shares[..expected.threshold as usize];
    for (i, s) in used.iter().enumerate() {
        verify_share(s, expected)?;
        for other in &used[i + 1..] {
            if other.index == s.index {
                return Err(CryptoError::Vss("duplicate share index".to_string()));
            }
        }
    }

    let mut s_lo = Scalar::ZERO;
    let mut s_hi = Scalar::ZERO;
    for s_i in used {
        let x_i = Scalar::from(s_i.index as u64);
        let mut num = Scalar::ONE;
        let mut den = Scalar::ONE;
        for s_j in used {
            if s_j.index == s_i.index {
                continue;
            }
            let x_j = Scalar::from(s_j.index as u64);
            num *= x_j;
            den *= x_j - x_i;
        }
        let lagrange = num * den.invert();
        s_lo += lagrange * scalar_from_canonical(&s_i.y_lo)?;
        s_hi += lagrange * scalar_from_canonical(&s_i.y_hi)?;
    }

    let lo_bytes = s_lo.to_bytes();
    let hi_bytes = s_hi.to_bytes();
    if lo_bytes[16..].iter().any(|&b| b != 0) || hi_bytes[16..].iter().any(|&b| b != 0) {
        return Err(CryptoError::Vss(
            "reconstructed scalar exceeded 128-bit range".to_string(),
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out[..16].copy_from_slice(&lo_bytes[..16]);
    out[16..].copy_from_slice(&hi_bytes[..16]);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vss_roundtrip_and_tamper_detection() {
        let secret = crate::random_bytes::<32>();
        let (shares, commit) = split_secret_32(&secret, 3, 5).unwrap();
        let rec = reconstruct_secret_32(
            &[shares[0].clone(), shares[2].clone(), shares[4].clone()],
            &commit,
        )
        .unwrap();
        assert_eq!(*rec, secret);

        let mut bad = shares[1].clone();
        bad.y_lo[0] ^= 0x01;
        assert!(verify_share(&bad, &commit).is_err());
        assert!(
            reconstruct_secret_32(&[shares[0].clone(), bad, shares[3].clone()], &commit).is_err()
        );
    }
}
