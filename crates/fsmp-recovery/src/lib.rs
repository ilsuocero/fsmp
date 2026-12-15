use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("invalid Shamir threshold {threshold} for total shares {total}")]
    InvalidParams { threshold: u8, total: u8 },
    #[error("not enough shares: need {need}, got {got}")]
    InsufficientShares { need: usize, got: usize },
    #[error("duplicate or invalid share index {0}")]
    InvalidShareIndex(u8),
    #[error("share integrity MAC mismatch on share index {0}")]
    CorruptedShare(u8),
    #[error("recovered secret failed VSS commitment verification")]
    CommitmentMismatch,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifiableShare {
    pub index: u8,
    pub threshold: u8,
    pub total: u8,
    pub commitment: [u8; 32],
    pub data: Vec<u8>,
    pub share_mac: [u8; 32],
}

/// GF(2^8) multiplication with AES irreducible polynomial 0x11b.
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi_bit = a & 0x80;
        a <<= 1;
        if hi_bit != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut res = 1u8;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = gf_mul(res, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    res
}

fn gf_inv(a: u8) -> u8 {
    debug_assert_ne!(a, 0);
    gf_pow(a, 254)
}

fn compute_commitment(secret: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-VSS-v1");
    h.update(secret);
    *h.finalize().as_bytes()
}

fn compute_share_mac(commitment: &[u8; 32], index: u8, threshold: u8, data: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"FSMP-SHARE-v1");
    h.update(commitment);
    h.update(&[index, threshold]);
    h.update(data);
    *h.finalize().as_bytes()
}

/// Splits a secret into `total` verifiable Shamir shares requiring `threshold` shares to recover.
pub fn split_secret(
    secret: &[u8],
    threshold: u8,
    total: u8,
) -> Result<Vec<VerifiableShare>, RecoveryError> {
    if threshold == 0 || threshold > total || total == 0 || secret.is_empty() {
        return Err(RecoveryError::InvalidParams { threshold, total });
    }

    let commitment = compute_commitment(secret);
    let mut rng = rand::thread_rng();

    // Generate random polynomial coefficients per byte: coeffs[byte_idx][0..threshold]
    let mut coeffs: Vec<Vec<u8>> = Vec::with_capacity(secret.len());
    for &b in secret {
        let mut poly = vec![0u8; threshold as usize];
        poly[0] = b;
        if threshold > 1 {
            rng.fill_bytes(&mut poly[1..]);
        }
        coeffs.push(poly);
    }

    let mut shares = Vec::with_capacity(total as usize);
    for idx in 1..=total {
        let mut data = Vec::with_capacity(secret.len());
        for poly in &coeffs {
            // Horner's method evaluation at x = idx
            let mut acc = 0u8;
            for &c in poly.iter().rev() {
                acc = gf_mul(acc, idx) ^ c;
            }
            data.push(acc);
        }
        let share_mac = compute_share_mac(&commitment, idx, threshold, &data);
        shares.push(VerifiableShare {
            index: idx,
            threshold,
            total,
            commitment,
            data,
            share_mac,
        });
    }

    Ok(shares)
}

/// Recovers the original secret from at least `threshold` verifiable Shamir shares.
pub fn recover_secret(shares: &[VerifiableShare]) -> Result<Vec<u8>, RecoveryError> {
    if shares.is_empty() {
        return Err(RecoveryError::InsufficientShares { need: 1, got: 0 });
    }

    let threshold = shares[0].threshold as usize;
    let commitment = shares[0].commitment;
    let secret_len = shares[0].data.len();

    if shares.len() < threshold {
        return Err(RecoveryError::InsufficientShares {
            need: threshold,
            got: shares.len(),
        });
    }

    let mut seen = Vec::with_capacity(threshold);
    for s in shares.iter().take(threshold) {
        if s.index == 0 || seen.contains(&s.index) || s.data.len() != secret_len {
            return Err(RecoveryError::InvalidShareIndex(s.index));
        }
        let expected_mac = compute_share_mac(&commitment, s.index, s.threshold, &s.data);
        if expected_mac != s.share_mac {
            return Err(RecoveryError::CorruptedShare(s.index));
        }
        seen.push(s.index);
    }

    let active = &shares[..threshold];
    let mut recovered = vec![0u8; secret_len];

    // Precompute Lagrange basis polynomials evaluated at x = 0: l_j(0) = prod_{m != j} x_m / (x_m ^ x_j)
    let mut lagrange = vec![0u8; threshold];
    for (j, sj) in active.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (m, sm) in active.iter().enumerate() {
            if m != j {
                num = gf_mul(num, sm.index);
                den = gf_mul(den, sm.index ^ sj.index);
            }
        }
        lagrange[j] = gf_mul(num, gf_inv(den));
    }

    for byte_i in 0..secret_len {
        let mut val = 0u8;
        for (j, sj) in active.iter().enumerate() {
            val ^= gf_mul(sj.data[byte_i], lagrange[j]);
        }
        recovered[byte_i] = val;
    }

    if compute_commitment(&recovered) != commitment {
        return Err(RecoveryError::CommitmentMismatch);
    }

    Ok(recovered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_and_recovers_3_of_5_and_2_of_3() {
        let master_seed = [0xA5u8; 32];
        let shares = split_secret(&master_seed, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        // Recover with shares #1, #3, #5
        let subset = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
        let rec = recover_secret(&subset).unwrap();
        assert_eq!(rec, master_seed);

        // Model B 2-of-3 trustee recovery
        let trustee_shares = split_secret(&master_seed, 2, 3).unwrap();
        let rec_b = recover_secret(&[trustee_shares[1].clone(), trustee_shares[2].clone()]).unwrap();
        assert_eq!(rec_b, master_seed);
    }

    #[test]
    fn detects_corrupted_share() {
        let secret = b"sovereign-master-key-material-32";
        let mut shares = split_secret(secret, 2, 3).unwrap();
        shares[1].data[0] ^= 0xff;
        let err = recover_secret(&shares[..2]).unwrap_err();
        assert!(matches!(err, RecoveryError::CorruptedShare(2)));
    }
}
