//! Memory-hard Argon2id PoW and single-use anonymous BlindPass tokens.

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};

use crate::{random_bytes, CryptoError, Ed25519Keypair, Ed25519PublicKey, Ed25519Signature};

pub const MIN_POW_BITS: u8 = 8;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PowProof {
    pub nonce: u64,
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub difficulty_bits: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlindPassToken {
    pub mailbox_id: [u8; 32],
    pub token_id: [u8; 16],
    pub expires_at_s: u64,
    pub sig: Ed25519Signature,
}

fn pass_signing_bytes(mailbox_id: &[u8; 32], token_id: &[u8; 16], expires_at_s: u64) -> [u8; 64] {
    let mut out = [0u8; 64];
    let digest = blake3::Hasher::new()
        .update(b"FSMP-V1-BLIND-PASS")
        .update(mailbox_id)
        .update(token_id)
        .update(&expires_at_s.to_le_bytes())
        .finalize();
    out[..32].copy_from_slice(digest.as_bytes());
    out[32..].copy_from_slice(mailbox_id);
    out
}

pub fn issue_blind_pass(
    issuer: &Ed25519Keypair,
    mailbox_id: [u8; 32],
    expires_at_s: u64,
) -> BlindPassToken {
    let token_id = random_bytes::<16>();
    let msg = pass_signing_bytes(&mailbox_id, &token_id, expires_at_s);
    let sig = issuer.sign(&msg);
    BlindPassToken {
        mailbox_id,
        token_id,
        expires_at_s,
        sig,
    }
}

pub fn verify_blind_pass(
    issuer_pk: &Ed25519PublicKey,
    token: &BlindPassToken,
    expected_mailbox_id: &[u8; 32],
    now_s: u64,
) -> Result<(), CryptoError> {
    if !crate::ct_eq(&token.mailbox_id, expected_mailbox_id) {
        return Err(CryptoError::InvalidSignature);
    }
    if token.expires_at_s < now_s {
        return Err(CryptoError::InvalidSignature);
    }
    let msg = pass_signing_bytes(&token.mailbox_id, &token.token_id, token.expires_at_s);
    issuer_pk.verify(&msg, &token.sig)
}

fn has_leading_zero_bits(hash: &[u8], bits: u8) -> bool {
    let full_bytes = (bits / 8) as usize;
    let rem_bits = bits % 8;
    if full_bytes > hash.len() {
        return false;
    }
    if hash[..full_bytes].iter().any(|&b| b != 0) {
        return false;
    }
    if rem_bits > 0 {
        let mask = 0xffu8 << (8 - rem_bits);
        if full_bytes >= hash.len() || (hash[full_bytes] & mask) != 0 {
            return false;
        }
    }
    true
}

fn pow_hash(
    challenge: &[u8],
    nonce: u64,
    m_cost_kib: u32,
    t_cost: u32,
) -> Result<[u8; 32], CryptoError> {
    let params = Params::new(m_cost_kib, t_cost, 1, Some(32))
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut salt_in = Vec::with_capacity(challenge.len() + 8);
    salt_in.extend_from_slice(challenge);
    salt_in.extend_from_slice(&nonce.to_le_bytes());
    let salt = blake3::hash(&salt_in);
    let mut out = [0u8; 32];
    a2.hash_password_into(challenge, &salt.as_bytes()[..16], &mut out)
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(out)
}

pub fn solve_pow(
    challenge: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    difficulty_bits: u8,
) -> Result<PowProof, CryptoError> {
    if difficulty_bits == 0 || difficulty_bits > 24 || m_cost_kib < 1024 || t_cost == 0 {
        return Err(CryptoError::InvalidPow);
    }
    for nonce in 0..u64::MAX {
        let h = pow_hash(challenge, nonce, m_cost_kib, t_cost)?;
        if has_leading_zero_bits(&h, difficulty_bits) {
            return Ok(PowProof {
                nonce,
                m_cost_kib,
                t_cost,
                difficulty_bits,
            });
        }
    }
    Err(CryptoError::InvalidPow)
}

pub fn verify_pow(
    challenge: &[u8],
    proof: &PowProof,
    min_m_cost_kib: u32,
    min_t_cost: u32,
    min_bits: u8,
) -> Result<(), CryptoError> {
    if proof.m_cost_kib < min_m_cost_kib
        || proof.t_cost < min_t_cost
        || proof.difficulty_bits < min_bits
        || proof.difficulty_bits > 32
    {
        return Err(CryptoError::InvalidPow);
    }
    let h = pow_hash(challenge, proof.nonce, proof.m_cost_kib, proof.t_cost)?;
    if !has_leading_zero_bits(&h, proof.difficulty_bits) {
        return Err(CryptoError::InvalidPow);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pow_and_blind_pass_work() {
        let proof = solve_pow(b"mailbox:frame", 1024, 1, 4).unwrap();
        assert!(verify_pow(b"mailbox:frame", &proof, 1024, 1, 4).is_ok());
        assert!(verify_pow(b"other:frame", &proof, 1024, 1, 4).is_err());

        let kp = Ed25519Keypair::generate();
        let mb = [3u8; 32];
        let tok = issue_blind_pass(&kp, mb, 2000);
        assert!(verify_blind_pass(&kp.public_key(), &tok, &mb, 1000).is_ok());
        assert!(verify_blind_pass(&kp.public_key(), &tok, &mb, 2001).is_err());
        assert!(verify_blind_pass(&kp.public_key(), &tok, &[4u8; 32], 1000).is_err());
    }
}
