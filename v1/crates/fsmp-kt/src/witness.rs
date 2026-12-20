//! Independent Witness checkpointing, co-signing, and EquivocationProof.

use fsmp_crypto::{cbor_encode, ct_eq, Ed25519Keypair, Ed25519PublicKey, Ed25519Signature};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

use crate::{verify_consistency, ConsistencyProof, KtError, SignedTreeHead};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessCosignature {
    pub witness_pk: Ed25519PublicKey,
    pub domain: String,
    pub tree_size: u64,
    pub root_hash: [u8; 32],
    pub cosigned_at_s: u64,
    pub sig: Ed25519Signature,
}

impl WitnessCosignature {
    pub fn signing_bytes(
        domain: &str,
        tree_size: u64,
        root_hash: &[u8; 32],
        cosigned_at_s: u64,
    ) -> Result<Vec<u8>, KtError> {
        #[derive(Serialize)]
        struct CanonicalCosig<'a> {
            tag: &'static str,
            domain: &'a str,
            tree_size: u64,
            root_hash: &'a [u8; 32],
            cosigned_at_s: u64,
        }
        Ok(cbor_encode(&CanonicalCosig {
            tag: "FSMP-V1-WITNESS-COSIG",
            domain,
            tree_size,
            root_hash,
            cosigned_at_s,
        })?)
    }

    pub fn verify(&self, expected_sth: &SignedTreeHead) -> Result<(), KtError> {
        if self.domain != expected_sth.domain
            || self.tree_size != expected_sth.tree_size
            || !ct_eq(&self.root_hash, &expected_sth.root_hash)
        {
            return Err(KtError::InvalidSignature);
        }
        let msg = Self::signing_bytes(
            &self.domain,
            self.tree_size,
            &self.root_hash,
            self.cosigned_at_s,
        )?;
        self.witness_pk
            .verify(&msg, &self.sig)
            .map_err(|_| KtError::InvalidSignature)
    }
}

/// Cryptographic proof that a Directory signed two incompatible STHs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EquivocationProof {
    pub domain: String,
    pub sth_a: SignedTreeHead,
    pub sth_b: SignedTreeHead,
    pub reason: String,
    pub witness_pk: Ed25519PublicKey,
    pub witness_sig: Ed25519Signature,
}

impl EquivocationProof {
    fn signing_bytes(
        domain: &str,
        sth_a: &SignedTreeHead,
        sth_b: &SignedTreeHead,
        reason: &str,
    ) -> Result<Vec<u8>, KtError> {
        #[derive(Serialize)]
        struct Payload<'a> {
            tag: &'static str,
            domain: &'a str,
            sth_a: &'a SignedTreeHead,
            sth_b: &'a SignedTreeHead,
            reason: &'a str,
        }
        Ok(cbor_encode(&Payload {
            tag: "FSMP-V1-EQUIVOCATION",
            domain,
            sth_a,
            sth_b,
            reason,
        })?)
    }
}

pub fn verify_equivocation_proof(
    proof: &EquivocationProof,
    domain_pk: &Ed25519PublicKey,
) -> Result<(), KtError> {
    if proof.sth_a.domain != proof.domain || proof.sth_b.domain != proof.domain {
        return Err(KtError::InvalidSignature);
    }
    proof.sth_a.verify(domain_pk)?;
    proof.sth_b.verify(domain_pk)?;
    let msg =
        EquivocationProof::signing_bytes(&proof.domain, &proof.sth_a, &proof.sth_b, &proof.reason)?;
    proof
        .witness_pk
        .verify(&msg, &proof.witness_sig)
        .map_err(|_| KtError::InvalidSignature)?;
    if proof.sth_a.tree_size == proof.sth_b.tree_size
        && !ct_eq(&proof.sth_a.root_hash, &proof.sth_b.root_hash)
    {
        return Ok(());
    }
    if proof.sth_a.tree_size != proof.sth_b.tree_size {
        return Ok(());
    }
    Err(KtError::InvalidSignature)
}

#[derive(Debug, Clone)]
pub enum WitnessVerdict {
    Cosigned(WitnessCosignature),
    Equivocation(Box<EquivocationProof>),
}

/// Core stateless witness check given an optional prior persisted checkpoint.
#[derive(Debug, Clone)]
pub struct WitnessState;

impl WitnessState {
    pub fn evaluate_and_cosign(
        witness_kp: &Ed25519Keypair,
        domain_pk: &Ed25519PublicKey,
        prev_sth: Option<&SignedTreeHead>,
        new_sth: &SignedTreeHead,
        consistency: Option<&ConsistencyProof>,
        now_s: u64,
    ) -> Result<WitnessVerdict, KtError> {
        new_sth.verify(domain_pk)?;

        if let Some(prev) = prev_sth {
            if prev.domain != new_sth.domain {
                return Err(KtError::DomainMismatch {
                    expected: prev.domain.clone(),
                    got: new_sth.domain.clone(),
                });
            }
            if new_sth.tree_size < prev.tree_size {
                return Ok(WitnessVerdict::Equivocation(Box::new(make_equivocation(
                    witness_kp,
                    prev,
                    new_sth,
                    "tree_size regression",
                )?)));
            }
            if new_sth.tree_size == prev.tree_size {
                if !ct_eq(&prev.root_hash, &new_sth.root_hash) {
                    return Ok(WitnessVerdict::Equivocation(Box::new(make_equivocation(
                        witness_kp,
                        prev,
                        new_sth,
                        "different root at equal tree_size",
                    )?)));
                }
            } else {
                let cp = consistency.ok_or(KtError::InvalidConsistencyProof)?;
                if cp.old_size != prev.tree_size || cp.new_size != new_sth.tree_size {
                    return Ok(WitnessVerdict::Equivocation(Box::new(make_equivocation(
                        witness_kp,
                        prev,
                        new_sth,
                        "consistency proof size mismatch",
                    )?)));
                }
                if verify_consistency(cp, &prev.root_hash, &new_sth.root_hash).is_err() {
                    return Ok(WitnessVerdict::Equivocation(Box::new(make_equivocation(
                        witness_kp,
                        prev,
                        new_sth,
                        "invalid consistency proof across shifted tree_size",
                    )?)));
                }
            }
        }

        let msg = WitnessCosignature::signing_bytes(
            &new_sth.domain,
            new_sth.tree_size,
            &new_sth.root_hash,
            now_s,
        )?;
        let sig = witness_kp.sign(&msg);
        Ok(WitnessVerdict::Cosigned(WitnessCosignature {
            witness_pk: witness_kp.public_key(),
            domain: new_sth.domain.clone(),
            tree_size: new_sth.tree_size,
            root_hash: new_sth.root_hash,
            cosigned_at_s: now_s,
            sig,
        }))
    }
}

fn make_equivocation(
    witness_kp: &Ed25519Keypair,
    sth_a: &SignedTreeHead,
    sth_b: &SignedTreeHead,
    reason: &str,
) -> Result<EquivocationProof, KtError> {
    let msg = EquivocationProof::signing_bytes(&sth_a.domain, sth_a, sth_b, reason)?;
    Ok(EquivocationProof {
        domain: sth_a.domain.clone(),
        sth_a: sth_a.clone(),
        sth_b: sth_b.clone(),
        reason: reason.to_string(),
        witness_pk: witness_kp.public_key(),
        witness_sig: witness_kp.sign(&msg),
    })
}

pub fn verify_witness_quorum(
    sth: &SignedTreeHead,
    cosigs: &[WitnessCosignature],
    trusted_witnesses: &[Ed25519PublicKey],
    quorum: usize,
) -> Result<(), KtError> {
    if quorum == 0 {
        return Err(KtError::InsufficientWitnessQuorum {
            required: 1,
            valid: 0,
        });
    }
    let trusted: HashSet<Ed25519PublicKey> = trusted_witnesses.iter().copied().collect();
    let mut seen = HashSet::new();
    for c in cosigs {
        if !trusted.contains(&c.witness_pk) || seen.contains(&c.witness_pk) {
            continue;
        }
        if c.verify(sth).is_ok() {
            seen.insert(c.witness_pk);
        }
    }
    if seen.len() < quorum {
        return Err(KtError::InsufficientWitnessQuorum {
            required: quorum,
            valid: seen.len(),
        });
    }
    Ok(())
}
