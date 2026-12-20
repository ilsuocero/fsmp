//! RFC 6962 binary Merkle tree with deterministic BLAKE3 hashing.

use fsmp_crypto::{cbor_encode, ct_eq};
use serde::{Deserialize, Serialize};

use crate::{KtEntry, KtError};

pub fn empty_root_hash() -> [u8; 32] {
    *blake3::hash(b"FSMP-V1-KT-EMPTY").as_bytes()
}

pub fn leaf_hash(entry: &KtEntry) -> Result<[u8; 32], KtError> {
    let bytes = cbor_encode(entry)?;
    Ok(leaf_hash_raw(&bytes))
}

pub fn leaf_hash_raw(bytes: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[0x00]);
    h.update(bytes);
    *h.finalize().as_bytes()
}

pub fn node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

fn largest_power_of_two_less_than(n: u64) -> u64 {
    debug_assert!(n >= 2);
    let mut k = 1u64;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    let n = leaves.len() as u64;
    if n == 0 {
        return empty_root_hash();
    }
    if n == 1 {
        return leaves[0];
    }
    let k = largest_power_of_two_less_than(n) as usize;
    node_hash(&mth(&leaves[..k]), &mth(&leaves[k..]))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InclusionProof {
    pub leaf_index: u64,
    pub tree_size: u64,
    pub path: Vec<[u8; 32]>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConsistencyProof {
    pub old_size: u64,
    pub new_size: u64,
    pub path: Vec<[u8; 32]>,
}

fn audit_path(leaves: &[[u8; 32]], m: usize, out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if n <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(n as u64) as usize;
    if m < k {
        audit_path(&leaves[..k], m, out);
        out.push(mth(&leaves[k..]));
    } else {
        audit_path(&leaves[k..], m - k, out);
        out.push(mth(&leaves[..k]));
    }
}

fn subproof(leaves: &[[u8; 32]], m: usize, complete: bool, out: &mut Vec<[u8; 32]>) {
    let n = leaves.len();
    if m == n {
        if !complete {
            out.push(mth(leaves));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n as u64) as usize;
    if m <= k {
        subproof(&leaves[..k], m, complete, out);
        out.push(mth(&leaves[k..]));
    } else {
        subproof(&leaves[k..], m - k, false, out);
        out.push(mth(&leaves[..k]));
    }
}

pub fn verify_inclusion(
    leaf: &[u8; 32],
    proof: &InclusionProof,
    expected_root: &[u8; 32],
) -> Result<(), KtError> {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return Err(KtError::InvalidInclusionProof);
    }
    let mut fn_idx = proof.leaf_index;
    let mut sn = proof.tree_size - 1;
    let mut r = *leaf;

    for p in &proof.path {
        if sn == 0 {
            return Err(KtError::InvalidInclusionProof);
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = node_hash(p, &r);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = node_hash(&r, p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }
    if sn != 0 || !ct_eq(&r, expected_root) {
        return Err(KtError::InvalidInclusionProof);
    }
    Ok(())
}

pub fn verify_consistency(
    proof: &ConsistencyProof,
    old_root: &[u8; 32],
    new_root: &[u8; 32],
) -> Result<(), KtError> {
    let m = proof.old_size;
    let n = proof.new_size;
    if m == 0 || m > n {
        return Err(KtError::InvalidConsistencyProof);
    }
    if m == n {
        return if proof.path.is_empty() && ct_eq(old_root, new_root) {
            Ok(())
        } else {
            Err(KtError::InvalidConsistencyProof)
        };
    }
    if proof.path.is_empty() {
        return Err(KtError::InvalidConsistencyProof);
    }

    let mut path_iter = proof.path.iter().copied();
    let mut fn_idx = m - 1;
    let mut sn = n - 1;

    let (mut fr, mut sr) = if m.is_power_of_two() {
        (*old_root, *old_root)
    } else {
        let first = path_iter.next().ok_or(KtError::InvalidConsistencyProof)?;
        (first, first)
    };

    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn >>= 1;
    }

    for c in path_iter {
        if sn == 0 {
            return Err(KtError::InvalidConsistencyProof);
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            fr = node_hash(&c, &fr);
            sr = node_hash(&c, &sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            sr = node_hash(&sr, &c);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 || !ct_eq(&fr, old_root) || !ct_eq(&sr, new_root) {
        return Err(KtError::InvalidConsistencyProof);
    }
    Ok(())
}

/// In-memory append-only deterministic RFC 6962 log.
#[derive(Debug, Clone)]
pub struct KtLog {
    pub domain: String,
    entries: Vec<KtEntry>,
    leaves: Vec<[u8; 32]>,
}

impl KtLog {
    pub fn new(domain: String) -> Self {
        Self {
            domain,
            entries: Vec::new(),
            leaves: Vec::new(),
        }
    }

    pub fn from_entries(domain: String, entries: Vec<KtEntry>) -> Result<Self, KtError> {
        let mut log = Self::new(domain);
        for e in entries {
            log.append(e)?;
        }
        Ok(log)
    }

    pub fn len(&self) -> u64 {
        self.leaves.len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    pub fn root_hash(&self) -> [u8; 32] {
        mth(&self.leaves)
    }

    pub fn entries(&self) -> &[KtEntry] {
        &self.entries
    }

    pub fn append(&mut self, entry: KtEntry) -> Result<u64, KtError> {
        if entry.domain != self.domain {
            return Err(KtError::DomainMismatch {
                expected: self.domain.clone(),
                got: entry.domain,
            });
        }
        let expected_seq = self.entries.len() as u64 + 1;
        if entry.seq != expected_seq {
            return Err(KtError::NonMonotonicSeq {
                expected: expected_seq,
                got: entry.seq,
            });
        }
        let lh = leaf_hash(&entry)?;
        let idx = self.leaves.len() as u64;
        self.leaves.push(lh);
        self.entries.push(entry);
        Ok(idx)
    }

    pub fn inclusion_proof(&self, leaf_index: u64) -> Result<InclusionProof, KtError> {
        if leaf_index >= self.len() {
            return Err(KtError::IndexOutOfRange);
        }
        let mut path = Vec::new();
        audit_path(&self.leaves, leaf_index as usize, &mut path);
        Ok(InclusionProof {
            leaf_index,
            tree_size: self.len(),
            path,
        })
    }

    pub fn consistency_proof(&self, old_size: u64) -> Result<ConsistencyProof, KtError> {
        if old_size == 0 || old_size > self.len() {
            return Err(KtError::InvalidConsistencyProof);
        }
        let mut path = Vec::new();
        if old_size < self.len() {
            subproof(&self.leaves, old_size as usize, true, &mut path);
        }
        Ok(ConsistencyProof {
            old_size,
            new_size: self.len(),
            path,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KtEntryKind;
    use fsmp_crypto::Ed25519Keypair;

    fn sample_entry(seq: u64) -> KtEntry {
        let kp = Ed25519Keypair::from_seed([seq as u8; 32]);
        KtEntry {
            domain: "acme.com".to_string(),
            seq,
            logical_time_s: 1_700_000_000 + seq,
            kind: KtEntryKind::UserRegistration {
                subject_hash: [seq as u8; 32],
                user_root_pk: kp.public_key(),
            },
        }
    }

    #[test]
    fn exhaustive_inclusion_and_consistency_proofs() {
        let mut log_a = KtLog::new("acme.com".to_string());
        let mut log_b = KtLog::new("acme.com".to_string());
        let mut roots = vec![empty_root_hash()];

        for seq in 1..=20 {
            log_a.append(sample_entry(seq)).unwrap();
            log_b.append(sample_entry(seq)).unwrap();
            assert_eq!(log_a.root_hash(), log_b.root_hash());
            roots.push(log_a.root_hash());
        }

        for idx in 0..20u64 {
            let lh = leaf_hash(&sample_entry(idx + 1)).unwrap();
            let proof = log_a.inclusion_proof(idx).unwrap();
            verify_inclusion(&lh, &proof, &roots[20]).unwrap();
        }

        for old in 1..=20usize {
            let sub = KtLog::from_entries("acme.com".to_string(), log_a.entries()[..old].to_vec())
                .unwrap();
            let cp = log_a.consistency_proof(old as u64).unwrap();
            verify_consistency(&cp, &sub.root_hash(), &roots[20]).unwrap_or_else(|e| {
                panic!("failed for old={old}, path_len={}: {e}", cp.path.len())
            });
        }
    }
}
