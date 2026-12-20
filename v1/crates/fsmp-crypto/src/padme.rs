//! PADMÉ length padding and 256 KiB authenticated attachment chunking.

use serde::{Deserialize, Serialize};

use crate::{derive_key, open_xchacha, seal_xchacha, CryptoError, NONCE_SIZE, TAG_SIZE};

pub const BLOB_CHUNK_SIZE: usize = 256 * 1024;
pub const BLOB_CHUNK_PLAIN_SIZE: usize = BLOB_CHUNK_SIZE - NONCE_SIZE - TAG_SIZE;
pub const MAX_ATTACHMENT_BYTES: usize = 25 * 1024 * 1024;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChunkMetadata {
    pub blob_id: [u8; 32],
    pub msg_id: [u8; 16],
    pub chunk_index: u32,
    pub total_chunks: u32,
}

impl ChunkMetadata {
    pub fn aad(&self) -> Vec<u8> {
        let mut aad = Vec::with_capacity(10 + 32 + 16 + 4 + 4);
        aad.extend_from_slice(b"FSM1-CHUNK");
        aad.extend_from_slice(&self.blob_id);
        aad.extend_from_slice(&self.msg_id);
        aad.extend_from_slice(&self.chunk_index.to_le_bytes());
        aad.extend_from_slice(&self.total_chunks.to_le_bytes());
        aad
    }
}

/// Computes the PADMÉ padded length (PurBs / Nikitin et al., 2019).
pub fn padme_padded_len(len: usize) -> usize {
    if len == 0 {
        return 0;
    }
    let l = len as u64;
    let e = 63 - l.leading_zeros();
    let s = 64 - (e as u64).leading_zeros();
    let z = (e as u64).saturating_sub(s as u64);
    let mask = (1u64 << z) - 1;
    ((l + mask) & !mask) as usize
}

pub fn chunk_count(plain_len: usize) -> u32 {
    if plain_len == 0 {
        return 1;
    }
    let padded = padme_padded_len(plain_len);
    padded.div_ceil(BLOB_CHUNK_PLAIN_SIZE) as u32
}

fn chunk_nonce(content_key: &[u8; 32], chunk_index: u32) -> [u8; NONCE_SIZE] {
    let mut mat = [0u8; 36];
    mat[..32].copy_from_slice(content_key);
    mat[32..].copy_from_slice(&chunk_index.to_le_bytes());
    let derived = derive_key("FSMP-V1-CHUNK-NONCE", &mat);
    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(&derived[..NONCE_SIZE]);
    nonce
}

pub fn seal_chunk(
    content_key: &[u8; 32],
    meta: ChunkMetadata,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if meta.total_chunks == 0 || meta.chunk_index >= meta.total_chunks {
        return Err(CryptoError::Chunk("chunk index out of range".to_string()));
    }
    if plaintext.len() > BLOB_CHUNK_PLAIN_SIZE {
        return Err(CryptoError::Chunk(
            "chunk exceeds BLOB_CHUNK_PLAIN_SIZE".to_string(),
        ));
    }
    let nonce = chunk_nonce(content_key, meta.chunk_index);
    let ct = seal_xchacha(content_key, &nonce, plaintext, &meta.aad())?;
    let mut out = Vec::with_capacity(NONCE_SIZE + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_chunk(
    content_key: &[u8; 32],
    meta: ChunkMetadata,
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if meta.total_chunks == 0 || meta.chunk_index >= meta.total_chunks {
        return Err(CryptoError::Chunk("chunk index out of range".to_string()));
    }
    if sealed.len() < NONCE_SIZE + TAG_SIZE {
        return Err(CryptoError::Chunk("chunk truncated".to_string()));
    }
    let expected_nonce = chunk_nonce(content_key, meta.chunk_index);
    let got_nonce: [u8; NONCE_SIZE] = sealed[..NONCE_SIZE]
        .try_into()
        .map_err(|_| CryptoError::Chunk("bad nonce slice".to_string()))?;
    if !crate::ct_eq(&expected_nonce, &got_nonce) {
        return Err(CryptoError::Chunk("chunk nonce mismatch".to_string()));
    }
    open_xchacha(content_key, &got_nonce, &sealed[NONCE_SIZE..], &meta.aad())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padme_monotonic_and_chunk_aad_enforced() {
        assert_eq!(padme_padded_len(0), 0);
        assert!(padme_padded_len(1000) >= 1000);
        let key = [5u8; 32];
        let meta = ChunkMetadata {
            blob_id: [1u8; 32],
            msg_id: [2u8; 16],
            chunk_index: 0,
            total_chunks: 2,
        };
        let sealed = seal_chunk(&key, meta, b"secret-bytes").unwrap();
        assert_eq!(open_chunk(&key, meta, &sealed).unwrap(), b"secret-bytes");

        let mut reordered = meta;
        reordered.chunk_index = 1;
        assert!(open_chunk(&key, reordered, &sealed).is_err());

        let mut truncated = meta;
        truncated.total_chunks = 1;
        assert!(open_chunk(&key, truncated, &sealed).is_err());

        let mut other_msg = meta;
        other_msg.msg_id = [9u8; 16];
        assert!(open_chunk(&key, other_msg, &sealed).is_err());
    }
}
