//! SQLite persistence for Key Directory users, revocations, and KT log entries.

use std::path::Path;

use fsmp_crypto::{cbor_encode, Ed25519PublicKey};
use fsmp_identity::DeviceGrant;
use fsmp_kt::{ConsistencyProof, InclusionProof, KtEntry, KtLog, WitnessCosignature};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserDirectoryRecord {
    pub subject_hash: [u8; 32],
    pub address: String,
    pub user_root_pk: Ed25519PublicKey,
    pub devices: Vec<DeviceGrant>,
    pub revoked: bool,
    pub revoked_at_s: Option<u64>,
    pub kt_leaf_index: u64,
    pub kt_entry: KtEntry,
}

#[derive(Debug, thiserror::Error)]
pub enum DirDbError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("kt: {0}")]
    Kt(#[from] fsmp_kt::KtError),
    #[error("crypto: {0}")]
    Crypto(#[from] fsmp_crypto::CryptoError),
    #[error("encoding: {0}")]
    Encoding(String),
}

pub struct DirectoryDb {
    conn: Connection,
    pub kt_log: KtLog,
}

impl DirectoryDb {
    pub fn open(path: &Path, fqdn: &str) -> Result<Self, DirDbError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::init(conn, fqdn)
    }

    pub fn open_in_memory(fqdn: &str) -> Result<Self, DirDbError> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn, fqdn)
    }

    fn init(conn: Connection, fqdn: &str) -> Result<Self, DirDbError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS users (
                subject_hash BLOB PRIMARY KEY,
                record_cbor BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS kt_entries (
                seq INTEGER PRIMARY KEY,
                entry_cbor BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cosignatures (
                tree_size INTEGER NOT NULL,
                witness_pk BLOB NOT NULL,
                cosig_cbor BLOB NOT NULL,
                PRIMARY KEY (tree_size, witness_pk)
            );",
        )?;

        let mut stmt = conn.prepare("SELECT entry_cbor FROM kt_entries ORDER BY seq ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut entries = Vec::new();
        for row in rows {
            let bytes = row?;
            let entry: KtEntry = ciborium::from_reader(bytes.as_slice())
                .map_err(|e| DirDbError::Encoding(e.to_string()))?;
            entries.push(entry);
        }
        drop(stmt);
        let kt_log = KtLog::from_entries(fqdn.to_string(), entries)?;
        Ok(Self { conn, kt_log })
    }

    pub fn append_kt(&mut self, entry: KtEntry) -> Result<u64, DirDbError> {
        let raw = cbor_encode(&entry)?;
        let idx = self.kt_log.append(entry)?;
        let seq = idx + 1;
        self.conn.execute(
            "INSERT INTO kt_entries (seq, entry_cbor) VALUES (?1, ?2)",
            params![seq as i64, raw],
        )?;
        Ok(idx)
    }

    pub fn upsert_user(&mut self, rec: &UserDirectoryRecord) -> Result<(), DirDbError> {
        let raw = cbor_encode(rec)?;
        self.conn.execute(
            "INSERT INTO users (subject_hash, record_cbor) VALUES (?1, ?2)
             ON CONFLICT(subject_hash) DO UPDATE SET record_cbor = excluded.record_cbor",
            params![rec.subject_hash.as_slice(), raw],
        )?;
        Ok(())
    }

    pub fn get_user(
        &self,
        subject_hash: &[u8; 32],
    ) -> Result<Option<UserDirectoryRecord>, DirDbError> {
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT record_cbor FROM users WHERE subject_hash = ?1",
                params![subject_hash.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(bytes) => {
                let rec = ciborium::from_reader(bytes.as_slice())
                    .map_err(|e| DirDbError::Encoding(e.to_string()))?;
                Ok(Some(rec))
            }
            None => Ok(None),
        }
    }

    pub fn store_cosig(&mut self, cosig: &WitnessCosignature) -> Result<(), DirDbError> {
        let raw = cbor_encode(cosig)?;
        self.conn.execute(
            "INSERT INTO cosignatures (tree_size, witness_pk, cosig_cbor) VALUES (?1, ?2, ?3)
             ON CONFLICT(tree_size, witness_pk) DO UPDATE SET cosig_cbor = excluded.cosig_cbor",
            params![
                cosig.tree_size as i64,
                cosig.witness_pk.as_bytes().as_slice(),
                raw
            ],
        )?;
        Ok(())
    }

    pub fn list_cosigs(&self, tree_size: u64) -> Result<Vec<WitnessCosignature>, DirDbError> {
        let mut stmt = self
            .conn
            .prepare("SELECT cosig_cbor FROM cosignatures WHERE tree_size = ?1")?;
        let rows = stmt.query_map(params![tree_size as i64], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row?;
            let c: WitnessCosignature = ciborium::from_reader(bytes.as_slice())
                .map_err(|e| DirDbError::Encoding(e.to_string()))?;
            out.push(c);
        }
        Ok(out)
    }

    pub fn inclusion_proof(&self, leaf_index: u64) -> Result<InclusionProof, DirDbError> {
        Ok(self.kt_log.inclusion_proof(leaf_index)?)
    }

    pub fn consistency_proof(&self, old_size: u64) -> Result<ConsistencyProof, DirDbError> {
        Ok(self.kt_log.consistency_proof(old_size)?)
    }
}
