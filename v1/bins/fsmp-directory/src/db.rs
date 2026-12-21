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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteRecord {
    pub code_hash: [u8; 32],
    pub address: String,
    pub dbx_url: String,
    pub ohttp_url: String,
    pub created_at_s: u64,
    pub expires_at_s: u64,
    pub used_at_s: Option<u64>,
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
            );
            CREATE TABLE IF NOT EXISTS invites (
                code_hash BLOB PRIMARY KEY,
                address TEXT NOT NULL,
                dbx_url TEXT NOT NULL,
                ohttp_url TEXT NOT NULL,
                created_at_s INTEGER NOT NULL,
                expires_at_s INTEGER NOT NULL,
                used_at_s INTEGER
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

    pub fn insert_invite(&mut self, inv: &InviteRecord) -> Result<(), DirDbError> {
        self.conn.execute(
            "INSERT INTO invites (code_hash, address, dbx_url, ohttp_url, created_at_s, expires_at_s, used_at_s)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                inv.code_hash.as_slice(),
                inv.address,
                inv.dbx_url,
                inv.ohttp_url,
                inv.created_at_s as i64,
                inv.expires_at_s as i64,
                inv.used_at_s.map(|v| v as i64),
            ],
        )?;
        Ok(())
    }

    pub fn get_invite(&self, code_hash: &[u8; 32]) -> Result<Option<InviteRecord>, DirDbError> {
        type InvRow = (Vec<u8>, String, String, String, i64, i64, Option<i64>);
        let row: Option<InvRow> = self
            .conn
            .query_row(
                "SELECT code_hash, address, dbx_url, ohttp_url, created_at_s, expires_at_s, used_at_s
                 FROM invites WHERE code_hash = ?1",
                params![code_hash.as_slice()],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;
        match row {
            Some((hash_v, address, dbx_url, ohttp_url, created, expires, used)) => {
                let code_hash: [u8; 32] = hash_v
                    .try_into()
                    .map_err(|_| DirDbError::Encoding("invalid code_hash len".to_string()))?;
                Ok(Some(InviteRecord {
                    code_hash,
                    address,
                    dbx_url,
                    ohttp_url,
                    created_at_s: created as u64,
                    expires_at_s: expires as u64,
                    used_at_s: used.map(|v| v as u64),
                }))
            }
            None => Ok(None),
        }
    }

    pub fn mark_invite_used(
        &mut self,
        code_hash: &[u8; 32],
        used_at_s: u64,
    ) -> Result<bool, DirDbError> {
        let changed = self.conn.execute(
            "UPDATE invites SET used_at_s = ?1 WHERE code_hash = ?2 AND used_at_s IS NULL",
            params![used_at_s as i64, code_hash.as_slice()],
        )?;
        Ok(changed > 0)
    }

    pub fn list_invites(&self) -> Result<Vec<InviteRecord>, DirDbError> {
        let mut stmt = self.conn.prepare(
            "SELECT code_hash, address, dbx_url, ohttp_url, created_at_s, expires_at_s, used_at_s
             FROM invites ORDER BY created_at_s DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<i64>>(6)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (hash_v, address, dbx_url, ohttp_url, created, expires, used) = row?;
            let code_hash: [u8; 32] = hash_v
                .try_into()
                .map_err(|_| DirDbError::Encoding("invalid code_hash len".to_string()))?;
            out.push(InviteRecord {
                code_hash,
                address,
                dbx_url,
                ohttp_url,
                created_at_s: created as u64,
                expires_at_s: expires as u64,
                used_at_s: used.map(|v| v as u64),
            });
        }
        Ok(out)
    }

    pub fn list_users_admin(&self) -> Result<Vec<UserDirectoryRecord>, DirDbError> {
        let mut stmt = self.conn.prepare("SELECT record_cbor FROM users")?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row?;
            let rec: UserDirectoryRecord = ciborium::from_reader(bytes.as_slice())
                .map_err(|e| DirDbError::Encoding(e.to_string()))?;
            out.push(rec);
        }
        out.sort_by(|a, b| a.address.cmp(&b.address));
        Ok(out)
    }

    /// Returns aggregate zero-PII counters: `(kt_tree_size, latest_cosig_count, active_invites)`.
    pub fn ops_counts(&self, now_s: u64) -> Result<(u64, u64, u64), DirDbError> {
        let tree_size = self.kt_log.len();
        let cosigs: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM cosignatures WHERE tree_size = ?1",
            params![tree_size as i64],
            |r| r.get(0),
        )?;
        let active_invites: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM invites WHERE used_at_s IS NULL AND expires_at_s > ?1",
            params![now_s as i64],
            |r| r.get(0),
        )?;
        Ok((tree_size, cosigs as u64, active_invites as u64))
    }
}
