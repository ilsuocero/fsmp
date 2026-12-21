//! SQLite persistence for Blind Dropbox with atomic single-use OTK pop,
//! isolated `pass` vs `pow` quota lanes, spent pass tracking, and WORM archive.

use std::path::Path;

use fsmp_crypto::cbor_encode;
use fsmp_envelope::{PublicOtk, WormArchiveRecord};
use rusqlite::{params, Connection, OptionalExtension};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaLane {
    Pass,
    Pow,
}

impl QuotaLane {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Pow => "pow",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DropboxDbError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("crypto: {0}")]
    Crypto(#[from] fsmp_crypto::CryptoError),
    #[error("encoding: {0}")]
    Encoding(String),
    #[error("mailbox auth mismatch")]
    Unauthorized,
    #[error("blind pass already spent")]
    PassReplayed,
    #[error("quota lane full")]
    LaneFull,
    #[error("duplicate frame")]
    DuplicateFrame,
}

pub struct DropboxDb {
    conn: Connection,
}

impl DropboxDb {
    pub fn open(path: &Path) -> Result<Self, DropboxDbError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self, DropboxDbError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, DropboxDbError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS mailbox_owners (
                mailbox_id BLOB PRIMARY KEY,
                auth_pk BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS otks (
                mailbox_id BLOB NOT NULL,
                otk_id INTEGER NOT NULL,
                xwing_pk BLOB NOT NULL,
                PRIMARY KEY (mailbox_id, otk_id)
            );
            CREATE TABLE IF NOT EXISTS spent_passes (
                token_id BLOB PRIMARY KEY,
                expires_at_s INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS frames (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mailbox_id BLOB NOT NULL,
                lane TEXT NOT NULL,
                frame_hash BLOB NOT NULL,
                frame_bytes BLOB NOT NULL,
                expires_at_s INTEGER NOT NULL,
                UNIQUE (mailbox_id, frame_hash)
            );
            CREATE TABLE IF NOT EXISTS blobs (
                blob_id BLOB PRIMARY KEY,
                data BLOB NOT NULL,
                expires_at_s INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS archive_worm (
                seq INTEGER PRIMARY KEY,
                record_hash BLOB NOT NULL,
                record_cbor BLOB NOT NULL
            );",
        )?;
        Ok(Self { conn })
    }

    pub fn bind_or_check_owner(
        &self,
        mailbox_id: &[u8; 32],
        auth_pk: &[u8; 32],
    ) -> Result<(), DropboxDbError> {
        let existing: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT auth_pk FROM mailbox_owners WHERE mailbox_id = ?1",
                params![mailbox_id.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        match existing {
            Some(bytes) if fsmp_crypto::ct_eq(&bytes, auth_pk) => Ok(()),
            Some(_) => Err(DropboxDbError::Unauthorized),
            None => {
                self.conn.execute(
                    "INSERT INTO mailbox_owners (mailbox_id, auth_pk) VALUES (?1, ?2)",
                    params![mailbox_id.as_slice(), auth_pk.as_slice()],
                )?;
                Ok(())
            }
        }
    }

    pub fn verify_owner_exists(
        &self,
        mailbox_id: &[u8; 32],
        auth_pk: &[u8; 32],
    ) -> Result<(), DropboxDbError> {
        let existing: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT auth_pk FROM mailbox_owners WHERE mailbox_id = ?1",
                params![mailbox_id.as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        match existing {
            Some(bytes) if fsmp_crypto::ct_eq(&bytes, auth_pk) => Ok(()),
            _ => Err(DropboxDbError::Unauthorized),
        }
    }

    pub fn insert_otks(
        &mut self,
        mailbox_id: &[u8; 32],
        otks: &[PublicOtk],
    ) -> Result<usize, DropboxDbError> {
        let tx = self.conn.transaction()?;
        let mut inserted = 0usize;
        for otk in otks {
            let pk_bytes = otk.xwing_pk.to_bytes();
            let changed = tx.execute(
                "INSERT OR IGNORE INTO otks (mailbox_id, otk_id, xwing_pk) VALUES (?1, ?2, ?3)",
                params![
                    mailbox_id.as_slice(),
                    otk.otk_id as i64,
                    pk_bytes.as_slice()
                ],
            )?;
            inserted += changed;
        }
        tx.commit()?;
        Ok(inserted)
    }

    /// Atomically pops ONE single-use OTK so concurrent senders never share it.
    pub fn claim_otk_atomic(
        &mut self,
        mailbox_id: &[u8; 32],
    ) -> Result<Option<PublicOtk>, DropboxDbError> {
        let tx = self.conn.transaction()?;
        let row: Option<(i64, Vec<u8>)> = tx
            .query_row(
                "SELECT otk_id, xwing_pk FROM otks WHERE mailbox_id = ?1 ORDER BY otk_id ASC LIMIT 1",
                params![mailbox_id.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let result = match row {
            Some((otk_id, pk_bytes)) => {
                tx.execute(
                    "DELETE FROM otks WHERE mailbox_id = ?1 AND otk_id = ?2",
                    params![mailbox_id.as_slice(), otk_id],
                )?;
                let xwing_pk = fsmp_crypto::XWingPublicKey::from_bytes(&pk_bytes)?;
                Some(PublicOtk {
                    otk_id: otk_id as u64,
                    xwing_pk,
                })
            }
            None => None,
        };
        tx.commit()?;
        Ok(result)
    }

    pub fn consume_pass_token(
        &self,
        token_id: &[u8; 16],
        expires_at_s: u64,
    ) -> Result<(), DropboxDbError> {
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO spent_passes (token_id, expires_at_s) VALUES (?1, ?2)",
            params![token_id.as_slice(), expires_at_s as i64],
        )?;
        if changed == 0 {
            return Err(DropboxDbError::PassReplayed);
        }
        Ok(())
    }

    pub fn insert_frame(
        &self,
        mailbox_id: &[u8; 32],
        lane: QuotaLane,
        lane_cap: usize,
        frame_bytes: &[u8],
        expires_at_s: u64,
    ) -> Result<[u8; 32], DropboxDbError> {
        let frame_hash = *blake3::hash(frame_bytes).as_bytes();
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM frames WHERE mailbox_id = ?1 AND lane = ?2",
            params![mailbox_id.as_slice(), lane.as_str()],
            |r| r.get(0),
        )?;
        if count as usize >= lane_cap {
            return Err(DropboxDbError::LaneFull);
        }
        let changed = self.conn.execute(
            "INSERT OR IGNORE INTO frames (mailbox_id, lane, frame_hash, frame_bytes, expires_at_s)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                mailbox_id.as_slice(),
                lane.as_str(),
                frame_hash.as_slice(),
                frame_bytes,
                expires_at_s as i64
            ],
        )?;
        if changed == 0 {
            return Err(DropboxDbError::DuplicateFrame);
        }
        Ok(frame_hash)
    }

    pub fn poll_frames(
        &self,
        mailbox_id: &[u8; 32],
        now_s: u64,
    ) -> Result<Vec<(String, Vec<u8>, u64)>, DropboxDbError> {
        let mut stmt = self.conn.prepare(
            "SELECT frame_hash, frame_bytes, expires_at_s FROM frames
             WHERE mailbox_id = ?1 AND expires_at_s > ?2 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![mailbox_id.as_slice(), now_s as i64], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)? as u64,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (hash, bytes, exp) = row?;
            out.push((hex::encode(hash), bytes, exp));
        }
        Ok(out)
    }

    pub fn ack_frame(
        &self,
        mailbox_id: &[u8; 32],
        frame_hash: &[u8; 32],
    ) -> Result<bool, DropboxDbError> {
        let changed = self.conn.execute(
            "DELETE FROM frames WHERE mailbox_id = ?1 AND frame_hash = ?2",
            params![mailbox_id.as_slice(), frame_hash.as_slice()],
        )?;
        Ok(changed > 0)
    }

    pub fn store_blob(
        &self,
        blob_id: &[u8; 32],
        data: &[u8],
        expires_at_s: u64,
        max_blobs: usize,
    ) -> Result<(), DropboxDbError> {
        let count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM blobs", [], |r| r.get(0))?;
        if count as usize >= max_blobs {
            return Err(DropboxDbError::LaneFull);
        }
        self.conn.execute(
            "INSERT OR IGNORE INTO blobs (blob_id, data, expires_at_s) VALUES (?1, ?2, ?3)",
            params![blob_id.as_slice(), data, expires_at_s as i64],
        )?;
        Ok(())
    }

    pub fn get_blob(&self, blob_id: &[u8; 32]) -> Result<Option<Vec<u8>>, DropboxDbError> {
        Ok(self
            .conn
            .query_row(
                "SELECT data FROM blobs WHERE blob_id = ?1",
                params![blob_id.as_slice()],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn archive_tip(&self) -> Result<(u64, [u8; 32]), DropboxDbError> {
        let row: Option<(i64, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT seq, record_hash FROM archive_worm ORDER BY seq DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((seq, hash)) => {
                let arr: [u8; 32] = hash
                    .try_into()
                    .map_err(|_| DropboxDbError::Encoding("bad archive hash".to_string()))?;
                Ok((seq as u64, arr))
            }
            None => Ok((0, [0u8; 32])),
        }
    }

    pub fn append_archive_record(&self, rec: &WormArchiveRecord) -> Result<(), DropboxDbError> {
        let raw = cbor_encode(rec)?;
        self.conn.execute(
            "INSERT INTO archive_worm (seq, record_hash, record_cbor) VALUES (?1, ?2, ?3)",
            params![rec.seq as i64, rec.record_hash.as_slice(), raw],
        )?;
        Ok(())
    }

    pub fn list_archive_records(&self) -> Result<Vec<WormArchiveRecord>, DropboxDbError> {
        let mut stmt = self
            .conn
            .prepare("SELECT record_cbor FROM archive_worm ORDER BY seq ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            let bytes = row?;
            let rec: WormArchiveRecord = ciborium::from_reader(bytes.as_slice())
                .map_err(|e| DropboxDbError::Encoding(e.to_string()))?;
            out.push(rec);
        }
        Ok(out)
    }

    /// Garbage-collects expired frames, blobs, and spent blind passes.
    pub fn purge_expired(&self, now_s: u64) -> Result<(usize, usize, usize), DropboxDbError> {
        let frames = self.conn.execute(
            "DELETE FROM frames WHERE expires_at_s <= ?1",
            params![now_s as i64],
        )?;
        let blobs = self.conn.execute(
            "DELETE FROM blobs WHERE expires_at_s <= ?1",
            params![now_s as i64],
        )?;
        let passes = self.conn.execute(
            "DELETE FROM spent_passes WHERE expires_at_s <= ?1",
            params![now_s as i64],
        )?;
        Ok((frames, blobs, passes))
    }

    /// Returns aggregate zero-PII storage counters (never exposes mailbox IDs).
    pub fn stats(&self, now_s: u64) -> Result<DropboxDbStats, DropboxDbError> {
        let pending_frames: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM frames WHERE expires_at_s > ?1",
            params![now_s as i64],
            |r| r.get(0),
        )?;
        let expired_frames: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM frames WHERE expires_at_s <= ?1",
            params![now_s as i64],
            |r| r.get(0),
        )?;
        let (blob_count, blob_bytes): (i64, i64) = self.conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(data)), 0) FROM blobs",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let otk_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM otks", [], |r| r.get(0))?;
        let archive_records: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM archive_worm", [], |r| r.get(0))?;
        Ok(DropboxDbStats {
            pending_frames: pending_frames as u64,
            expired_frames: expired_frames as u64,
            blob_count: blob_count as u64,
            blob_bytes: blob_bytes as u64,
            otk_count: otk_count as u64,
            archive_records: archive_records as u64,
        })
    }

    pub fn vacuum(&self) -> Result<(), DropboxDbError> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")?;
        Ok(())
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DropboxDbStats {
    pub pending_frames: u64,
    pub expired_frames: u64,
    pub blob_count: u64,
    pub blob_bytes: u64,
    pub otk_count: u64,
    pub archive_records: u64,
}
