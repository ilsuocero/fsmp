//! SQLite checkpoint persistence for `fsmp-witness`.

use std::path::Path;

use fsmp_crypto::cbor_encode;
use fsmp_kt::SignedTreeHead;
use rusqlite::{params, Connection, OptionalExtension};

#[derive(Debug, thiserror::Error)]
pub enum WitnessDbError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("crypto: {0}")]
    Crypto(#[from] fsmp_crypto::CryptoError),
    #[error("encoding: {0}")]
    Encoding(String),
}

pub struct WitnessDb {
    conn: Connection,
}

impl WitnessDb {
    pub fn open(path: &Path) -> Result<Self, WitnessDbError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, WitnessDbError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, WitnessDbError> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS checkpoints (
                domain TEXT PRIMARY KEY,
                sth_cbor BLOB NOT NULL
            );",
        )?;
        Ok(Self { conn })
    }

    pub fn get_checkpoint(&self, domain: &str) -> Result<Option<SignedTreeHead>, WitnessDbError> {
        let raw: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT sth_cbor FROM checkpoints WHERE domain = ?1",
                params![domain],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(bytes) => Ok(Some(
                ciborium::from_reader(bytes.as_slice())
                    .map_err(|e| WitnessDbError::Encoding(e.to_string()))?,
            )),
            None => Ok(None),
        }
    }

    pub fn put_checkpoint(&self, sth: &SignedTreeHead) -> Result<(), WitnessDbError> {
        let raw = cbor_encode(sth)?;
        self.conn.execute(
            "INSERT INTO checkpoints (domain, sth_cbor) VALUES (?1, ?2)
             ON CONFLICT(domain) DO UPDATE SET sth_cbor = excluded.sth_cbor",
            params![sth.domain, raw],
        )?;
        Ok(())
    }

    pub fn count_checkpoints(&self) -> Result<u64, WitnessDbError> {
        let n: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM checkpoints", [], |r| r.get(0))?;
        Ok(n as u64)
    }
}
