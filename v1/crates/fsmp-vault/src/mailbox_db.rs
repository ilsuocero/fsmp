//! Encrypted SQLite mailbox store with strictly monotonic persistent IMAP UIDs.

use std::path::Path;

use fsmp_crypto::{cbor_encode, derive_key, open_xchacha, random_bytes, seal_xchacha, NONCE_SIZE};
use fsmp_identity::{PinnedDomainAnchor, SenderTrustStatus};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::VaultError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredAttachment {
    pub blob_id: [u8; 32],
    pub filename: String,
    pub mime_type: String,
    pub plain_size: u64,
    pub total_chunks: u32,
    pub content_key: [u8; 32],
    #[serde(default)]
    pub dropbox_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredMessage {
    pub msg_id: [u8; 16],
    pub folder: String,
    pub from: String,
    pub to: Vec<String>,
    pub cc: Vec<String>,
    pub subject: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub body_text: String,
    pub body_html: Option<String>,
    #[serde(default)]
    pub attachments: Vec<StoredAttachment>,
    pub sent_at_s: u64,
    pub trust_status: SenderTrustStatus,
    pub read: bool,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct MailboxDb {
    #[zeroize(skip)]
    pub(crate) conn: Connection,
    db_key: [u8; 32],
}

impl MailboxDb {
    pub fn open(path: &Path, master_key: &[u8; 32]) -> Result<Self, VaultError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000;")?;
        let db = Self {
            conn,
            db_key: derive_key("FSMP-V1-MAILBOX-DB-KEY", master_key),
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn open_in_memory(master_key: &[u8; 32]) -> Result<Self, VaultError> {
        let conn = Connection::open_in_memory()?;
        let db = Self {
            conn,
            db_key: derive_key("FSMP-V1-MAILBOX-DB-KEY", master_key),
        };
        db.init_schema()?;
        Ok(db)
    }

    fn init_schema(&self) -> Result<(), VaultError> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS messages (
                imap_uid INTEGER PRIMARY KEY AUTOINCREMENT,
                msg_id BLOB NOT NULL UNIQUE,
                folder TEXT NOT NULL,
                deleted INTEGER NOT NULL DEFAULT 0,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pinned_anchors (
                fqdn TEXT PRIMARY KEY,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS secrets (
                name TEXT PRIMARY KEY,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS contact_cards (
                key_id TEXT PRIMARY KEY,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS user_root_pins (
                subject_hash BLOB PRIMARY KEY,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS otk_secrets (
                otk_id INTEGER PRIMARY KEY,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL
            );",
        )?;
        Ok(())
    }

    pub(crate) fn encrypt_row(
        &self,
        aad: &[u8],
        pt: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>), VaultError> {
        let nonce = random_bytes::<NONCE_SIZE>();
        let ct = seal_xchacha(&self.db_key, &nonce, pt, aad)?;
        Ok((nonce.to_vec(), ct))
    }

    pub(crate) fn decrypt_row(
        &self,
        aad: &[u8],
        nonce: &[u8],
        ct: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let nonce_arr: [u8; NONCE_SIZE] =
            nonce.try_into().map_err(|_| VaultError::DecryptFailed)?;
        open_xchacha(&self.db_key, &nonce_arr, ct, aad).map_err(|_| VaultError::DecryptFailed)
    }

    /// Inserts an encrypted message and returns its permanently stable `imap_uid`.
    pub fn insert_message(&self, msg: &StoredMessage) -> Result<i64, VaultError> {
        let pt = cbor_encode(msg)?;
        let (nonce, ct) = self.encrypt_row(&msg.msg_id, &pt)?;
        self.conn.execute(
            "INSERT INTO messages (msg_id, folder, deleted, nonce, ciphertext) VALUES (?1, ?2, 0, ?3, ?4)",
            params![msg.msg_id.as_slice(), msg.folder, nonce, ct],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn list_folder(&self, folder: &str) -> Result<Vec<(i64, StoredMessage)>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT imap_uid, msg_id, nonce, ciphertext FROM messages WHERE folder = ?1 ORDER BY imap_uid ASC",
        )?;
        let rows = stmt.query_map(params![folder], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (uid, msg_id, nonce, ct) = row?;
            let pt = self.decrypt_row(&msg_id, &nonce, &ct)?;
            let msg: StoredMessage = ciborium::from_reader(pt.as_slice())
                .map_err(|e| VaultError::Encoding(e.to_string()))?;
            out.push((uid, msg));
        }
        Ok(out)
    }

    pub fn list_folder_with_flags(
        &self,
        folder: &str,
    ) -> Result<Vec<(i64, StoredMessage, bool)>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT imap_uid, msg_id, deleted, nonce, ciphertext FROM messages WHERE folder = ?1 ORDER BY imap_uid ASC",
        )?;
        let rows = stmt.query_map(params![folder], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, i64>(2)? != 0,
                r.get::<_, Vec<u8>>(3)?,
                r.get::<_, Vec<u8>>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (uid, msg_id, deleted, nonce, ct) = row?;
            let pt = self.decrypt_row(&msg_id, &nonce, &ct)?;
            let msg: StoredMessage = ciborium::from_reader(pt.as_slice())
                .map_err(|e| VaultError::Encoding(e.to_string()))?;
            out.push((uid, msg, deleted));
        }
        Ok(out)
    }

    pub fn get_message_by_uid(
        &self,
        uid: i64,
    ) -> Result<Option<(StoredMessage, bool)>, VaultError> {
        type MsgRow = (Vec<u8>, i64, Vec<u8>, Vec<u8>);
        let row: Option<MsgRow> = self
            .conn
            .query_row(
                "SELECT msg_id, deleted, nonce, ciphertext FROM messages WHERE imap_uid = ?1",
                params![uid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        match row {
            Some((msg_id, deleted, nonce, ct)) => {
                let pt = self.decrypt_row(&msg_id, &nonce, &ct)?;
                let msg: StoredMessage = ciborium::from_reader(pt.as_slice())
                    .map_err(|e| VaultError::Encoding(e.to_string()))?;
                Ok(Some((msg, deleted != 0)))
            }
            None => Ok(None),
        }
    }

    pub fn set_read_flag(&self, uid: i64, read: bool) -> Result<bool, VaultError> {
        let Some((mut msg, _)) = self.get_message_by_uid(uid)? else {
            return Ok(false);
        };
        msg.read = read;
        let pt = cbor_encode(&msg)?;
        let (nonce, ct) = self.encrypt_row(&msg.msg_id, &pt)?;
        let changed = self.conn.execute(
            "UPDATE messages SET nonce = ?1, ciphertext = ?2 WHERE imap_uid = ?3",
            params![nonce, ct, uid],
        )?;
        Ok(changed > 0)
    }

    pub fn update_message_content(
        &self,
        uid: i64,
        body_text: String,
        attachments: Vec<StoredAttachment>,
    ) -> Result<bool, VaultError> {
        let Some((mut msg, _)) = self.get_message_by_uid(uid)? else {
            return Ok(false);
        };
        msg.body_text = body_text;
        msg.attachments = attachments;
        let pt = cbor_encode(&msg)?;
        let (nonce, ct) = self.encrypt_row(&msg.msg_id, &pt)?;
        let changed = self.conn.execute(
            "UPDATE messages SET nonce = ?1, ciphertext = ?2 WHERE imap_uid = ?3",
            params![nonce, ct, uid],
        )?;
        Ok(changed > 0)
    }

    pub fn set_deleted_flag(&self, uid: i64, deleted: bool) -> Result<bool, VaultError> {
        let changed = self.conn.execute(
            "UPDATE messages SET deleted = ?1 WHERE imap_uid = ?2",
            params![if deleted { 1i64 } else { 0i64 }, uid],
        )?;
        Ok(changed > 0)
    }

    pub fn expunge_deleted(&self, folder: &str) -> Result<Vec<i64>, VaultError> {
        let mut stmt = self.conn.prepare(
            "SELECT imap_uid FROM messages WHERE folder = ?1 AND deleted = 1 ORDER BY imap_uid ASC",
        )?;
        let uids: Vec<i64> = stmt
            .query_map(params![folder], |r| r.get::<_, i64>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        self.conn.execute(
            "DELETE FROM messages WHERE folder = ?1 AND deleted = 1",
            params![folder],
        )?;
        Ok(uids)
    }

    pub fn update_folder(&self, uid: i64, folder: &str) -> Result<bool, VaultError> {
        let Some((mut msg, _)) = self.get_message_by_uid(uid)? else {
            return Ok(false);
        };
        msg.folder = folder.to_string();
        let pt = cbor_encode(&msg)?;
        let (nonce, ct) = self.encrypt_row(&msg.msg_id, &pt)?;
        let changed = self.conn.execute(
            "UPDATE messages SET folder = ?1, nonce = ?2, ciphertext = ?3 WHERE imap_uid = ?4",
            params![folder, nonce, ct, uid],
        )?;
        Ok(changed > 0)
    }

    pub fn update_message_status(
        &self,
        uid: i64,
        folder: &str,
        trust_status: SenderTrustStatus,
        attachments: Option<Vec<StoredAttachment>>,
    ) -> Result<bool, VaultError> {
        let Some((mut msg, _)) = self.get_message_by_uid(uid)? else {
            return Ok(false);
        };
        msg.folder = folder.to_string();
        msg.trust_status = trust_status;
        if let Some(atts) = attachments {
            msg.attachments = atts;
        }
        let pt = cbor_encode(&msg)?;
        let (nonce, ct) = self.encrypt_row(&msg.msg_id, &pt)?;
        let changed = self.conn.execute(
            "UPDATE messages SET folder = ?1, nonce = ?2, ciphertext = ?3 WHERE imap_uid = ?4",
            params![folder, nonce, ct, uid],
        )?;
        Ok(changed > 0)
    }

    pub fn count_folder(&self, folder: &str) -> Result<i64, VaultError> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM messages WHERE folder = ?1",
            params![folder],
            |r| r.get(0),
        )?)
    }

    pub fn delete_by_uid(&self, uid: i64) -> Result<bool, VaultError> {
        let changed = self
            .conn
            .execute("DELETE FROM messages WHERE imap_uid = ?1", params![uid])?;
        Ok(changed > 0)
    }

    pub fn put_pinned_anchor(&self, anchor: &PinnedDomainAnchor) -> Result<(), VaultError> {
        let pt = cbor_encode(anchor)?;
        let (nonce, ct) = self.encrypt_row(anchor.fqdn.as_bytes(), &pt)?;
        self.conn.execute(
            "INSERT INTO pinned_anchors (fqdn, nonce, ciphertext) VALUES (?1, ?2, ?3)
             ON CONFLICT(fqdn) DO UPDATE SET nonce = excluded.nonce, ciphertext = excluded.ciphertext",
            params![anchor.fqdn, nonce, ct],
        )?;
        Ok(())
    }

    pub fn get_pinned_anchor(&self, fqdn: &str) -> Result<Option<PinnedDomainAnchor>, VaultError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM pinned_anchors WHERE fqdn = ?1",
                params![fqdn],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((nonce, ct)) => {
                let pt = self.decrypt_row(fqdn.as_bytes(), &nonce, &ct)?;
                let anchor: PinnedDomainAnchor = ciborium::from_reader(pt.as_slice())
                    .map_err(|e| VaultError::Encoding(e.to_string()))?;
                Ok(Some(anchor))
            }
            None => Ok(None),
        }
    }

    pub fn put_secret(&self, name: &str, value: &[u8]) -> Result<(), VaultError> {
        let (nonce, ct) = self.encrypt_row(name.as_bytes(), value)?;
        self.conn.execute(
            "INSERT INTO secrets (name, nonce, ciphertext) VALUES (?1, ?2, ?3)
             ON CONFLICT(name) DO UPDATE SET nonce = excluded.nonce, ciphertext = excluded.ciphertext",
            params![name, nonce, ct],
        )?;
        Ok(())
    }

    pub fn get_secret(&self, name: &str) -> Result<Option<Vec<u8>>, VaultError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM secrets WHERE name = ?1",
                params![name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((nonce, ct)) => Ok(Some(self.decrypt_row(name.as_bytes(), &nonce, &ct)?)),
            None => Ok(None),
        }
    }
}
