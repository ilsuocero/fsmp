//! Encrypted persistence for ContactCards, pinned `user_root_pk`, and local OTK secrets.

use fsmp_crypto::{cbor_encode, Ed25519PublicKey};
use fsmp_identity::ContactCard;
use rusqlite::{params, OptionalExtension};
use zeroize::Zeroizing;

use crate::{MailboxDb, VaultError};

impl MailboxDb {
    pub fn put_contact_card(&self, key_id: &str, card: &ContactCard) -> Result<(), VaultError> {
        let pt = cbor_encode(card)?;
        let (nonce, ct) = self.encrypt_row(key_id.as_bytes(), &pt)?;
        self.conn.execute(
            "INSERT INTO contact_cards (key_id, nonce, ciphertext) VALUES (?1, ?2, ?3)
             ON CONFLICT(key_id) DO UPDATE SET nonce = excluded.nonce, ciphertext = excluded.ciphertext",
            params![key_id, nonce, ct],
        )?;
        Ok(())
    }

    pub fn get_contact_card(&self, key_id: &str) -> Result<Option<ContactCard>, VaultError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM contact_cards WHERE key_id = ?1",
                params![key_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((nonce, ct)) => {
                let pt = self.decrypt_row(key_id.as_bytes(), &nonce, &ct)?;
                let card: ContactCard = ciborium::from_reader(pt.as_slice())
                    .map_err(|e| VaultError::Encoding(e.to_string()))?;
                Ok(Some(card))
            }
            None => Ok(None),
        }
    }

    pub fn put_user_root_pin(
        &self,
        subject_hash: &[u8; 32],
        user_root_pk: &Ed25519PublicKey,
    ) -> Result<(), VaultError> {
        let (nonce, ct) = self.encrypt_row(subject_hash, user_root_pk.as_bytes())?;
        self.conn.execute(
            "INSERT INTO user_root_pins (subject_hash, nonce, ciphertext) VALUES (?1, ?2, ?3)
             ON CONFLICT(subject_hash) DO UPDATE SET nonce = excluded.nonce, ciphertext = excluded.ciphertext",
            params![subject_hash.as_slice(), nonce, ct],
        )?;
        Ok(())
    }

    pub fn get_user_root_pin(
        &self,
        subject_hash: &[u8; 32],
    ) -> Result<Option<Ed25519PublicKey>, VaultError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM user_root_pins WHERE subject_hash = ?1",
                params![subject_hash.as_slice()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((nonce, ct)) => {
                let pt = self.decrypt_row(subject_hash, &nonce, &ct)?;
                Ok(Some(Ed25519PublicKey::from_slice(&pt)?))
            }
            None => Ok(None),
        }
    }

    pub fn put_otk_secret(&self, otk_id: u64, xwing_sk: &[u8]) -> Result<(), VaultError> {
        let aad = otk_id.to_le_bytes();
        let (nonce, ct) = self.encrypt_row(&aad, xwing_sk)?;
        self.conn.execute(
            "INSERT INTO otk_secrets (otk_id, nonce, ciphertext) VALUES (?1, ?2, ?3)
             ON CONFLICT(otk_id) DO UPDATE SET nonce = excluded.nonce, ciphertext = excluded.ciphertext",
            params![otk_id as i64, nonce, ct],
        )?;
        Ok(())
    }

    pub fn list_otk_ids(&self) -> Result<Vec<u64>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT otk_id FROM otk_secrets ORDER BY otk_id ASC")?;
        let ids = stmt
            .query_map([], |r| Ok(r.get::<_, i64>(0)? as u64))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ids)
    }

    pub fn peek_otk_secret(&self, otk_id: u64) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .conn
            .query_row(
                "SELECT nonce, ciphertext FROM otk_secrets WHERE otk_id = ?1",
                params![otk_id as i64],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((nonce, ct)) => {
                let aad = otk_id.to_le_bytes();
                let pt = self.decrypt_row(&aad, &nonce, &ct)?;
                Ok(Some(Zeroizing::new(pt)))
            }
            None => Ok(None),
        }
    }

    pub fn delete_otk_secret(&self, otk_id: u64) -> Result<bool, VaultError> {
        let changed = self.conn.execute(
            "DELETE FROM otk_secrets WHERE otk_id = ?1",
            params![otk_id as i64],
        )?;
        Ok(changed > 0)
    }

    pub fn list_contact_cards(&self) -> Result<Vec<ContactCard>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT key_id, nonce, ciphertext FROM contact_cards ORDER BY key_id ASC")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (key_id, nonce, ct) = row?;
            let pt = self.decrypt_row(key_id.as_bytes(), &nonce, &ct)?;
            let card: ContactCard = ciborium::from_reader(pt.as_slice())
                .map_err(|e| VaultError::Encoding(e.to_string()))?;
            out.push(card);
        }
        Ok(out)
    }

    pub fn list_pinned_anchors(
        &self,
    ) -> Result<Vec<fsmp_identity::PinnedDomainAnchor>, VaultError> {
        let mut stmt = self
            .conn
            .prepare("SELECT fqdn, nonce, ciphertext FROM pinned_anchors ORDER BY fqdn ASC")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (fqdn, nonce, ct) = row?;
            let pt = self.decrypt_row(fqdn.as_bytes(), &nonce, &ct)?;
            let anchor: fsmp_identity::PinnedDomainAnchor = ciborium::from_reader(pt.as_slice())
                .map_err(|e| VaultError::Encoding(e.to_string()))?;
            out.push(anchor);
        }
        Ok(out)
    }
}
