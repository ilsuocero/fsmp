//! Encrypted-at-rest local vault and persistent mailbox database with stable IMAP UIDs.

pub mod cipher_store;
pub mod contacts_db;
pub mod mailbox_db;

use thiserror::Error;

pub use cipher_store::{read_encrypted_file, write_encrypted_file, EncryptedVaultFile};
pub use mailbox_db::{MailboxDb, StoredAttachment, StoredMessage};

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("crypto error: {0}")]
    Crypto(#[from] fsmp_crypto::CryptoError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("encoding error: {0}")]
    Encoding(String),
    #[error("vault decryption failed")]
    DecryptFailed,
}
