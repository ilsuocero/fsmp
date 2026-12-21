//! Local MUA bridge daemon (`fsmp-bridge`): encrypted vault, full OHTTP/DNSSEC/KT
//! outbound & inbound pipeline, fail-closed SMTP (`550`), and stable-UID IMAP4rev1.

pub mod app_state;
pub mod attachments;
pub mod config;
pub mod engine;
pub mod imap;
pub mod imap_cmds;
pub mod imap_server;
pub mod mime;
pub mod outbound;
pub mod outbox;
pub mod pairing_crypto;
pub mod poller;
pub mod serve;
pub mod smtp;
pub mod ui_api;
pub mod ui_api_attachments;
pub mod ui_api_mail;
pub mod ui_api_pairing;
pub mod ui_api_pairing_rx;
pub mod ui_api_recovery;
pub mod ui_api_recovery_vss;
pub mod ui_daemon;
pub mod ui_server;
