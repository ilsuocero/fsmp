//! Local MUA bridge daemon (`fsmp-bridge`): encrypted vault, full OHTTP/DNSSEC/KT
//! outbound & inbound pipeline, fail-closed SMTP (`550`), and stable-UID IMAP4rev1.

pub mod config;
pub mod engine;
pub mod imap;
pub mod imap_server;
pub mod outbound;
pub mod poller;
pub mod serve;
pub mod smtp;
