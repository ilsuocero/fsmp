//! Local MUA bridge daemon (`fsmp-bridge`): encrypted vault, full OHTTP/DNSSEC/KT
//! outbound & inbound pipeline, fail-closed SMTP (`550`), and stable-UID IMAP4rev1.

pub mod app_state;
pub mod config;
pub mod engine;
pub mod imap;
pub mod imap_server;
pub mod outbound;
pub mod poller;
pub mod serve;
pub mod smtp;
pub mod ui_api;
pub mod ui_api_admin;
pub mod ui_api_mail;
pub mod ui_server;
