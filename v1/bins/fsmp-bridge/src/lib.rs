//! Local MUA bridge daemon (`fsmp-bridge`): encrypted vault, fail-closed
//! `.fsmp.alt` SMTP (`550` on legacy addresses), and stable-UID IMAP.

pub mod engine;
pub mod imap;
pub mod smtp;
