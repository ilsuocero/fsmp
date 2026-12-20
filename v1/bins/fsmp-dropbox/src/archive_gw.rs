//! Fail-closed Org Archive Gateway configuration for Model B domains.

use fsmp_crypto::{Ed25519Keypair, XWingKeypair};

#[derive(Clone)]
pub struct ArchiveGatewayConfig {
    pub org_fqdn: String,
    pub archive_kp: XWingKeypair,
    pub gateway_sign_kp: Ed25519Keypair,
}
