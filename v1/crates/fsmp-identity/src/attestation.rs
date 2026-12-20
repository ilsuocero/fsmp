//! Domain manifests, root rotations, short-lived membership attestations,
//! device grants, revocations, pinning, and cryptographic trust statuses.

use fsmp_crypto::{
    cbor_encode, Ed25519Keypair, Ed25519PublicKey, Ed25519Signature, XWingPublicKey,
};
use serde::{Deserialize, Serialize};

use crate::IdentityError;

/// Hard maximum lifetime for `MembershipAttestation` (72 hours).
pub const MAX_ATTESTATION_TTL_S: u64 = 72 * 3600;
/// Maximum allowed clock skew for `issued_at_s`.
pub const MAX_CLOCK_SKEW_S: u64 = 300;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum DomainPolicy {
    OrgOnly,
    OpenProvider,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ComplianceMode {
    ModelA,
    ArchiveRequired,
}

/// Strictly derived from cryptographic verification—NEVER from address syntax.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SenderTrustStatus {
    VerifiedOrgDnssec {
        fqdn: String,
        attestation_expires_at_s: u64,
    },
    VerifiedOrgTofu {
        fqdn: String,
        attestation_expires_at_s: u64,
    },
    VerifiedOpenProvider {
        fqdn: String,
    },
    VerifiedOpenProviderTofu {
        fqdn: String,
    },
    VerifiedSelfCertifying {
        key_id: String,
    },
    Unverified {
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainManifest {
    pub fqdn: String,
    pub domain_root_pk: Ed25519PublicKey,
    pub directory_url: String,
    pub policy: DomainPolicy,
    pub compliance: ComplianceMode,
    pub archive_pk: Option<XWingPublicKey>,
    pub witnesses: Vec<Ed25519PublicKey>,
    pub witness_quorum: u8,
    pub seq: u64,
    pub issued_at_s: u64,
    pub sig: Ed25519Signature,
}

impl DomainManifest {
    pub fn verify(&self, expected_pk: &Ed25519PublicKey) -> Result<(), IdentityError> {
        if self.domain_root_pk != *expected_pk {
            return Err(IdentityError::PinMismatch(self.fqdn.clone()));
        }
        let msg = manifest_signing_bytes(self)?;
        expected_pk
            .verify(&msg, &self.sig)
            .map_err(|_| IdentityError::InvalidSignature)
    }

    pub fn sign(mut self, kp: &Ed25519Keypair) -> Result<Self, IdentityError> {
        self.domain_root_pk = kp.public_key();
        let msg = manifest_signing_bytes(&self)?;
        self.sig = kp.sign(&msg);
        Ok(self)
    }
}

fn manifest_signing_bytes(m: &DomainManifest) -> Result<Vec<u8>, IdentityError> {
    #[derive(Serialize)]
    struct Body<'a> {
        tag: &'static str,
        fqdn: &'a str,
        domain_root_pk: &'a Ed25519PublicKey,
        directory_url: &'a str,
        policy: DomainPolicy,
        compliance: ComplianceMode,
        archive_pk: &'a Option<XWingPublicKey>,
        witnesses: &'a [Ed25519PublicKey],
        witness_quorum: u8,
        seq: u64,
        issued_at_s: u64,
    }
    Ok(cbor_encode(&Body {
        tag: "FSMP-V1-DOMAIN-MANIFEST",
        fqdn: &m.fqdn,
        domain_root_pk: &m.domain_root_pk,
        directory_url: &m.directory_url,
        policy: m.policy,
        compliance: m.compliance,
        archive_pk: &m.archive_pk,
        witnesses: &m.witnesses,
        witness_quorum: m.witness_quorum,
        seq: m.seq,
        issued_at_s: m.issued_at_s,
    })?)
}

/// Dual-signed planned rotation of a domain's root key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DomainRootRotation {
    pub fqdn: String,
    pub old_root_pk: Ed25519PublicKey,
    pub new_root_pk: Ed25519PublicKey,
    pub seq: u64,
    pub rotated_at_s: u64,
    pub reason: String,
    pub sig_by_old_root: Ed25519Signature,
    pub sig_by_new_root: Ed25519Signature,
}

impl DomainRootRotation {
    fn signing_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        #[derive(Serialize)]
        struct Body<'a> {
            tag: &'static str,
            fqdn: &'a str,
            old_root_pk: &'a Ed25519PublicKey,
            new_root_pk: &'a Ed25519PublicKey,
            seq: u64,
            rotated_at_s: u64,
            reason: &'a str,
        }
        Ok(cbor_encode(&Body {
            tag: "FSMP-V1-DOMAIN-ROTATION",
            fqdn: &self.fqdn,
            old_root_pk: &self.old_root_pk,
            new_root_pk: &self.new_root_pk,
            seq: self.seq,
            rotated_at_s: self.rotated_at_s,
            reason: &self.reason,
        })?)
    }

    pub fn sign(
        fqdn: String,
        old_kp: &Ed25519Keypair,
        new_kp: &Ed25519Keypair,
        seq: u64,
        rotated_at_s: u64,
        reason: String,
    ) -> Result<Self, IdentityError> {
        let mut r = Self {
            fqdn,
            old_root_pk: old_kp.public_key(),
            new_root_pk: new_kp.public_key(),
            seq,
            rotated_at_s,
            reason,
            sig_by_old_root: Ed25519Signature([0u8; 64]),
            sig_by_new_root: Ed25519Signature([0u8; 64]),
        };
        let msg = r.signing_bytes()?;
        r.sig_by_old_root = old_kp.sign(&msg);
        r.sig_by_new_root = new_kp.sign(&msg);
        Ok(r)
    }

    pub fn verify(&self, pinned_old_pk: &Ed25519PublicKey) -> Result<(), IdentityError> {
        if self.old_root_pk != *pinned_old_pk {
            return Err(IdentityError::PinMismatch(self.fqdn.clone()));
        }
        let msg = self.signing_bytes()?;
        self.old_root_pk
            .verify(&msg, &self.sig_by_old_root)
            .map_err(|_| IdentityError::InvalidSignature)?;
        self.new_root_pk
            .verify(&msg, &self.sig_by_new_root)
            .map_err(|_| IdentityError::InvalidSignature)?;
        Ok(())
    }
}

/// Pinned domain trust anchor that refuses silent overwrite.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PinnedDomainAnchor {
    pub fqdn: String,
    pub root_pk: Ed25519PublicKey,
    pub compliance: ComplianceMode,
    pub archive_pk: Option<XWingPublicKey>,
    pub dnssec_verified: bool,
    pub pinned_at_s: u64,
}

impl PinnedDomainAnchor {
    /// Rejects any attempt to replace a pinned key without a dual-signed rotation.
    pub fn apply_rotation(
        &mut self,
        rotation: &DomainRootRotation,
        now_s: u64,
    ) -> Result<(), IdentityError> {
        if rotation.fqdn != self.fqdn {
            return Err(IdentityError::PinMismatch(rotation.fqdn.clone()));
        }
        rotation.verify(&self.root_pk)?;
        self.root_pk = rotation.new_root_pk;
        self.pinned_at_s = now_s;
        Ok(())
    }

    /// Rejects silent key swaps and forbids downgrading a DNSSEC-verified pin to TOFU.
    pub fn check_matches_resolved(
        &self,
        resolved_pk: &Ed25519PublicKey,
        dnssec_validated: bool,
    ) -> Result<(), IdentityError> {
        if self.dnssec_verified && !dnssec_validated {
            return Err(IdentityError::MissingDnssec(self.fqdn.clone()));
        }
        if self.root_pk != *resolved_pk {
            return Err(IdentityError::PinMismatch(self.fqdn.clone()));
        }
        Ok(())
    }
}

/// Short-lived employee membership proof (`<= 72h`) stapled inside mail envelopes.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MembershipAttestation {
    pub fqdn: String,
    pub address: String,
    pub user_root_pk: Ed25519PublicKey,
    pub issued_at_s: u64,
    pub expires_at_s: u64,
    pub serial: u64,
    pub sig_by_domain: Ed25519Signature,
}

impl MembershipAttestation {
    fn signing_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        #[derive(Serialize)]
        struct Body<'a> {
            tag: &'static str,
            fqdn: &'a str,
            address: &'a str,
            user_root_pk: &'a Ed25519PublicKey,
            issued_at_s: u64,
            expires_at_s: u64,
            serial: u64,
        }
        Ok(cbor_encode(&Body {
            tag: "FSMP-V1-MEMBERSHIP-ATTEST",
            fqdn: &self.fqdn,
            address: &self.address,
            user_root_pk: &self.user_root_pk,
            issued_at_s: self.issued_at_s,
            expires_at_s: self.expires_at_s,
            serial: self.serial,
        })?)
    }

    pub fn issue(
        domain_kp: &Ed25519Keypair,
        fqdn: String,
        address: String,
        user_root_pk: Ed25519PublicKey,
        issued_at_s: u64,
        expires_at_s: u64,
        serial: u64,
    ) -> Result<Self, IdentityError> {
        if expires_at_s <= issued_at_s || expires_at_s - issued_at_s > MAX_ATTESTATION_TTL_S {
            return Err(IdentityError::InvalidAttestation(
                "attestation lifetime must be 1..=72h".to_string(),
            ));
        }
        let mut att = Self {
            fqdn,
            address,
            user_root_pk,
            issued_at_s,
            expires_at_s,
            serial,
            sig_by_domain: Ed25519Signature([0u8; 64]),
        };
        let msg = att.signing_bytes()?;
        att.sig_by_domain = domain_kp.sign(&msg);
        Ok(att)
    }

    pub fn verify(
        &self,
        domain_pk: &Ed25519PublicKey,
        expected_address: &str,
        now_s: u64,
    ) -> Result<(), IdentityError> {
        if self.address != expected_address {
            return Err(IdentityError::InvalidAttestation(
                "attestation address mismatch".to_string(),
            ));
        }
        if self.expires_at_s <= self.issued_at_s
            || self.expires_at_s - self.issued_at_s > MAX_ATTESTATION_TTL_S
        {
            return Err(IdentityError::InvalidAttestation(
                "attestation exceeds max 72h lifetime".to_string(),
            ));
        }
        if now_s + MAX_CLOCK_SKEW_S < self.issued_at_s {
            return Err(IdentityError::InvalidAttestation(
                "attestation not yet valid".to_string(),
            ));
        }
        if now_s > self.expires_at_s {
            return Err(IdentityError::InvalidAttestation(
                "attestation expired".to_string(),
            ));
        }
        let msg = self.signing_bytes()?;
        domain_pk
            .verify(&msg, &self.sig_by_domain)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

/// Per-device authorization signed by offline `K_user_root`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceGrant {
    pub user_root_pk: Ed25519PublicKey,
    pub device_id: [u8; 16],
    pub device_sign_pk: Ed25519PublicKey,
    pub device_xwing_pk: XWingPublicKey,
    pub dropbox_url: String,
    pub issued_at_s: u64,
    pub expires_at_s: u64,
    pub sig_by_user_root: Ed25519Signature,
}

impl DeviceGrant {
    fn signing_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        #[derive(Serialize)]
        struct Body<'a> {
            tag: &'static str,
            user_root_pk: &'a Ed25519PublicKey,
            device_id: &'a [u8; 16],
            device_sign_pk: &'a Ed25519PublicKey,
            device_xwing_pk: &'a XWingPublicKey,
            dropbox_url: &'a str,
            issued_at_s: u64,
            expires_at_s: u64,
        }
        Ok(cbor_encode(&Body {
            tag: "FSMP-V1-DEVICE-GRANT",
            user_root_pk: &self.user_root_pk,
            device_id: &self.device_id,
            device_sign_pk: &self.device_sign_pk,
            device_xwing_pk: &self.device_xwing_pk,
            dropbox_url: &self.dropbox_url,
            issued_at_s: self.issued_at_s,
            expires_at_s: self.expires_at_s,
        })?)
    }

    pub fn issue(
        user_root_kp: &Ed25519Keypair,
        device_id: [u8; 16],
        device_sign_pk: Ed25519PublicKey,
        device_xwing_pk: XWingPublicKey,
        dropbox_url: String,
        issued_at_s: u64,
        expires_at_s: u64,
    ) -> Result<Self, IdentityError> {
        if expires_at_s <= issued_at_s {
            return Err(IdentityError::InvalidDeviceGrant(
                "expires_at_s must exceed issued_at_s".to_string(),
            ));
        }
        let mut g = Self {
            user_root_pk: user_root_kp.public_key(),
            device_id,
            device_sign_pk,
            device_xwing_pk,
            dropbox_url,
            issued_at_s,
            expires_at_s,
            sig_by_user_root: Ed25519Signature([0u8; 64]),
        };
        let msg = g.signing_bytes()?;
        g.sig_by_user_root = user_root_kp.sign(&msg);
        Ok(g)
    }

    pub fn verify(
        &self,
        expected_user_root: &Ed25519PublicKey,
        at_s: u64,
    ) -> Result<(), IdentityError> {
        if self.user_root_pk != *expected_user_root {
            return Err(IdentityError::InvalidDeviceGrant(
                "user_root_pk mismatch".to_string(),
            ));
        }
        if at_s > self.expires_at_s || at_s + MAX_CLOCK_SKEW_S < self.issued_at_s {
            return Err(IdentityError::InvalidDeviceGrant(
                "device grant outside validity window".to_string(),
            ));
        }
        let msg = self.signing_bytes()?;
        expected_user_root
            .verify(&msg, &self.sig_by_user_root)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RevokeDevice {
    pub user_root_pk: Ed25519PublicKey,
    pub device_id: [u8; 16],
    pub revoked_at_s: u64,
    pub sig_by_user_root: Ed25519Signature,
}

impl RevokeDevice {
    fn signing_bytes(&self) -> Result<Vec<u8>, IdentityError> {
        #[derive(Serialize)]
        struct Body<'a> {
            tag: &'static str,
            user_root_pk: &'a Ed25519PublicKey,
            device_id: &'a [u8; 16],
            revoked_at_s: u64,
        }
        Ok(cbor_encode(&Body {
            tag: "FSMP-V1-DEVICE-REVOKE",
            user_root_pk: &self.user_root_pk,
            device_id: &self.device_id,
            revoked_at_s: self.revoked_at_s,
        })?)
    }

    pub fn issue(
        user_root_kp: &Ed25519Keypair,
        device_id: [u8; 16],
        revoked_at_s: u64,
    ) -> Result<Self, IdentityError> {
        let mut r = Self {
            user_root_pk: user_root_kp.public_key(),
            device_id,
            revoked_at_s,
            sig_by_user_root: Ed25519Signature([0u8; 64]),
        };
        let msg = r.signing_bytes()?;
        r.sig_by_user_root = user_root_kp.sign(&msg);
        Ok(r)
    }

    pub fn verify(&self, expected_user_root: &Ed25519PublicKey) -> Result<(), IdentityError> {
        if self.user_root_pk != *expected_user_root {
            return Err(IdentityError::InvalidDeviceGrant(
                "user_root_pk mismatch".to_string(),
            ));
        }
        let msg = self.signing_bytes()?;
        expected_user_root
            .verify(&msg, &self.sig_by_user_root)
            .map_err(|_| IdentityError::InvalidSignature)
    }
}
