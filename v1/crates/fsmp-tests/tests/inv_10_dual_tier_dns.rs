//! Adversarial tests for dual-tier DNS trust (DNSSEC Gold vs 3-DoH TOFU Silver).

use fsmp_bridge::engine::process_inbound_frame;
use fsmp_crypto::Ed25519Keypair;
use fsmp_envelope::seal_frame;
use fsmp_identity::{
    ComplianceMode, DohResolver, DomainPolicy, IdentityError, MembershipAttestation,
    PinnedDomainAnchor, SenderTrustStatus,
};
use fsmp_tests::{make_device, make_mail_envelope, now_s};
use fsmp_vault::MailboxDb;

#[test]
fn inv_10_dual_tier_tofu_anti_downgrade_and_distinct_status() {
    // Multi-DoH TOFU mode requires >= 3 independent https:// endpoints.
    assert!(DohResolver::new(
        vec![
            "https://a.test/dns-query".into(),
            "https://b.test/dns-query".into(),
        ],
        false,
    )
    .is_err());
    assert!(DohResolver::new(
        vec![
            "https://a.test/dns-query".into(),
            "https://b.test/dns-query".into(),
            "http://c.test/dns-query".into(),
        ],
        false,
    )
    .is_err());
    assert!(DohResolver::new(
        vec![
            "https://a.test/dns-query".into(),
            "https://b.test/dns-query".into(),
            "https://c.test/dns-query".into(),
        ],
        false,
    )
    .is_ok());

    let now = now_s();
    let domain_kp = Ed25519Keypair::generate();
    let evil_kp = Ed25519Keypair::generate();
    let tofu_pin = PinnedDomainAnchor {
        fqdn: "narrasite.com".into(),
        root_pk: domain_kp.public_key(),
        compliance: ComplianceMode::ModelA,
        archive_pk: None,
        dnssec_verified: false,
        pinned_at_s: now,
    };
    assert!(tofu_pin
        .check_matches_resolved(&domain_kp.public_key(), false)
        .is_ok());
    assert!(matches!(
        tofu_pin.check_matches_resolved(&evil_kp.public_key(), false),
        Err(IdentityError::PinMismatch(_))
    ));
    let gold_pin = PinnedDomainAnchor {
        dnssec_verified: true,
        ..tofu_pin.clone()
    };
    assert!(matches!(
        gold_pin.check_matches_resolved(&domain_kp.public_key(), false),
        Err(IdentityError::MissingDnssec(_))
    ));

    // Distinct trust statuses for TOFU (never masquerades as DNSSEC).
    let alice_root = Ed25519Keypair::generate();
    let bob_root = Ed25519Keypair::generate();
    let (alice_dev, alice_grant) = make_device(&alice_root, 1, "http://dbx", now);
    let (mut bob_dev, _) = make_device(&bob_root, 2, "http://dbx", now);
    let att = MembershipAttestation::issue(
        &domain_kp,
        "narrasite.com".into(),
        "alice@narrasite.com.fsmp.alt".into(),
        alice_root.public_key(),
        now - 60,
        now + 3600,
        1,
    )
    .unwrap();
    let mut env = make_mail_envelope(
        "alice@narrasite.com.fsmp.alt",
        &alice_dev,
        alice_grant,
        vec!["bob@narrasite.com.fsmp.alt".into()],
        "TOFU",
        "Dual-tier check",
        now,
    );
    env.sender_membership = Some(att);
    env.sign_non_repudiable(&alice_dev.sign_kp).unwrap();
    let sealed = seal_frame(&bob_dev.mailbox_id, &bob_dev.spk.public_key(), None, &env).unwrap();
    let db = MailboxDb::open_in_memory(&[7u8; 32]).unwrap();

    let org_out = process_inbound_frame(
        &mut bob_dev,
        &db,
        &sealed.frame,
        Some(&tofu_pin),
        Some(DomainPolicy::OrgOnly),
        None,
        now,
    )
    .unwrap();
    assert!(matches!(
        org_out.message.trust_status,
        SenderTrustStatus::VerifiedOrgTofu { .. }
    ));

    let db2 = MailboxDb::open_in_memory(&[8u8; 32]).unwrap();
    let open_out = process_inbound_frame(
        &mut bob_dev,
        &db2,
        &sealed.frame,
        Some(&tofu_pin),
        Some(DomainPolicy::OpenProvider),
        Some(&alice_root.public_key()),
        now,
    )
    .unwrap();
    assert!(matches!(
        open_out.message.trust_status,
        SenderTrustStatus::VerifiedOpenProviderTofu { .. }
    ));
}
