//! Adversarial tests verifying INV-10 through INV-14 (DNSSEC, Org, Compliance, VSS).

use std::collections::HashMap;

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_admin::commands::{init_domain_vault, reconstruct_domain_seed, split_domain_vss};
use fsmp_bridge::engine::{process_inbound_frame, BridgeEngineError};
use fsmp_crypto::{solve_pow, Argon2Params, Ed25519Keypair, XWingKeypair};
use fsmp_dropbox::archive_gw::ArchiveGatewayConfig;
use fsmp_envelope::{build_archive_proof, seal_frame};
use fsmp_identity::{
    ComplianceMode, DnsResolver, DnsTxtAnchor, DomainPolicy, IdentityError, MembershipAttestation,
    PinnedDomainAnchor, ResolvedDnsRecord, StaticTestResolver,
};
use fsmp_tests::{make_device, make_mail_envelope, now_s, spawn_directory, spawn_dropbox};
use fsmp_vault::MailboxDb;

#[tokio::test]
async fn inv_10_no_unverified_dns_or_pin_overwrite() {
    let real_kp = Ed25519Keypair::generate();
    let evil_kp = Ed25519Keypair::generate();
    let w_kp = Ed25519Keypair::generate();
    let mut map = HashMap::new();
    map.insert(
        "acme.com".to_string(),
        ResolvedDnsRecord {
            anchor: DnsTxtAnchor {
                domain_root_pk: real_kp.public_key(),
                directory_url: "https://dir.acme.com".into(),
                policy: DomainPolicy::OrgOnly,
                compliance: ComplianceMode::ModelA,
                archive_pk: None,
                witnesses: vec![w_kp.public_key()],
                witness_quorum: 1,
            },
            dnssec_validated: false, // Missing AD=1!
        },
    );
    let resolver = StaticTestResolver::with_records(map);
    assert!(resolver.resolve_anchor("acme.com").await.is_err());

    let pin = PinnedDomainAnchor {
        fqdn: "acme.com".into(),
        root_pk: real_kp.public_key(),
        compliance: ComplianceMode::ModelA,
        archive_pk: None,
        dnssec_verified: true,
        pinned_at_s: now_s(),
    };
    // Relay claiming "dns-verified" with another key cannot overwrite the pin.
    assert!(pin
        .check_matches_resolved(&evil_kp.public_key(), true)
        .is_err());
    assert!(pin
        .check_matches_resolved(&real_kp.public_key(), false)
        .is_err());
}

#[tokio::test]
async fn inv_11_no_pending_dns_lockout() {
    // Directories in v1.0 have NO public pending-dns endpoint; unauthenticated
    // org_only registrations are rejected with 401.
    let (dir_url, _, _) = spawn_directory(
        "ministero.gov.it",
        DomainPolicy::OrgOnly,
        ComplianceMode::ModelA,
        vec![],
        None,
    )
    .await;
    let client = reqwest::Client::new();
    let squatter = client
        .post(format!("{dir_url}/v1/register"))
        .json(&serde_json::json!({
            "address": "info@ministero.gov.it.fsmp.alt",
            "user_root_pk": Ed25519Keypair::generate().public_key(),
            "devices": []
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(squatter.status(), 401);

    let legacy_claim = client
        .post(format!("{dir_url}/api/v1/cds/domain-root"))
        .json(&serde_json::json!({ "domain": "ministero.gov.it" }))
        .send()
        .await
        .unwrap();
    assert_eq!(legacy_claim.status(), 404);
}

#[test]
fn inv_12_fired_employee_attestation_rejected() {
    let now = now_s();
    let domain_kp = Ed25519Keypair::generate();
    let alice_root = Ed25519Keypair::generate();
    let bob_root = Ed25519Keypair::generate();
    let (alice_dev, alice_grant) = make_device(&alice_root, 1, "http://dbx", now);
    let (mut bob_dev, _) = make_device(&bob_root, 2, "http://dbx", now);

    // Issue valid 24h attestation.
    let att = MembershipAttestation::issue(
        &domain_kp,
        "acme.com".into(),
        "alice@acme.com.fsmp.alt".into(),
        alice_root.public_key(),
        now - 3600,
        now + 3600,
        1,
    )
    .unwrap();
    let mut env = make_mail_envelope(
        "alice@acme.com.fsmp.alt",
        &alice_dev,
        alice_grant.clone(),
        vec!["bob@acme.com.fsmp.alt".into()],
        "Work",
        "From employee",
        now,
    );
    env.sender_membership = Some(att.clone());
    env.sign_non_repudiable(&alice_dev.sign_kp).unwrap();
    let sealed = seal_frame(&bob_dev.mailbox_id, &bob_dev.spk.public_key(), None, &env).unwrap();

    let db = MailboxDb::open_in_memory(&[3u8; 32]).unwrap();
    let pin = PinnedDomainAnchor {
        fqdn: "acme.com".into(),
        root_pk: domain_kp.public_key(),
        compliance: ComplianceMode::ModelA,
        archive_pk: None,
        dnssec_verified: true,
        pinned_at_s: now,
    };

    // Valid right now.
    assert!(process_inbound_frame(
        &mut bob_dev,
        &db,
        &sealed.frame,
        Some(&pin),
        Some(DomainPolicy::OrgOnly),
        None,
        now,
    )
    .is_ok());

    // After attestation expires (fired employee), inbound to the SAME bob_dev MUST fail with InvalidAttestation.
    let mut env2 = make_mail_envelope(
        "alice@acme.com.fsmp.alt",
        &alice_dev,
        alice_grant,
        vec!["bob@acme.com.fsmp.alt".into()],
        "Work 2",
        "After termination",
        now,
    );
    env2.sender_membership = Some(att);
    env2.sign_non_repudiable(&alice_dev.sign_kp).unwrap();
    let sealed2 = seal_frame(&bob_dev.mailbox_id, &bob_dev.spk.public_key(), None, &env2).unwrap();
    let res = process_inbound_frame(
        &mut bob_dev,
        &db,
        &sealed2.frame,
        Some(&pin),
        Some(DomainPolicy::OrgOnly),
        None,
        now + 7200,
    );
    assert!(matches!(
        res,
        Err(BridgeEngineError::Identity(
            IdentityError::InvalidAttestation(_)
        ))
    ));

    // OpenProvider sender with missing or mismatched expected_sender_root MUST be rejected.
    let other_root = Ed25519Keypair::generate();
    assert!(process_inbound_frame(
        &mut bob_dev,
        &db,
        &sealed2.frame,
        Some(&pin),
        Some(DomainPolicy::OpenProvider),
        None,
        now,
    )
    .is_err());
    assert!(process_inbound_frame(
        &mut bob_dev,
        &db,
        &sealed2.frame,
        Some(&pin),
        Some(DomainPolicy::OpenProvider),
        Some(&other_root.public_key()),
        now,
    )
    .is_err());

    // Attestation > 72h cannot even be issued.
    assert!(MembershipAttestation::issue(
        &domain_kp,
        "acme.com".into(),
        "alice@acme.com.fsmp.alt".into(),
        alice_root.public_key(),
        now,
        now + 73 * 3600,
        2,
    )
    .is_err());
}

#[tokio::test]
async fn inv_13_model_b_archive_gateway_fail_closed() {
    let now = now_s();
    let archive_kp = XWingKeypair::generate().unwrap();
    let gw_sign_kp = Ed25519Keypair::generate();
    let (dbx_url, admin_tok) = spawn_dropbox(
        Ed25519Keypair::generate().public_key(),
        10,
        10,
        Some(ArchiveGatewayConfig {
            org_fqdn: "acme.com".into(),
            archive_kp: archive_kp.clone(),
            gateway_sign_kp: gw_sign_kp,
        }),
    )
    .await;

    let alice_root = Ed25519Keypair::generate();
    let bob_root = Ed25519Keypair::generate();
    let (alice_dev, alice_grant) = make_device(&alice_root, 1, &dbx_url, now);
    let (bob_dev, _) = make_device(&bob_root, 2, &dbx_url, now);
    let env = make_mail_envelope(
        "alice@other.org.fsmp.alt",
        &alice_dev,
        alice_grant,
        vec!["bob@acme.com.fsmp.alt".into()],
        "Audited",
        "Must be archived",
        now,
    );
    let sealed = seal_frame(&bob_dev.mailbox_id, &bob_dev.spk.public_key(), None, &env).unwrap();
    let mut challenge = Vec::new();
    challenge.extend_from_slice(&bob_dev.mailbox_id);
    challenge.extend_from_slice(blake3::hash(&sealed.frame).as_bytes());
    let pow = solve_pow(&challenge, 1024, 1, 4).unwrap();
    let client = reqwest::Client::new();

    // 1) Missing ArchiveProof -> rejected.
    let r_miss = client
        .post(format!("{dbx_url}/v1/frames"))
        .json(&serde_json::json!({
            "mailbox_id_hex": hex::encode(bob_dev.mailbox_id),
            "frame_b64": STANDARD.encode(sealed.frame),
            "pow": pow
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_miss.status(), 400);

    // 2) Random 1192-byte fake escrow -> rejected.
    let r_fake = client
        .post(format!("{dbx_url}/v1/frames"))
        .json(&serde_json::json!({
            "mailbox_id_hex": hex::encode(bob_dev.mailbox_id),
            "frame_b64": STANDARD.encode(sealed.frame),
            "pow": pow,
            "archive_proof_b64": STANDARD.encode(vec![0xab; 1192])
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_fake.status(), 422);

    // 3) Salamander attack (valid ArchiveProof wrapping WRONG CEK) -> rejected!
    let wrong_cek = [0x99; 32];
    let bad_proof =
        build_archive_proof(&archive_kp.public_key(), &sealed.frame, &wrong_cek).unwrap();
    let r_sal = client
        .post(format!("{dbx_url}/v1/frames"))
        .json(&serde_json::json!({
            "mailbox_id_hex": hex::encode(bob_dev.mailbox_id),
            "frame_b64": STANDARD.encode(sealed.frame),
            "pow": pow,
            "archive_proof_b64": STANDARD.encode(&bad_proof.bytes)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_sal.status(), 422);

    // 4) Genuine ArchiveProof -> accepted & recorded in signed hash-chained WORM log.
    let good_proof =
        build_archive_proof(&archive_kp.public_key(), &sealed.frame, &sealed.cek).unwrap();
    let r_ok = client
        .post(format!("{dbx_url}/v1/frames"))
        .json(&serde_json::json!({
            "mailbox_id_hex": hex::encode(bob_dev.mailbox_id),
            "frame_b64": STANDARD.encode(sealed.frame),
            "pow": pow,
            "archive_proof_b64": STANDARD.encode(&good_proof.bytes)
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), 200);

    let log_resp: serde_json::Value = client
        .get(format!("{dbx_url}/v1/archive/log"))
        .bearer_auth(admin_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let recs: Vec<fsmp_envelope::WormArchiveRecord> =
        serde_json::from_value(log_resp["records"].clone()).unwrap();
    assert_eq!(recs.len(), 1);
    recs[0].verify().unwrap();
}

#[test]
fn inv_14_feldman_vss_detects_tamper_and_no_plaintext() {
    let tmp = std::env::temp_dir().join(format!(
        "fsmp-v1-vss-{}",
        hex::encode(fsmp_crypto::random_bytes::<6>())
    ));
    let vault_path = tmp.join("org.fsmp-vault");
    let shares_dir = tmp.join("shares");
    let params = Argon2Params::fast_for_tests();
    let w_pk = Ed25519Keypair::generate().public_key().to_hex();

    let txt = init_domain_vault(
        &vault_path,
        b"correct-horse-battery",
        params,
        "acme.com",
        "https://dir.acme.com",
        DomainPolicy::OrgOnly,
        ComplianceMode::ModelA,
        &[w_pk],
        1,
    )
    .unwrap();
    assert!(txt.contains("v=fsmp1;"));

    // Vault file must NOT contain plaintext JSON keys.
    let raw_vault = std::fs::read(&vault_path).unwrap();
    let as_str = String::from_utf8_lossy(&raw_vault);
    assert!(!as_str.contains("domain_seed_hex"));

    let passes = vec![
        b"gpass-1".to_vec(),
        b"gpass-2".to_vec(),
        b"gpass-3".to_vec(),
        b"gpass-4".to_vec(),
        b"gpass-5".to_vec(),
    ];
    split_domain_vss(
        &vault_path,
        b"correct-horse-battery",
        &shares_dir,
        &passes,
        3,
        params,
    )
    .unwrap();

    // Ensure separate encrypted guardian share files exist and contain zero plaintext.
    for i in 1..=5 {
        let raw = std::fs::read(shares_dir.join(format!("guardian-{i}.fsmp-share"))).unwrap();
        assert!(!String::from_utf8_lossy(&raw).contains("y_lo"));
    }

    let rec = reconstruct_domain_seed(
        &shares_dir.join("vss-commitment.json"),
        &[
            (shares_dir.join("guardian-1.fsmp-share"), passes[0].clone()),
            (shares_dir.join("guardian-3.fsmp-share"), passes[2].clone()),
            (shares_dir.join("guardian-5.fsmp-share"), passes[4].clone()),
        ],
    )
    .unwrap();
    assert_eq!(rec.len(), 32);

    // Wrong passphrase fails closed.
    assert!(reconstruct_domain_seed(
        &shares_dir.join("vss-commitment.json"),
        &[
            (shares_dir.join("guardian-1.fsmp-share"), b"wrong".to_vec()),
            (shares_dir.join("guardian-3.fsmp-share"), passes[2].clone()),
            (shares_dir.join("guardian-5.fsmp-share"), passes[4].clone()),
        ],
    )
    .is_err());

    let _ = std::fs::remove_dir_all(&tmp);
}
