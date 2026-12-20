//! End-to-end federation tests across real in-process Directory, Witness,
//! Blind Dropbox (+ Model B Archive Gateway), OHTTP Relay, and Bridge.

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_bridge::{engine::process_inbound_frame, imap::format_imap_message};
use fsmp_crypto::{issue_blind_pass, Ed25519Keypair, XWingKeypair};
use fsmp_dropbox::archive_gw::ArchiveGatewayConfig;
use fsmp_envelope::{build_archive_proof, seal_frame};
use fsmp_identity::{
    ComplianceMode, ContactCard, DomainPolicy, MembershipAttestation, PinnedDomainAnchor,
    SenderTrustStatus,
};
use fsmp_tests::{
    make_device, make_mail_envelope, now_s, spawn_directory, spawn_dropbox, spawn_ohttp,
    spawn_witness,
};
use fsmp_transport::{OhttpTransport, SsrfPolicy, TransportAdapter};
use fsmp_vault::MailboxDb;

#[tokio::test]
async fn e2e_org_model_b_via_ohttp_with_witness_and_worm_archive() {
    let now = now_s();
    let (wit_url, wit_kp) = spawn_witness().await;
    let archive_kp = XWingKeypair::generate().unwrap();
    let gw_sign_kp = Ed25519Keypair::generate();
    let (dir_url, domain_kp, dir_admin) = spawn_directory(
        "acme.com",
        DomainPolicy::OrgOnly,
        ComplianceMode::ArchiveRequired,
        vec![wit_kp.public_key()],
        Some(archive_kp.public_key()),
    )
    .await;
    let pass_kp = Ed25519Keypair::generate();
    let (dbx_url, dbx_admin) = spawn_dropbox(
        pass_kp.public_key(),
        10,
        10,
        Some(ArchiveGatewayConfig {
            org_fqdn: "acme.com".into(),
            archive_kp: archive_kp.clone(),
            gateway_sign_kp: gw_sign_kp,
        }),
    )
    .await;
    let (ohttp_url, ohttp_cfg) = spawn_ohttp().await;
    let ohttp = OhttpTransport::new(ohttp_url, ohttp_cfg, SsrfPolicy::for_local_tests()).unwrap();

    // Register Alice and Bob in Directory.
    let alice_root = Ed25519Keypair::generate();
    let bob_root = Ed25519Keypair::generate();
    let (alice_dev, alice_grant) = make_device(&alice_root, 1, &dbx_url, now);
    let (mut bob_dev, bob_grant) = make_device(&bob_root, 2, &dbx_url, now);

    let client = reqwest::Client::new();
    let reg_a: serde_json::Value = client
        .post(format!("{dir_url}/v1/register"))
        .bearer_auth(&dir_admin)
        .json(&serde_json::json!({
            "address": "alice@acme.com.fsmp.alt",
            "user_root_pk": alice_root.public_key(),
            "devices": [alice_grant],
            "logical_time_s": now
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let reg_b: serde_json::Value = client
        .post(format!("{dir_url}/v1/register"))
        .bearer_auth(&dir_admin)
        .json(&serde_json::json!({
            "address": "bob@acme.com.fsmp.alt",
            "user_root_pk": bob_root.public_key(),
            "devices": [bob_grant],
            "logical_time_s": now
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Witness co-signs STH #1 and STH #2 with consistency proof.
    let sth1: fsmp_kt::SignedTreeHead = serde_json::from_value(reg_a["sth"].clone()).unwrap();
    let c1: serde_json::Value = client
        .post(format!("{wit_url}/v1/cosign"))
        .json(&serde_json::json!({
            "domain_pk": domain_kp.public_key(),
            "sth": sth1,
            "consistency_proof": null
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(c1["cosig"].is_object());

    let sth2: fsmp_kt::SignedTreeHead = serde_json::from_value(reg_b["sth"].clone()).unwrap();
    let cp: fsmp_kt::ConsistencyProof = client
        .get(format!("{dir_url}/v1/kt/consistency?old_size=1"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let c2: serde_json::Value = client
        .post(format!("{wit_url}/v1/cosign"))
        .json(&serde_json::json!({
            "domain_pk": domain_kp.public_key(),
            "sth": sth2,
            "consistency_proof": cp
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let cosig2: fsmp_kt::WitnessCosignature = serde_json::from_value(c2["cosig"].clone()).unwrap();
    fsmp_kt::verify_witness_quorum(&sth2, &[cosig2], &[wit_kp.public_key()], 1).unwrap();

    // Alice obtains short-lived MembershipAttestation and sends Model B mail via OHTTP.
    let att: MembershipAttestation = client
        .post(format!("{dir_url}/v1/attest/renew"))
        .bearer_auth(&dir_admin)
        .json(&serde_json::json!({
            "address": "alice@acme.com.fsmp.alt",
            "ttl_s": 24 * 3600,
            "now_s": now
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let mut env = make_mail_envelope(
        "alice@acme.com.fsmp.alt",
        &alice_dev,
        alice_grant,
        vec!["bob@acme.com.fsmp.alt".into()],
        "Q4 Compliance Memo",
        "Approved for archival.",
        now,
    );
    env.sender_membership = Some(att);
    env.sign_non_repudiable(&alice_dev.sign_kp).unwrap();

    let sealed = seal_frame(&bob_dev.mailbox_id, &bob_dev.spk.public_key(), None, &env).unwrap();
    let proof = build_archive_proof(&archive_kp.public_key(), &sealed.frame, &sealed.cek).unwrap();
    let pass = issue_blind_pass(&pass_kp, bob_dev.mailbox_id, now + 3600);

    let deposit_body = serde_json::to_vec(&serde_json::json!({
        "mailbox_id_hex": hex::encode(bob_dev.mailbox_id),
        "frame_b64": STANDARD.encode(sealed.frame),
        "blind_pass": pass,
        "archive_proof_b64": STANDARD.encode(&proof.bytes)
    }))
    .unwrap();
    let ohttp_resp = ohttp
        .post_json(&format!("{dbx_url}/v1/frames"), &deposit_body)
        .await
        .unwrap();
    assert_eq!(ohttp_resp.status, 200);

    // Bob opens frame via bridge engine and verifies IMAP trust header.
    let db = MailboxDb::open_in_memory(&[0x11; 32]).unwrap();
    let pin = PinnedDomainAnchor {
        fqdn: "acme.com".into(),
        root_pk: domain_kp.public_key(),
        compliance: ComplianceMode::ArchiveRequired,
        archive_pk: Some(archive_kp.public_key()),
        dnssec_verified: true,
        pinned_at_s: now,
    };
    let out = process_inbound_frame(
        &mut bob_dev,
        &db,
        &sealed.frame,
        Some(&pin),
        Some(DomainPolicy::OrgOnly),
        None,
        now,
    )
    .unwrap();
    assert!(matches!(
        out.message.trust_status,
        SenderTrustStatus::VerifiedOrgDnssec { .. }
    ));
    let rfc = format_imap_message(out.imap_uid, &out.message);
    assert!(rfc.contains("X-FSMP-Trust-Status: verified-org-dnssec"));
    assert!(rfc.contains("Q4 Compliance Memo"));

    // Confirm WORM archive recorded entry #1.
    let worm: serde_json::Value = client
        .get(format!("{dbx_url}/v1/archive/log"))
        .bearer_auth(dbx_admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(worm["records"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn e2e_self_certifying_qr_card_roundtrip() {
    let now = now_s();
    let alice_root = Ed25519Keypair::generate();
    let bob_root = Ed25519Keypair::generate();
    let (alice_dev, alice_grant) = make_device(&alice_root, 1, "https://dbx.example", now);
    let (mut bob_dev, _) = make_device(&bob_root, 2, "https://dbx.example", now);

    let card = ContactCard::issue(
        &alice_root,
        "alice",
        Some("alba"),
        vec![alice_grant.clone()],
        vec!["https://dbx.example".into()],
        now,
        now + 86_400 * 30,
    )
    .unwrap();
    let uri = card.to_uri().unwrap();
    let parsed_card = ContactCard::from_uri(&uri).unwrap();
    parsed_card.verify(now).unwrap();

    let env = make_mail_envelope(
        &parsed_card.address,
        &alice_dev,
        alice_grant,
        vec!["bob@acme.com.fsmp.alt".into()],
        "Zero-DNS",
        "Pure self-certifying hello",
        now,
    );
    let sealed = seal_frame(&bob_dev.mailbox_id, &bob_dev.spk.public_key(), None, &env).unwrap();
    let db = MailboxDb::open_in_memory(&[0x22; 32]).unwrap();
    let out = process_inbound_frame(
        &mut bob_dev,
        &db,
        &sealed.frame,
        None,
        None,
        Some(&parsed_card.user_root_pk),
        now,
    )
    .unwrap();
    assert!(matches!(
        out.message.trust_status,
        SenderTrustStatus::VerifiedSelfCertifying { .. }
    ));
}
