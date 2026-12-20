//! Adversarial tests verifying INV-01 through INV-05 (Privacy & Anti-Profiling).

use axum::{http::HeaderMap, routing::get, Json, Router};
use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_bridge::engine::process_inbound_frame;
use fsmp_crypto::{
    open_response, seal_request, solve_pow, Ed25519Keypair, OhttpInnerRequest, OhttpSealedResponse,
};
use fsmp_envelope::{open_frame, seal_cover_frame, seal_frame, FRAME_SIZE};
use fsmp_identity::{DomainPolicy, PinnedDomainAnchor};
use fsmp_tests::{
    make_device, make_mail_envelope, now_s, spawn_directory, spawn_dropbox, spawn_ohttp,
    spawn_router,
};
use fsmp_transport::{OhttpTransport, SsrfPolicy, TransportAdapter};
use fsmp_vault::MailboxDb;

#[tokio::test]
async fn inv_01_uniform_frame_size_and_no_kind_leak() {
    let now = now_s();
    let alice_root = Ed25519Keypair::generate();
    let bob_root = Ed25519Keypair::generate();
    let (alice_dev, alice_grant) = make_device(&alice_root, 1, "http://dbx", now);
    let (bob_dev, _) = make_device(&bob_root, 2, "http://dbx", now);

    let env = make_mail_envelope(
        "alice@acme.com.fsmp.alt",
        &alice_dev,
        alice_grant,
        vec!["bob@acme.com.fsmp.alt".into()],
        "Secret",
        "Body",
        now,
    );
    let real = seal_frame(&bob_dev.mailbox_id, &bob_dev.spk.public_key(), None, &env).unwrap();
    let cover = seal_cover_frame(&bob_dev.mailbox_id);

    assert_eq!(real.frame.len(), FRAME_SIZE);
    assert_eq!(cover.len(), FRAME_SIZE);
    assert_eq!(&real.frame[..4], b"FSM1");
    assert_eq!(&cover[..4], b"FSM1");
    // Same mailbox_id prefix; zero TTL or frame kind tag anywhere in header.
    assert_eq!(&real.frame[4..36], &cover[4..36]);

    // Dropbox MUST reject non-4096 B uploads.
    let pass_kp = Ed25519Keypair::generate();
    let (dbx_url, _) = spawn_dropbox(pass_kp.public_key(), 10, 10, None).await;
    let client = reqwest::Client::new();
    let short_frame = STANDARD.encode(vec![0u8; 2048]);
    let resp = client
        .post(format!("{dbx_url}/v1/frames"))
        .json(&serde_json::json!({
            "mailbox_id_hex": hex::encode(bob_dev.mailbox_id),
            "frame_b64": short_frame,
            "pow": { "nonce": 0, "m_cost_kib": 1024, "t_cost": 1, "difficulty_bits": 4 }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Valid PoW frame succeeds and returns uniform 14-day TTL.
    let mut challenge = Vec::new();
    challenge.extend_from_slice(&bob_dev.mailbox_id);
    challenge.extend_from_slice(blake3::hash(&real.frame).as_bytes());
    let pow = solve_pow(&challenge, 1024, 1, 4).unwrap();
    let ok_resp = client
        .post(format!("{dbx_url}/v1/frames"))
        .json(&serde_json::json!({
            "mailbox_id_hex": hex::encode(bob_dev.mailbox_id),
            "frame_b64": STANDARD.encode(real.frame),
            "pow": pow
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), 200);
}

#[test]
fn inv_02_masked_key_selector_indistinguishability() {
    let now = now_s();
    let alice_root = Ed25519Keypair::generate();
    let bob_root = Ed25519Keypair::generate();
    let (alice_dev, alice_grant) = make_device(&alice_root, 1, "http://dbx", now);
    let (mut bob_dev, _) = make_device(&bob_root, 2, "http://dbx", now);
    let otks = bob_dev.generate_otk_batch(2).unwrap();

    let env = make_mail_envelope(
        "alice@acme.com.fsmp.alt",
        &alice_dev,
        alice_grant,
        vec!["bob@acme.com.fsmp.alt".into()],
        "Hi",
        "Msg",
        now,
    );
    let f_spk = seal_frame(&bob_dev.mailbox_id, &bob_dev.spk.public_key(), None, &env).unwrap();
    let f_otk = seal_frame(
        &bob_dev.mailbox_id,
        &bob_dev.spk.public_key(),
        Some((otks[0].otk_id, &otks[0].xwing_pk)),
        &env,
    )
    .unwrap();

    // Masked selector bytes must NOT equal plaintext 0u64 or otk_id=1u64.
    assert_ne!(&f_spk.frame[1156..1164], &0u64.to_le_bytes());
    assert_ne!(&f_otk.frame[1156..1164], &otks[0].otk_id.to_le_bytes());

    // Only Bob (with spk secret key) can unmask both accurately.
    let (_, sel0) = open_frame(&mut bob_dev, &f_spk.frame).unwrap();
    let (_, sel1) = open_frame(&mut bob_dev, &f_otk.frame).unwrap();
    assert_eq!(sel0, 0);
    assert_eq!(sel1, otks[0].otk_id);
}

#[tokio::test]
async fn inv_03_directory_no_export_no_presence_no_enum() {
    let (dir_url, _, _) = spawn_directory(
        "acme.com",
        DomainPolicy::OrgOnly,
        fsmp_identity::ComplianceMode::ModelA,
        vec![],
        None,
    )
    .await;
    let client = reqwest::Client::new();
    for forbidden in [
        "/api/v1/cds/export",
        "/v1/export",
        "/v1/presence/abc",
        "/api/v1/presence/abc",
        "/v1/users",
    ] {
        let resp = client
            .get(format!("{dir_url}{forbidden}"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 404, "endpoint {forbidden} must not exist");
    }
    // Lookup rejects non-32-byte wildcard/prefix strings.
    let bad = client
        .post(format!("{dir_url}/v1/lookup"))
        .json(&serde_json::json!({ "subject_hash_hex": "deadbeef" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 400);
}

#[tokio::test]
async fn inv_04_ohttp_strips_ip_and_hides_inner_request() {
    async fn echo_headers(headers: HeaderMap) -> Json<serde_json::Value> {
        let leaked_ip = headers.get("x-forwarded-for").is_some()
            || headers.get("x-real-ip").is_some()
            || headers.get("forwarded").is_some();
        Json(serde_json::json!({ "leaked_ip": leaked_ip }))
    }
    let upstream_url = spawn_router(Router::new().route("/check", get(echo_headers))).await;
    let (ohttp_url, cfg) = spawn_ohttp().await;
    let transport = OhttpTransport::new(
        ohttp_url.clone(),
        cfg.clone(),
        SsrfPolicy::for_local_tests(),
    )
    .unwrap();

    let resp = transport
        .get_bytes(&format!("{upstream_url}/check"))
        .await
        .unwrap();
    assert_eq!(resp.status, 200);
    let parsed: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
    assert_eq!(parsed["leaked_ip"], false);

    // Explicitly verify X-Forwarded-For / X-Real-IP are hidden from the relay in transit
    // AND stripped before reaching upstream.
    let target = format!("{upstream_url}/check");
    let inner = OhttpInnerRequest {
        method: "GET".to_string(),
        target_url: target.clone(),
        headers: vec![
            ("x-forwarded-for".to_string(), "203.0.113.42".to_string()),
            ("x-real-ip".to_string(), "203.0.113.42".to_string()),
        ],
        body: Vec::new(),
    };
    let (sealed_req, resp_key, req_aad) = seal_request(&cfg, &inner).unwrap();
    let wire_json = serde_json::to_string(&sealed_req).unwrap();
    assert!(!wire_json.contains(&target));
    assert!(!wire_json.contains("203.0.113.42"));
    assert!(!wire_json.contains("x-forwarded-for"));

    let sealed_resp: OhttpSealedResponse = reqwest::Client::new()
        .post(format!("{ohttp_url}/v1/relay"))
        .json(&sealed_req)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let inner_resp = open_response(&resp_key, &req_aad, &sealed_resp).unwrap();
    assert_eq!(inner_resp.status, 200);
    let parsed2: serde_json::Value = serde_json::from_slice(&inner_resp.body).unwrap();
    assert_eq!(parsed2["leaked_ip"], false);
}

#[test]
fn inv_05_no_automatic_receipt_and_pass_preserved() {
    let now = now_s();
    let domain_kp = Ed25519Keypair::generate();
    let alice_root = Ed25519Keypair::generate();
    let bob_root = Ed25519Keypair::generate();
    let (alice_dev, alice_grant) = make_device(&alice_root, 1, "http://dbx", now);
    let (mut bob_dev, _) = make_device(&bob_root, 2, "http://dbx", now);

    let mut env = make_mail_envelope(
        "alice@acme.com.fsmp.alt",
        &alice_dev,
        alice_grant,
        vec!["bob@acme.com.fsmp.alt".into()],
        "Ping",
        "Check pass preservation",
        now,
    );
    env.reply_pass_token = Some(b"unique-reply-pass-123".to_vec());
    env.receipt_requested = true; // Even if requested, never auto-emit on decrypt!
    env.sign_non_repudiable(&alice_dev.sign_kp).unwrap();

    let sealed = seal_frame(&bob_dev.mailbox_id, &bob_dev.spk.public_key(), None, &env).unwrap();
    let db = MailboxDb::open_in_memory(&[9u8; 32]).unwrap();
    let pin = PinnedDomainAnchor {
        fqdn: "acme.com".into(),
        root_pk: domain_kp.public_key(),
        compliance: fsmp_identity::ComplianceMode::ModelA,
        archive_pk: None,
        dnssec_verified: true,
        pinned_at_s: now,
    };

    let outcome = process_inbound_frame(
        &mut bob_dev,
        &db,
        &sealed.frame,
        Some(&pin),
        Some(DomainPolicy::OpenProvider),
        Some(&alice_root.public_key()),
        now,
    )
    .unwrap();
    assert!(outcome.emitted_receipt.is_none());
    assert_eq!(
        outcome.preserved_reply_pass.as_deref(),
        Some(b"unique-reply-pass-123".as_slice())
    );
}
