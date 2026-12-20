//! Adversarial tests verifying INV-21 and INV-22 (Replay Protection, OHTTP Rate Limit,
//! Signed Open Registration, and Device Rotation/Revocation).

use std::collections::HashMap;

use fsmp_bridge::outbound::resolve_verified_domain_recipient;
use fsmp_crypto::Ed25519Keypair;
use fsmp_directory::handlers_users::{device_update_signing_bytes, open_register_signing_bytes};
use fsmp_dropbox::auth::owner_auth_digest;
use fsmp_identity::{
    derive_subject_hash, ComplianceMode, DnsTxtAnchor, DomainPolicy, FsmpAddress,
    ResolvedDnsRecord, RevokeDevice, StaticTestResolver,
};
use fsmp_kt::{KtEntry, KtEntryKind, KtLog, SignedTreeHead};
use fsmp_tests::{
    make_device, now_s, spawn_directory, spawn_dropbox, spawn_ohttp, spawn_ohttp_with_limit,
    spawn_router,
};
use fsmp_transport::{OhttpTransport, SsrfPolicy, TransportAdapter};
use fsmp_vault::MailboxDb;

#[tokio::test]
async fn inv_21_dropbox_replay_timestamp_rejected() {
    let now = now_s();
    let stale_ts = now - 600; // > 300s skew
    let (dbx_url, _) = spawn_dropbox(Ed25519Keypair::generate().public_key(), 10, 10, None).await;
    let user_root = Ed25519Keypair::generate();
    let (mut dev, _) = make_device(&user_root, 1, &dbx_url, now);
    let otks = dev.generate_otk_batch(1).unwrap();
    let client = reqwest::Client::new();

    // Stale upload_otks rejected with 401.
    let stale_up_sig = dev.sign_kp.sign(&owner_auth_digest(
        "otk-upload",
        &dev.mailbox_id,
        &[],
        stale_ts,
    ));
    let r_up = client
        .post(format!("{dbx_url}/v1/otk/upload"))
        .json(&serde_json::json!({
            "mailbox_id_hex": hex::encode(dev.mailbox_id),
            "auth_pk": dev.sign_kp.public_key(),
            "otks": otks,
            "timestamp_s": stale_ts,
            "sig": stale_up_sig
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_up.status(), 401);

    // Fresh upload_otks succeeds.
    let fresh_up_sig =
        dev.sign_kp
            .sign(&owner_auth_digest("otk-upload", &dev.mailbox_id, &[], now));
    assert_eq!(
        client
            .post(format!("{dbx_url}/v1/otk/upload"))
            .json(&serde_json::json!({
                "mailbox_id_hex": hex::encode(dev.mailbox_id),
                "auth_pk": dev.sign_kp.public_key(),
                "otks": otks,
                "timestamp_s": now,
                "sig": fresh_up_sig
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Stale poll_frames rejected with 401.
    let stale_poll_sig =
        dev.sign_kp
            .sign(&owner_auth_digest("poll", &dev.mailbox_id, &[], stale_ts));
    assert_eq!(
        client
            .post(format!("{dbx_url}/v1/frames/poll"))
            .json(&serde_json::json!({
                "mailbox_id_hex": hex::encode(dev.mailbox_id),
                "auth_pk": dev.sign_kp.public_key(),
                "timestamp_s": stale_ts,
                "sig": stale_poll_sig
            }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Stale ack_frame rejected with 401.
    let fake_hash = [0x44u8; 32];
    let stale_ack_sig = dev.sign_kp.sign(&owner_auth_digest(
        "ack",
        &dev.mailbox_id,
        &fake_hash,
        stale_ts,
    ));
    assert_eq!(
        client
            .post(format!("{dbx_url}/v1/frames/ack"))
            .json(&serde_json::json!({
                "mailbox_id_hex": hex::encode(dev.mailbox_id),
                "frame_hash_hex": hex::encode(fake_hash),
                "auth_pk": dev.sign_kp.public_key(),
                "timestamp_s": stale_ts,
                "sig": stale_ack_sig
            }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
}

#[tokio::test]
async fn inv_22_ohttp_rate_limit_and_signed_open_register() {
    // 1) OHTTP relay rate limiter returns 429 after burst.
    async fn ok_handler() -> axum::Json<serde_json::Value> {
        axum::Json(serde_json::json!({ "ok": true }))
    }
    let upstream =
        spawn_router(axum::Router::new().route("/ping", axum::routing::get(ok_handler))).await;
    let (ohttp_url, cfg) = spawn_ohttp_with_limit(2).await;
    let transport = OhttpTransport::new(ohttp_url, cfg, SsrfPolicy::for_local_tests()).unwrap();

    assert_eq!(
        transport
            .get_bytes(&format!("{upstream}/ping"))
            .await
            .unwrap()
            .status,
        200
    );
    assert_eq!(
        transport
            .get_bytes(&format!("{upstream}/ping"))
            .await
            .unwrap()
            .status,
        200
    );
    let err = transport
        .get_bytes(&format!("{upstream}/ping"))
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("429"),
        "expected 429 rate limit, got: {err}"
    );

    // 2) open_provider rejects unsigned or wrong-key registrations with 401.
    let now = now_s();
    let (dir_url, _, _) = spawn_directory(
        "fsmpmail.me",
        DomainPolicy::OpenProvider,
        ComplianceMode::ModelA,
        vec![],
        None,
    )
    .await;
    let client = reqwest::Client::new();
    let alice_root = Ed25519Keypair::generate();
    let attacker_root = Ed25519Keypair::generate();
    let (_, dev1_grant) = make_device(&alice_root, 1, "http://dbx", now);
    let (_, dev2_grant) = make_device(&alice_root, 2, "http://dbx", now);

    // Unsigned registration -> 401.
    assert_eq!(
        client
            .post(format!("{dir_url}/v1/register"))
            .json(&serde_json::json!({
                "address": "alice@fsmpmail.me.fsmp.alt",
                "user_root_pk": alice_root.public_key(),
                "devices": [dev1_grant],
                "logical_time_s": now
            }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Signed by attacker key -> 401.
    let reg_msg = open_register_signing_bytes(
        "fsmpmail.me",
        "alice@fsmpmail.me.fsmp.alt",
        &alice_root.public_key(),
        now,
    )
    .unwrap();
    assert_eq!(
        client
            .post(format!("{dir_url}/v1/register"))
            .json(&serde_json::json!({
                "address": "alice@fsmpmail.me.fsmp.alt",
                "user_root_pk": alice_root.public_key(),
                "devices": [dev1_grant],
                "logical_time_s": now,
                "register_sig": attacker_root.sign(&reg_msg)
            }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Properly signed by alice_root -> 200.
    assert_eq!(
        client
            .post(format!("{dir_url}/v1/register"))
            .json(&serde_json::json!({
                "address": "alice@fsmpmail.me.fsmp.alt",
                "user_root_pk": alice_root.public_key(),
                "devices": [dev1_grant],
                "logical_time_s": now,
                "register_sig": alice_root.sign(&reg_msg)
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // 3) Device update forged by attacker -> 401.
    let rev1 = RevokeDevice::issue(&alice_root, dev1_grant.device_id, now + 10).unwrap();
    let upd_msg = device_update_signing_bytes(
        "fsmpmail.me",
        "alice@fsmpmail.me.fsmp.alt",
        std::slice::from_ref(&dev2_grant),
        std::slice::from_ref(&rev1),
        now + 10,
    )
    .unwrap();
    assert_eq!(
        client
            .post(format!("{dir_url}/v1/devices/update"))
            .json(&serde_json::json!({
                "address": "alice@fsmpmail.me.fsmp.alt",
                "devices": [dev2_grant],
                "revocations": [rev1],
                "logical_time_s": now + 10,
                "sig_by_user_root": attacker_root.sign(&upd_msg)
            }))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Legitimate user-signed device update revokes dev1, activates dev2, and appends KT entries.
    let upd_resp: serde_json::Value = client
        .post(format!("{dir_url}/v1/devices/update"))
        .json(&serde_json::json!({
            "address": "alice@fsmpmail.me.fsmp.alt",
            "devices": [dev2_grant],
            "revocations": [rev1],
            "logical_time_s": now + 10,
            "sig_by_user_root": alice_root.sign(&upd_msg)
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(upd_resp["ok"], true);
    assert_eq!(upd_resp["active_devices"], 1);
    // KT size: 1 (register) + 1 (dev2 grant) + 1 (dev1 revoke) = 3.
    assert_eq!(upd_resp["sth"]["tree_size"], 3);
}

#[tokio::test]
async fn inv_22_outbound_rejects_mismatched_kt_binding_and_forged_grant() {
    let now = now_s();
    let domain_kp = Ed25519Keypair::generate();
    let victim_addr = FsmpAddress::parse("alice@fsmpmail.me.fsmp.alt").unwrap();
    let victim_hash = derive_subject_hash(&victim_addr);
    let other_hash =
        derive_subject_hash(&FsmpAddress::parse("other@fsmpmail.me.fsmp.alt").unwrap());
    let alice_root = Ed25519Keypair::generate();
    let alice_pk = alice_root.public_key();
    let evil_root = Ed25519Keypair::generate();
    let (_, forged_grant) = make_device(&evil_root, 9, "http://127.0.0.1:9999", now);

    // Case A: Directory pairs valid proof for `other_hash` with `alice` lookup.
    let mut dns_map2 = HashMap::new();
    let mut log2 = KtLog::new("fsmpmail.me".into());
    let wrong_entry2 = KtEntry {
        domain: "fsmpmail.me".into(),
        seq: 1,
        logical_time_s: now,
        kind: KtEntryKind::UserRegistration {
            subject_hash: other_hash,
            user_root_pk: alice_pk,
        },
    };
    log2.append(wrong_entry2.clone()).unwrap();
    let proof2 = log2.inclusion_proof(0).unwrap();
    let sth2 =
        SignedTreeHead::sign(&domain_kp, "fsmpmail.me".into(), 1, log2.root_hash(), now).unwrap();
    let w_kp = Ed25519Keypair::generate();
    let cosig2 = match fsmp_kt::WitnessState::evaluate_and_cosign(
        &w_kp,
        &domain_kp.public_key(),
        None,
        &sth2,
        None,
        now,
    )
    .unwrap()
    {
        fsmp_kt::WitnessVerdict::Cosigned(c) => c,
        _ => panic!("expected cosig"),
    };
    let bad_kt_dir2 = spawn_router(axum::Router::new().route(
        "/v1/lookup",
        axum::routing::post(move || {
            let entry = wrong_entry2.clone();
            let proof = proof2.clone();
            let sth = sth2.clone();
            let c = cosig2.clone();
            async move {
                axum::Json(serde_json::json!({
                    "user_root_pk": alice_pk,
                    "devices": [],
                    "revoked": false,
                    "kt_entry": entry,
                    "inclusion_proof": proof,
                    "sth": sth,
                    "witness_cosigs": [c]
                }))
            }
        }),
    ))
    .await;
    dns_map2.insert(
        "fsmpmail.me".into(),
        ResolvedDnsRecord {
            anchor: DnsTxtAnchor {
                domain_root_pk: domain_kp.public_key(),
                directory_url: bad_kt_dir2,
                policy: DomainPolicy::OpenProvider,
                compliance: ComplianceMode::ModelA,
                archive_pk: None,
                witnesses: vec![w_kp.public_key()],
                witness_quorum: 1,
            },
            dnssec_validated: true,
        },
    );
    let (ohttp_url, ohttp_cfg) = spawn_ohttp().await;
    let ohttp = OhttpTransport::new(ohttp_url, ohttp_cfg, SsrfPolicy::for_local_tests()).unwrap();
    let db = MailboxDb::open_in_memory(&[0x77u8; 32]).unwrap();
    let err_a = resolve_verified_domain_recipient(
        &victim_addr,
        "fsmpmail.me",
        &StaticTestResolver::with_records(dns_map2),
        &ohttp,
        &db,
        now,
    )
    .await
    .unwrap_err();
    assert!(
        err_a.contains("KT entry does not match"),
        "unexpected err: {err_a}"
    );

    // Case B: Valid KT entry for `victim_hash`, but forged unsigned DeviceGrant inside `devices`.
    let mut log3 = KtLog::new("fsmpmail.me".into());
    let good_entry = KtEntry {
        domain: "fsmpmail.me".into(),
        seq: 1,
        logical_time_s: now,
        kind: KtEntryKind::UserRegistration {
            subject_hash: victim_hash,
            user_root_pk: alice_root.public_key(),
        },
    };
    log3.append(good_entry.clone()).unwrap();
    let proof3 = log3.inclusion_proof(0).unwrap();
    let sth3 =
        SignedTreeHead::sign(&domain_kp, "fsmpmail.me".into(), 1, log3.root_hash(), now).unwrap();
    let cosig3 = match fsmp_kt::WitnessState::evaluate_and_cosign(
        &w_kp,
        &domain_kp.public_key(),
        None,
        &sth3,
        None,
        now,
    )
    .unwrap()
    {
        fsmp_kt::WitnessVerdict::Cosigned(c) => c,
        _ => panic!("expected cosig"),
    };
    let bad_grant_dir = spawn_router(axum::Router::new().route(
        "/v1/lookup",
        axum::routing::post(move || {
            let entry = good_entry.clone();
            let proof = proof3.clone();
            let sth = sth3.clone();
            let c = cosig3.clone();
            let pk = alice_root.public_key();
            let fg = forged_grant.clone();
            async move {
                axum::Json(serde_json::json!({
                    "user_root_pk": pk,
                    "devices": [fg],
                    "revoked": false,
                    "kt_entry": entry,
                    "inclusion_proof": proof,
                    "sth": sth,
                    "witness_cosigs": [c]
                }))
            }
        }),
    ))
    .await;
    let mut dns_map3 = HashMap::new();
    dns_map3.insert(
        "fsmpmail.me".into(),
        ResolvedDnsRecord {
            anchor: DnsTxtAnchor {
                domain_root_pk: domain_kp.public_key(),
                directory_url: bad_grant_dir,
                policy: DomainPolicy::OpenProvider,
                compliance: ComplianceMode::ModelA,
                archive_pk: None,
                witnesses: vec![w_kp.public_key()],
                witness_quorum: 1,
            },
            dnssec_validated: true,
        },
    );
    let err_b = resolve_verified_domain_recipient(
        &victim_addr,
        "fsmpmail.me",
        &StaticTestResolver::with_records(dns_map3),
        &ohttp,
        &db,
        now,
    )
    .await
    .unwrap_err();
    assert!(
        err_b.contains("invalid device grant"),
        "unexpected err: {err_b}"
    );
}
