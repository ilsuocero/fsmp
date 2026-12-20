//! Adversarial tests verifying INV-06 through INV-09 (Crypto, FS, Device Revocation, KT).

use fsmp_crypto::{
    open_chunk, seal_chunk, ChunkMetadata, CryptoError, Ed25519Keypair, XWingKeypair,
};
use fsmp_envelope::{open_frame, seal_frame};
use fsmp_identity::{DeviceGrant, RevokeDevice};
use fsmp_kt::{
    verify_equivocation_proof, KtEntry, KtEntryKind, KtLog, SignedTreeHead, WitnessState,
    WitnessVerdict,
};
use fsmp_tests::{make_device, make_mail_envelope, now_s, spawn_dropbox, spawn_witness};

#[tokio::test]
async fn inv_06_otk_atomic_claim_and_zeroize_after_open() {
    let now = now_s();
    let alice_root = Ed25519Keypair::generate();
    let bob_root = Ed25519Keypair::generate();
    let (alice_dev, alice_grant) = make_device(&alice_root, 1, "http://dbx", now);
    let (mut bob_dev, _) = make_device(&bob_root, 2, "http://dbx", now);
    let otks = bob_dev.generate_otk_batch(1).unwrap();

    // Upload single OTK to Dropbox and claim concurrently from two senders.
    let (dbx_url, _) = spawn_dropbox(Ed25519Keypair::generate().public_key(), 10, 10, None).await;
    let client = reqwest::Client::new();
    let ts = now_s();
    let sig_msg = fsmp_dropbox::auth::owner_auth_digest("otk-upload", &bob_dev.mailbox_id, &[], ts);
    let sig = bob_dev.sign_kp.sign(&sig_msg);
    let up = client
        .post(format!("{dbx_url}/v1/otk/upload"))
        .json(&serde_json::json!({
            "mailbox_id_hex": hex::encode(bob_dev.mailbox_id),
            "auth_pk": bob_dev.sign_kp.public_key(),
            "otks": otks,
            "timestamp_s": ts,
            "sig": sig
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(up.status(), 200);

    let mb_hex = hex::encode(bob_dev.mailbox_id);
    let (c1, c2) = tokio::join!(
        client
            .post(format!("{dbx_url}/v1/otk/claim"))
            .json(&serde_json::json!({ "mailbox_id_hex": mb_hex }))
            .send(),
        client
            .post(format!("{dbx_url}/v1/otk/claim"))
            .json(&serde_json::json!({ "mailbox_id_hex": mb_hex }))
            .send()
    );
    let j1: serde_json::Value = c1.unwrap().json().await.unwrap();
    let j2: serde_json::Value = c2.unwrap().json().await.unwrap();
    let got_count = [j1["otk"].is_object(), j2["otk"].is_object()]
        .into_iter()
        .filter(|&b| b)
        .count();
    assert_eq!(got_count, 1, "exactly one sender must claim the OTK");

    // Local device deletes & zeroizes OTK immediately after opening the frame.
    let env = make_mail_envelope(
        "alice@acme.com.fsmp.alt",
        &alice_dev,
        alice_grant,
        vec!["bob@acme.com.fsmp.alt".into()],
        "FS",
        "One-time key",
        now,
    );
    let sealed = seal_frame(
        &bob_dev.mailbox_id,
        &bob_dev.spk.public_key(),
        Some((otks[0].otk_id, &otks[0].xwing_pk)),
        &env,
    )
    .unwrap();
    assert!(bob_dev.has_otk(otks[0].otk_id));
    // Tampered frame with valid otk_id MUST fail authentication WITHOUT burning the OTK!
    let mut corrupted = sealed.frame;
    corrupted[1220] ^= 0xff;
    assert!(open_frame(&mut bob_dev, &corrupted).is_err());
    assert!(
        bob_dev.has_otk(otks[0].otk_id),
        "failed auth must not burn OTK"
    );

    let _ = open_frame(&mut bob_dev, &sealed.frame).unwrap();
    assert!(!bob_dev.has_otk(otks[0].otk_id));
    assert!(open_frame(&mut bob_dev, &sealed.frame).is_err());
}

#[test]
fn inv_07_device_revocation_without_master_seed() {
    let now = now_s();
    let user_root = Ed25519Keypair::generate();
    let (stolen_phone, _) = make_device(&user_root, 1, "http://dbx", now);
    let (laptop, laptop_grant) = make_device(&user_root, 2, "http://dbx", now);

    // Thief holding stolen_phone keys CANNOT mint a valid DeviceGrant under user_root.
    let forged = DeviceGrant::issue(
        &stolen_phone.sign_kp,
        [99u8; 16],
        laptop.sign_kp.public_key(),
        laptop.spk.public_key(),
        "http://evil".into(),
        now,
        now + 3600,
    )
    .unwrap();
    assert!(forged.verify(&user_root.public_key(), now).is_err());

    // Legitimate owner revokes stolen phone cleanly.
    let revoke = RevokeDevice::issue(&user_root, stolen_phone.device_id, now).unwrap();
    assert!(revoke.verify(&user_root.public_key()).is_ok());
    assert!(laptop_grant.verify(&user_root.public_key(), now).is_ok());
}

#[tokio::test]
async fn inv_08_kt_deterministic_and_split_view_detected() {
    let domain_kp = Ed25519Keypair::generate();
    let e1 = KtEntry {
        domain: "acme.com".into(),
        seq: 1,
        logical_time_s: 1_700_000_001,
        kind: KtEntryKind::DomainGenesis {
            root_pk: domain_kp.public_key(),
            policy: "org_only".into(),
        },
    };
    let e2 = KtEntry {
        domain: "acme.com".into(),
        seq: 2,
        logical_time_s: 1_700_000_002,
        kind: KtEntryKind::UserRegistration {
            subject_hash: [1u8; 32],
            user_root_pk: Ed25519Keypair::generate().public_key(),
        },
    };
    let mut log_a = KtLog::new("acme.com".into());
    let mut log_b = KtLog::new("acme.com".into());
    log_a.append(e1.clone()).unwrap();
    log_b.append(e1.clone()).unwrap();
    assert_eq!(log_a.root_hash(), log_b.root_hash());

    // Forked entry creates split-view at shifted tree_size = 2.
    let mut fork_log = KtLog::new("acme.com".into());
    fork_log
        .append(KtEntry {
            domain: "acme.com".into(),
            seq: 1,
            logical_time_s: 1_700_000_999,
            kind: KtEntryKind::DomainGenesis {
                root_pk: domain_kp.public_key(),
                policy: "org_only".into(),
            },
        })
        .unwrap();
    fork_log.append(e2.clone()).unwrap();

    let sth1 =
        SignedTreeHead::sign(&domain_kp, "acme.com".into(), 1, log_a.root_hash(), 100).unwrap();
    let sth_fork_2 =
        SignedTreeHead::sign(&domain_kp, "acme.com".into(), 2, fork_log.root_hash(), 101).unwrap();
    let bad_cp = fork_log.consistency_proof(1).unwrap();

    // Witness service rejects shifted-size fork with HTTP 409 + signed EquivocationProof.
    let (w_url, w_kp) = spawn_witness().await;
    let client = reqwest::Client::new();
    let r1 = client
        .post(format!("{w_url}/v1/cosign"))
        .json(&serde_json::json!({
            "domain_pk": domain_kp.public_key(),
            "sth": sth1,
            "consistency_proof": null
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), 200);

    let r2 = client
        .post(format!("{w_url}/v1/cosign"))
        .json(&serde_json::json!({
            "domain_pk": domain_kp.public_key(),
            "sth": sth_fork_2,
            "consistency_proof": bad_cp
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), 409);
    let body: serde_json::Value = r2.json().await.unwrap();
    let eq_proof: fsmp_kt::EquivocationProof =
        serde_json::from_value(body["equivocation_proof"].clone()).unwrap();
    verify_equivocation_proof(&eq_proof, &domain_kp.public_key()).unwrap();

    // Also test equal-size split-view directly.
    let sth_eq_bad =
        SignedTreeHead::sign(&domain_kp, "acme.com".into(), 1, [0xaa; 32], 102).unwrap();
    let verdict = WitnessState::evaluate_and_cosign(
        &w_kp,
        &domain_kp.public_key(),
        Some(&sth1),
        &sth_eq_bad,
        None,
        103,
    )
    .unwrap();
    assert!(matches!(verdict, WitnessVerdict::Equivocation(_)));
}

#[test]
fn inv_09_xwing_all_zero_reject_and_padme_aad() {
    let kp = XWingKeypair::generate().unwrap();
    let (mut ct, _) = kp.public_key().encapsulate().unwrap();
    ct.ephem_x25519_pk = [0u8; 32];
    assert!(matches!(
        kp.decapsulate(&ct),
        Err(CryptoError::AllZeroSharedSecret)
    ));

    // Ed25519 strict verification rejects tampered sig.
    let skp = Ed25519Keypair::generate();
    let mut sig = skp.sign(b"authentic");
    sig.0[0] ^= 0xff;
    assert!(skp.public_key().verify(b"authentic", &sig).is_err());

    // PADMÉ chunk AAD rejects reordering, truncation, and cross-message replay.
    let key = [0x42; 32];
    let meta = ChunkMetadata {
        blob_id: [1u8; 32],
        msg_id: [2u8; 16],
        chunk_index: 0,
        total_chunks: 3,
    };
    let sealed = seal_chunk(&key, meta, b"attachment-payload").unwrap();
    assert_eq!(
        open_chunk(&key, meta, &sealed).unwrap(),
        b"attachment-payload"
    );
    let mut m_idx = meta;
    m_idx.chunk_index = 2;
    assert!(open_chunk(&key, m_idx, &sealed).is_err());
    let mut m_tot = meta;
    m_tot.total_chunks = 2;
    assert!(open_chunk(&key, m_tot, &sealed).is_err());
    let mut m_msg = meta;
    m_msg.msg_id = [8u8; 16];
    assert!(open_chunk(&key, m_msg, &sealed).is_err());
}
