use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use fsmp_bridge::{
    app_state::AppRuntime,
    config::BridgeProfile,
    poller::{poll_once, refill_otks_if_needed},
    ui_server::build_app_router,
};
use fsmp_crypto::{
    random_bytes, Ed25519Keypair, XWingKeypair, DEFAULT_POW_BITS, DEFAULT_POW_M_KIB,
    DEFAULT_POW_T_COST,
};
use fsmp_identity::{ContactCard, DeviceGrant, FsmpAddress, StaticTestResolver};
use fsmp_tests::{now_s, spawn_dropbox, spawn_ohttp, spawn_router};
use fsmp_transport::{OhttpTransport, SsrfPolicy};

fn temp_dir(label: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "fsmp-outbox-test-{label}-{}",
        hex::encode(random_bytes::<6>())
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

async fn spawn_bridge(label: &str) -> (String, String, AppRuntime, PathBuf) {
    let dir = temp_dir(label);
    let tok = hex::encode(random_bytes::<16>());
    let dummy: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let rt = AppRuntime::load_or_init(
        dir.clone(),
        Some("test-device-pass-123".to_string()),
        Some(tok.clone()),
        "tauri-desktop".to_string(),
        dummy,
        dummy,
        false,
        true,
    )
    .unwrap();
    let url = spawn_router(build_app_router(rt.clone())).await;
    (url, tok, rt, dir)
}

fn seed_self_cert(
    rt: &AppRuntime,
    local: &str,
    dbx_url: &str,
    ohttp_url: &str,
) -> (BridgeProfile, ContactCard) {
    let now = now_s();
    let user_root = Ed25519Keypair::generate();
    let dev_sign = Ed25519Keypair::generate();
    let dev_spk = XWingKeypair::generate().unwrap();
    let dev_id = random_bytes::<16>();
    let grant = DeviceGrant::issue(
        &user_root,
        dev_id,
        dev_sign.public_key(),
        dev_spk.public_key(),
        dbx_url.to_string(),
        now,
        now + 365 * 86_400,
    )
    .unwrap();
    let card = ContactCard::issue(
        &user_root,
        local,
        Some("test"),
        vec![grant.clone()],
        vec![dbx_url.to_string()],
        now,
        now + 365 * 86_400,
    )
    .unwrap();
    rt.save_user_root_vault(&card.address, &user_root).unwrap();
    let prof = BridgeProfile {
        address: card.address.clone(),
        device_id: dev_id,
        user_root_pk: user_root.public_key(),
        device_sign_seed_hex: hex::encode(dev_sign.seed_bytes()),
        device_spk_sk_hex: hex::encode(&*dev_spk.to_secret_bytes()),
        device_grant: grant,
        membership_attestation: None,
        dropbox_url: dbx_url.to_string(),
        ohttp_relay_url: ohttp_url.to_string(),
        directory_url: None,
        domain_policy: None,
        local_password: hex::encode(random_bytes::<8>()),
        vault_master_key_hex: hex::encode(random_bytes::<32>()),
        next_otk_id: 1,
    };
    let mut g = rt.accounts.lock().unwrap();
    g.accounts.push(prof.clone());
    rt.save_accounts(&g).unwrap();
    (prof, card)
}

#[tokio::test]
async fn e2e_calibrated_pow_async_outbox_folders_and_recent_peers() {
    let pass_issuer = Ed25519Keypair::generate();
    let (dbx_url, _dbx_adm) = spawn_dropbox(pass_issuer.public_key(), 16, 16, None).await;
    let (ohttp_url, ohttp_cfg) = spawn_ohttp().await;
    let transport =
        OhttpTransport::new(ohttp_url.clone(), ohttp_cfg, SsrfPolicy::for_local_tests()).unwrap();

    // Verify Dropbox health reports PoW parameters (test harness uses 1024/1/4, defaults are 4096/1/6).
    let client = reqwest::Client::new();
    let health: serde_json::Value = client
        .get(format!("{dbx_url}/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["ok"], true);
    assert_eq!(health["pow"]["m_cost_kib"], 1024);
    assert_eq!(health["pow"]["t_cost"], 1);
    assert_eq!(health["pow"]["difficulty_bits"], 4);
    assert_eq!(DEFAULT_POW_M_KIB, 4_096);
    assert_eq!(DEFAULT_POW_T_COST, 1);
    assert_eq!(DEFAULT_POW_BITS, 6);

    let (alice_ui, alice_tok, alice_rt, d1) = spawn_bridge("alice-ob").await;
    let (bob_ui, bob_tok, bob_rt, d2) = spawn_bridge("bob-ob").await;
    let (alice, alice_card) = seed_self_cert(&alice_rt, "alice", &dbx_url, &ohttp_url);
    let (mut bob, bob_card) = seed_self_cert(&bob_rt, "bob", &dbx_url, &ohttp_url);

    // Pin each other's ContactCards so zero DNS is required.
    if let FsmpAddress::SelfCertifying { key_id, .. } =
        FsmpAddress::parse(&bob_card.address).unwrap()
    {
        alice_rt
            .open_account_db(&alice)
            .unwrap()
            .put_contact_card(&key_id, &bob_card)
            .unwrap();
    }
    if let FsmpAddress::SelfCertifying { key_id, .. } =
        FsmpAddress::parse(&alice_card.address).unwrap()
    {
        bob_rt
            .open_account_db(&bob)
            .unwrap()
            .put_contact_card(&key_id, &alice_card)
            .unwrap();
    }

    // Add stray whitespace (simulating mobile keyboard autocorrect) -> API strips it and queues in Outbox!
    let spaced_to = format!(" {} ", bob.address.replace('@', "@ "));
    let send_resp: serde_json::Value = client
        .post(format!("{alice_ui}/api/messages/send"))
        .bearer_auth(&alice_tok)
        .json(&serde_json::json!({
            "account": alice.address,
            "to": spaced_to,
            "subject": "Async Outbox test",
            "body": "Queued immediately, delivered in background!"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(send_resp["ok"], true);
    assert_eq!(send_resp["queued"], true);
    assert_eq!(send_resp["folder"], "Outbox");

    // Wait for background Outbox worker to deliver and move Outbox -> Sent.
    let mut delivered = false;
    for _ in 0..50 {
        let sent: serde_json::Value = client
            .get(format!("{alice_ui}/api/messages"))
            .bearer_auth(&alice_tok)
            .query(&[("account", "*"), ("folder", "Sent")])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if sent["messages"].as_array().is_some_and(|a| !a.is_empty()) {
            assert_eq!(sent["messages"][0]["account"], alice.address);
            delivered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(delivered, "expected Outbox message to move to Sent");

    let outbox_after: serde_json::Value = client
        .get(format!("{alice_ui}/api/messages"))
        .bearer_auth(&alice_tok)
        .query(&[("account", "*"), ("folder", "Outbox")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(outbox_after["messages"].as_array().unwrap().is_empty());

    // Bob polls, checks unified INBOX list, moves INBOX -> Archive -> Trash -> INBOX, checks recent_peers.
    let resolver = StaticTestResolver::with_records(HashMap::new());
    let mut bob_dev = bob.device_state().unwrap();
    let bob_db = bob_rt.open_account_db(&bob).unwrap();
    refill_otks_if_needed(&mut bob, &mut bob_dev, &bob_db, &transport, 4)
        .await
        .unwrap();
    let n = poll_once(&bob, &mut bob_dev, &bob_db, &resolver, &transport)
        .await
        .unwrap();
    assert_eq!(n, 1);

    let bob_inbox: serde_json::Value = client
        .get(format!("{bob_ui}/api/messages"))
        .bearer_auth(&bob_tok)
        .query(&[("account", "*"), ("folder", "INBOX")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_inbox["messages"].as_array().unwrap().len(), 1);
    let bob_uid = bob_inbox["messages"][0]["imap_uid"].as_i64().unwrap();

    for target in ["Archive", "Trash", "INBOX"] {
        let mv = client
            .post(format!("{bob_ui}/api/messages/move"))
            .bearer_auth(&bob_tok)
            .json(&serde_json::json!({
                "account": bob.address,
                "uid": bob_uid,
                "folder": target
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(mv.status(), 200);
        let lst: serde_json::Value = client
            .get(format!("{bob_ui}/api/messages"))
            .bearer_auth(&bob_tok)
            .query(&[("account", "*"), ("folder", target)])
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(lst["messages"].as_array().unwrap().len(), 1);
    }

    let contacts: serde_json::Value = client
        .get(format!("{bob_ui}/api/contacts"))
        .bearer_auth(&bob_tok)
        .query(&[("account", bob.address.as_str())])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let peers = contacts["recent_peers"].as_array().unwrap();
    assert!(peers.iter().any(|p| p.as_str() == Some(&alice.address)));

    for d in [d1, d2] {
        let _ = std::fs::remove_dir_all(d);
    }
}
