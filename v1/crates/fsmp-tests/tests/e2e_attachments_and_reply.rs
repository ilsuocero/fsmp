use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use fsmp_bridge::{
    app_state::AppRuntime,
    attachments::OutboundAttachment,
    config::BridgeProfile,
    outbound::{send_mail, OutboundMailRequest},
    poller::{poll_once, refill_otks_if_needed},
    ui_server::build_app_router,
};
use fsmp_crypto::{random_bytes, solve_pow, verify_pow, Ed25519Keypair, XWingKeypair};
use fsmp_directory::handlers_users::open_register_signing_bytes;
use fsmp_identity::{
    ComplianceMode, DeviceGrant, DnsTxtAnchor, DomainPolicy, MembershipAttestation,
    ResolvedDnsRecord, StaticTestResolver,
};
use fsmp_tests::{now_s, spawn_directory, spawn_dropbox, spawn_ohttp, spawn_router};
use fsmp_transport::{OhttpTransport, SsrfPolicy};

fn temp_dir(label: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "fsmp-att-test-{label}-{}",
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

async fn seed_user(
    rt: &AppRuntime,
    dir_url: &str,
    admin_tok: &str,
    fqdn: &str,
    local: &str,
    dbx_url: &str,
    ohttp_url: &str,
) -> BridgeProfile {
    let address = format!("{local}@{fqdn}.fsmp.alt");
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
    let msg = open_register_signing_bytes(fqdn, &address, &user_root.public_key(), now).unwrap();
    let sig = user_root.sign(&msg);
    let resp = reqwest::Client::new()
        .post(format!("{dir_url}/v1/register"))
        .bearer_auth(admin_tok)
        .json(&serde_json::json!({
            "address": address,
            "user_root_pk": user_root.public_key(),
            "devices": [grant],
            "logical_time_s": now,
            "register_sig": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    rt.save_user_root_vault(&address, &user_root).unwrap();
    let prof = BridgeProfile {
        address: address.clone(),
        device_id: dev_id,
        user_root_pk: user_root.public_key(),
        device_sign_seed_hex: hex::encode(dev_sign.seed_bytes()),
        device_spk_sk_hex: hex::encode(&*dev_spk.to_secret_bytes()),
        device_grant: grant,
        membership_attestation: None,
        dropbox_url: dbx_url.to_string(),
        ohttp_relay_url: ohttp_url.to_string(),
        directory_url: Some(dir_url.to_string()),
        domain_policy: Some(DomainPolicy::OpenProvider),
        local_password: hex::encode(random_bytes::<8>()),
        vault_master_key_hex: hex::encode(random_bytes::<32>()),
        next_otk_id: 1,
    };
    let mut g = rt.accounts.lock().unwrap();
    g.accounts.push(prof.clone());
    rt.save_accounts(&g).unwrap();
    prof
}

#[tokio::test]
async fn e2e_parallel_pow_overflow_body_and_padme_attachments() {
    // 1. Parallel solve_pow matches verify_pow.
    let proof = solve_pow(b"parallel-test-challenge", 2048, 1, 7).unwrap();
    assert!(verify_pow(b"parallel-test-challenge", &proof, 2048, 1, 7).is_ok());
    assert!(verify_pow(b"wrong-challenge", &proof, 2048, 1, 7).is_err());

    // 2. Local directory (OrgOnly so we verify MembershipAttestation fits inside 2786 B!), dropbox, and OHTTP.
    let fqdn = "atttest.com";
    let (dir_url, dir_kp, dir_adm) = spawn_directory(
        fqdn,
        DomainPolicy::OrgOnly,
        ComplianceMode::ModelA,
        vec![],
        None,
    )
    .await;
    let pass_issuer = Ed25519Keypair::generate();
    let (dbx_url, _dbx_adm) = spawn_dropbox(pass_issuer.public_key(), 16, 16, None).await;
    let (ohttp_url, ohttp_cfg) = spawn_ohttp().await;
    let transport =
        OhttpTransport::new(ohttp_url.clone(), ohttp_cfg, SsrfPolicy::for_local_tests()).unwrap();

    let mut records = HashMap::new();
    records.insert(
        fqdn.to_string(),
        ResolvedDnsRecord {
            anchor: DnsTxtAnchor {
                domain_root_pk: dir_kp.public_key(),
                directory_url: dir_url.clone(),
                policy: DomainPolicy::OrgOnly,
                compliance: ComplianceMode::ModelA,
                archive_pk: None,
                witnesses: vec![],
                witness_quorum: 0,
            },
            dnssec_validated: true,
        },
    );
    let resolver = StaticTestResolver::with_records(records);

    let (alice_ui, alice_tok, alice_rt, d1) = spawn_bridge("alice").await;
    let (bob_ui, bob_tok, bob_rt, d2) = spawn_bridge("bob").await;
    let mut alice = seed_user(
        &alice_rt, &dir_url, &dir_adm, fqdn, "alice", &dbx_url, &ohttp_url,
    )
    .await;
    let mut bob = seed_user(
        &bob_rt, &dir_url, &dir_adm, fqdn, "bob", &dbx_url, &ohttp_url,
    )
    .await;
    let now = now_s();
    alice.domain_policy = Some(DomainPolicy::OrgOnly);
    alice.membership_attestation = Some(
        MembershipAttestation::issue(
            &dir_kp,
            fqdn.to_string(),
            alice.address.clone(),
            alice.user_root_pk,
            now,
            now + 72 * 3600,
            1,
        )
        .unwrap(),
    );
    bob.domain_policy = Some(DomainPolicy::OrgOnly);
    bob.membership_attestation = Some(
        MembershipAttestation::issue(
            &dir_kp,
            fqdn.to_string(),
            bob.address.clone(),
            bob.user_root_pk,
            now,
            now + 72 * 3600,
            2,
        )
        .unwrap(),
    );

    let client = reqwest::Client::new();

    // 3. Staging > 25 MiB MUST fail with 413.
    let oversized = vec![0u8; 25 * 1024 * 1024 + 1];
    let stage_bad = client
        .post(format!(
            "{alice_ui}/api/messages/attachments/stage?filename=big.bin"
        ))
        .bearer_auth(&alice_tok)
        .body(oversized)
        .send()
        .await
        .unwrap();
    assert_eq!(stage_bad.status(), 413);

    // 4. Alice (org_only + MembershipAttestation!) sends long body (> 4 KiB) + TWO attachments.
    let long_body = "FSMP post-quantum long message line.\n".repeat(140); // ~5180 bytes
    assert!(long_body.len() > 4096);
    let binary_payload: Vec<u8> = (0..(600 * 1024))
        .map(|i| ((i * 31 + 7) % 256) as u8)
        .collect();
    let notes_payload = b"Attachment #2 verification notes.\n".repeat(60); // ~2 KiB
    let alice_dev = alice.device_state().unwrap();
    let alice_db = alice_rt.open_account_db(&alice).unwrap();
    let (_sent_uid, frames) = send_mail(
        &alice,
        &alice_dev,
        &alice_db,
        &resolver,
        &transport,
        &OutboundMailRequest {
            to: vec![bob.address.clone()],
            cc: vec![],
            bcc: vec![],
            subject: "Large body + 2 attachments".to_string(),
            in_reply_to: None,
            references: vec![],
            text_plain: long_body.clone(),
            text_html: None,
            attachments: vec![
                OutboundAttachment {
                    filename: "report.bin".to_string(),
                    mime_type: "application/octet-stream".to_string(),
                    bytes: binary_payload.clone(),
                },
                OutboundAttachment {
                    filename: "notes.txt".to_string(),
                    mime_type: "text/plain".to_string(),
                    bytes: notes_payload.clone(),
                },
            ],
            blind_pass: None,
            pow_m_kib: 1024,
            pow_t_cost: 1,
            pow_bits: 4,
        },
    )
    .await
    .unwrap();
    assert_eq!(frames, 1);

    // 5. Bob uploads OTKs (binds owner on Dropbox), polls -> full > 4 KiB body restored & BOTH attachments visible.
    let mut bob_dev = bob.device_state().unwrap();
    let bob_db = bob_rt.open_account_db(&bob).unwrap();
    refill_otks_if_needed(&mut bob, &mut bob_dev, &bob_db, &transport, 4)
        .await
        .unwrap();
    let n = poll_once(&bob, &mut bob_dev, &bob_db, &resolver, &transport)
        .await
        .unwrap();
    assert_eq!(n, 1);

    let list: serde_json::Value = client
        .get(format!("{bob_ui}/api/messages"))
        .bearer_auth(&bob_tok)
        .query(&[("account", bob.address.as_str()), ("folder", "INBOX")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let msg = &list["messages"][0];
    assert_eq!(msg["body_text"].as_str().unwrap(), long_body);
    let atts = msg["attachments"].as_array().unwrap();
    assert_eq!(atts.len(), 2);
    assert_eq!(atts[0]["filename"], "report.bin");
    assert_eq!(atts[1]["filename"], "notes.txt");
    let blob_id_hex = atts[0]["blob_id_hex"].as_str().unwrap().to_string();
    let notes_blob_hex = atts[1]["blob_id_hex"].as_str().unwrap().to_string();
    let bob_uid = msg["imap_uid"].as_i64().unwrap();
    let orig_msg_id = msg["msg_id_hex"].as_str().unwrap().to_string();

    // 6. Bob downloads BOTH raw attachments via REST API -> exact byte-for-byte match!
    let dl = client
        .get(format!("{bob_ui}/api/messages/attachment/raw"))
        .bearer_auth(&bob_tok)
        .query(&[
            ("account", bob.address.as_str()),
            ("uid", &bob_uid.to_string()),
            ("blob_id", blob_id_hex.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), 200);
    let downloaded = dl.bytes().await.unwrap().to_vec();
    assert_eq!(downloaded, binary_payload);

    let dl2 = client
        .get(format!("{bob_ui}/api/messages/attachment/raw"))
        .bearer_auth(&bob_tok)
        .query(&[
            ("account", bob.address.as_str()),
            ("uid", &bob_uid.to_string()),
            ("blob_id", notes_blob_hex.as_str()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(dl2.status(), 200);
    assert_eq!(dl2.bytes().await.unwrap().to_vec(), notes_payload);

    // 7. Bob forwards the attachment (and replies with in_reply_to) back to Alice via send_mail.
    let (_fwd_uid, fwd_frames) = send_mail(
        &bob,
        &bob_dev,
        &bob_db,
        &resolver,
        &transport,
        &OutboundMailRequest {
            to: vec![alice.address.clone()],
            cc: vec![],
            bcc: vec![],
            subject: "Re: Fwd: Large body + attachment".to_string(),
            in_reply_to: Some(orig_msg_id.clone()),
            references: vec![orig_msg_id.clone()],
            text_plain: "Got it, forwarding back!".to_string(),
            text_html: None,
            attachments: vec![OutboundAttachment {
                filename: "report.bin".to_string(),
                mime_type: "application/octet-stream".to_string(),
                bytes: downloaded,
            }],
            blind_pass: None,
            pow_m_kib: 1024,
            pow_t_cost: 1,
            pow_bits: 4,
        },
    )
    .await
    .unwrap();
    assert_eq!(fwd_frames, 1);

    let mut alice_dev_rx = alice.device_state().unwrap();
    refill_otks_if_needed(&mut alice, &mut alice_dev_rx, &alice_db, &transport, 4)
        .await
        .unwrap();
    let n2 = poll_once(&alice, &mut alice_dev_rx, &alice_db, &resolver, &transport)
        .await
        .unwrap();
    assert_eq!(n2, 1);
    let alice_inbox = alice_db.list_folder("INBOX").unwrap();
    assert_eq!(alice_inbox.len(), 1);
    assert_eq!(
        alice_inbox[0].1.in_reply_to.as_deref(),
        Some(orig_msg_id.as_str())
    );
    assert_eq!(alice_inbox[0].1.attachments.len(), 1);
    assert_eq!(
        alice_inbox[0].1.attachments[0].plain_size,
        binary_payload.len() as u64
    );

    // 8. Delete Bob's received message via REST API and verify orphan cached blob cleanup.
    let cached_blob = d2.join("blobs").join(format!("{blob_id_hex}.enc"));
    assert!(cached_blob.exists(), "expected cached attachment blob");
    let del_ok = client
        .post(format!("{bob_ui}/api/messages/delete"))
        .bearer_auth(&bob_tok)
        .json(&serde_json::json!({
            "account": bob.address,
            "uid": bob_uid,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(del_ok.status(), 200);
    let del_json: serde_json::Value = del_ok.json().await.unwrap();
    assert_eq!(del_json["deleted"], true);

    let list_after: serde_json::Value = client
        .get(format!("{bob_ui}/api/messages"))
        .bearer_auth(&bob_tok)
        .query(&[("account", bob.address.as_str()), ("folder", "INBOX")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(list_after["messages"].as_array().unwrap().is_empty());
    assert!(!cached_blob.exists(), "expected orphan blob cache removed");

    let del_again = client
        .post(format!("{bob_ui}/api/messages/delete"))
        .bearer_auth(&bob_tok)
        .json(&serde_json::json!({
            "account": bob.address,
            "uid": bob_uid,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(del_again.status(), 404);

    for d in [d1, d2] {
        let _ = std::fs::remove_dir_all(d);
    }
}
