//! Full end-to-end Thunderbird bridge test:
//! TCP SMTP (AUTH PLAIN + 550 fail-closed + Cc/Bcc/In-Reply-To)
//! -> outbound pipeline (DNSSEC + OHTTP + KT + Witness + OTK + FSM1 + ArchiveProof)
//! -> Model B WORM Archive Gateway (narrasite.com)
//! -> poller (fetch + verify + ACK/delete)
//! -> real TCP IMAP4rev1 (LOGIN, SELECT, UID FETCH, UID STORE + EXPUNGE).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_bridge::{
    config::BridgeProfile,
    imap_server::handle_imap_session,
    outbound::{send_mail, OutboundMailRequest},
    poller::{poll_once, refill_otks_if_needed},
    smtp::handle_smtp_session,
};
use fsmp_crypto::{Ed25519Keypair, XWingKeypair};
use fsmp_directory::handlers_users::open_register_signing_bytes;
use fsmp_dropbox::archive_gw::ArchiveGatewayConfig;
use fsmp_identity::{
    ComplianceMode, DnsTxtAnchor, DomainPolicy, MembershipAttestation, ResolvedDnsRecord,
    StaticTestResolver,
};
use fsmp_tests::{make_device, now_s, spawn_directory, spawn_dropbox, spawn_ohttp, spawn_witness};
use fsmp_transport::{OhttpTransport, SsrfPolicy};
use fsmp_vault::MailboxDb;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn cosign_latest(
    client: &reqwest::Client,
    dir_url: &str,
    domain_pk: fsmp_crypto::Ed25519PublicKey,
    witness_urls: &[&str],
) {
    let sth_resp: serde_json::Value = client
        .get(format!("{dir_url}/v1/kt/sth"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sth: fsmp_kt::SignedTreeHead = serde_json::from_value(sth_resp["sth"].clone()).unwrap();
    for w_url in witness_urls {
        let cp: Option<fsmp_kt::ConsistencyProof> = {
            let prev: serde_json::Value = client
                .get(format!("{w_url}/v1/checkpoint/{}", sth.domain))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            match prev.get("sth").and_then(|s| s["tree_size"].as_u64()) {
                Some(old_size) if old_size < sth.tree_size => Some(
                    client
                        .get(format!("{dir_url}/v1/kt/consistency?old_size={old_size}"))
                        .send()
                        .await
                        .unwrap()
                        .json()
                        .await
                        .unwrap(),
                ),
                _ => None,
            }
        };
        let cs_resp: serde_json::Value = client
            .post(format!("{w_url}/v1/cosign"))
            .json(&serde_json::json!({
                "domain_pk": domain_pk,
                "sth": sth,
                "consistency_proof": cp
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let cosig: fsmp_kt::WitnessCosignature =
            serde_json::from_value(cs_resp["cosig"].clone()).unwrap();
        let st_resp = client
            .post(format!("{dir_url}/v1/kt/cosign"))
            .json(&cosig)
            .send()
            .await
            .unwrap();
        assert_eq!(st_resp.status(), 200);
    }
}

#[tokio::test]
async fn e2e_thunderbird_smtp_ohttp_archive_poller_imap() {
    let now = now_s();
    let client = reqwest::Client::new();

    let (w1_url, w1_kp) = spawn_witness().await;
    let (w2_url, w2_kp) = spawn_witness().await;
    let witnesses = vec![w1_kp.public_key(), w2_kp.public_key()];

    let (fsmpmail_dir, fsmpmail_kp, _) = spawn_directory(
        "fsmpmail.me",
        DomainPolicy::OpenProvider,
        ComplianceMode::ModelA,
        witnesses.clone(),
        None,
    )
    .await;
    let narra_archive_kp = XWingKeypair::generate().unwrap();
    let (narra_dir, narra_kp, narra_admin) = spawn_directory(
        "narrasite.com",
        DomainPolicy::OrgOnly,
        ComplianceMode::ArchiveRequired,
        witnesses.clone(),
        Some(narra_archive_kp.public_key()),
    )
    .await;

    let pass_kp = Ed25519Keypair::generate();
    let (alice_dbx, _) = spawn_dropbox(pass_kp.public_key(), 20, 20, None).await;
    let (bob_dbx, bob_dbx_admin) = spawn_dropbox(
        pass_kp.public_key(),
        20,
        20,
        Some(ArchiveGatewayConfig {
            org_fqdn: "narrasite.com".into(),
            archive_kp: narra_archive_kp.clone(),
            gateway_sign_kp: Ed25519Keypair::generate(),
        }),
    )
    .await;
    let (ohttp_url, ohttp_cfg) = spawn_ohttp().await;
    let ohttp =
        OhttpTransport::new(ohttp_url.clone(), ohttp_cfg, SsrfPolicy::for_local_tests()).unwrap();

    // DNSSEC AD=1 anchors for both domains.
    let mut dns_map = HashMap::new();
    dns_map.insert(
        "fsmpmail.me".into(),
        ResolvedDnsRecord {
            anchor: DnsTxtAnchor {
                domain_root_pk: fsmpmail_kp.public_key(),
                directory_url: fsmpmail_dir.clone(),
                policy: DomainPolicy::OpenProvider,
                compliance: ComplianceMode::ModelA,
                archive_pk: None,
                witnesses: witnesses.clone(),
                witness_quorum: 2,
            },
            dnssec_validated: true,
        },
    );
    dns_map.insert(
        "narrasite.com".into(),
        ResolvedDnsRecord {
            anchor: DnsTxtAnchor {
                domain_root_pk: narra_kp.public_key(),
                directory_url: narra_dir.clone(),
                policy: DomainPolicy::OrgOnly,
                compliance: ComplianceMode::ArchiveRequired,
                archive_pk: Some(narra_archive_kp.public_key()),
                witnesses: witnesses.clone(),
                witness_quorum: 2,
            },
            dnssec_validated: true,
        },
    );
    let resolver = StaticTestResolver::with_records(dns_map);

    // Register Alice (open_provider, signed!) & Bob (org_only + archive_required).
    let alice_root = Ed25519Keypair::generate();
    let bob_root = Ed25519Keypair::generate();
    let (alice_dev, alice_grant) = make_device(&alice_root, 1, &alice_dbx, now);
    let (mut bob_dev, bob_grant) = make_device(&bob_root, 2, &bob_dbx, now);

    let reg_sig = alice_root.sign(
        &open_register_signing_bytes(
            "fsmpmail.me",
            "alice@fsmpmail.me.fsmp.alt",
            &alice_root.public_key(),
            now,
        )
        .unwrap(),
    );
    assert_eq!(
        client
            .post(format!("{fsmpmail_dir}/v1/register"))
            .json(&serde_json::json!({
                "address": "alice@fsmpmail.me.fsmp.alt",
                "user_root_pk": alice_root.public_key(),
                "devices": [alice_grant],
                "logical_time_s": now,
                "register_sig": reg_sig
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        client
            .post(format!("{narra_dir}/v1/register"))
            .bearer_auth(&narra_admin)
            .json(&serde_json::json!({
                "address": "bob@narrasite.com.fsmp.alt",
                "user_root_pk": bob_root.public_key(),
                "devices": [bob_grant],
                "logical_time_s": now
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    cosign_latest(
        &client,
        &fsmpmail_dir,
        fsmpmail_kp.public_key(),
        &[&w1_url, &w2_url],
    )
    .await;
    cosign_latest(
        &client,
        &narra_dir,
        narra_kp.public_key(),
        &[&w1_url, &w2_url],
    )
    .await;

    let alice_profile = BridgeProfile {
        address: "alice@fsmpmail.me.fsmp.alt".into(),
        device_id: alice_dev.device_id,
        user_root_pk: alice_root.public_key(),
        device_sign_seed_hex: hex::encode(alice_dev.sign_kp.seed_bytes()),
        device_spk_sk_hex: hex::encode(&*alice_dev.spk.to_secret_bytes()),
        device_grant: alice_grant,
        membership_attestation: None,
        dropbox_url: alice_dbx,
        ohttp_relay_url: ohttp_url.clone(),
        directory_url: Some(fsmpmail_dir),
        domain_policy: Some(DomainPolicy::OpenProvider),
        local_password: "alice-local-pw".into(),
        vault_master_key_hex: hex::encode([0x11u8; 32]),
        next_otk_id: 1,
    };
    let bob_att: MembershipAttestation = client
        .post(format!("{narra_dir}/v1/attest/renew"))
        .bearer_auth(&narra_admin)
        .json(&serde_json::json!({ "address": "bob@narrasite.com.fsmp.alt", "now_s": now }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut bob_profile = BridgeProfile {
        address: "bob@narrasite.com.fsmp.alt".into(),
        device_id: bob_dev.device_id,
        user_root_pk: bob_root.public_key(),
        device_sign_seed_hex: hex::encode(bob_dev.sign_kp.seed_bytes()),
        device_spk_sk_hex: hex::encode(&*bob_dev.spk.to_secret_bytes()),
        device_grant: bob_grant,
        membership_attestation: Some(bob_att),
        dropbox_url: bob_dbx.clone(),
        ohttp_relay_url: ohttp_url,
        directory_url: Some(narra_dir),
        domain_policy: Some(DomainPolicy::OrgOnly),
        local_password: "bob-local-pw".into(),
        vault_master_key_hex: hex::encode([0x22u8; 32]),
        next_otk_id: 1,
    };

    let alice_db = MailboxDb::open_in_memory(&[0x11u8; 32]).unwrap();
    let bob_db = MailboxDb::open_in_memory(&[0x22u8; 32]).unwrap();

    // Bob uploads 2 single-use OTKs to his Dropbox (encrypted locally in SQLite!).
    let uploaded = refill_otks_if_needed(&mut bob_profile, &mut bob_dev, &bob_db, &ohttp, 2)
        .await
        .unwrap();
    assert_eq!(uploaded, 2);

    // 1) Real TCP SMTP session to Alice's bridge.
    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_listener.local_addr().unwrap();
    let smtp_task = tokio::spawn(async move {
        let (stream, _) = smtp_listener.accept().await.unwrap();
        handle_smtp_session(stream, Some("alice-local-pw"))
            .await
            .unwrap()
    });
    let stream = TcpStream::connect(smtp_addr).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    w.write_all(b"EHLO thunderbird.local\r\n").await.unwrap();
    for _ in 0..3 {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
    }
    let auth_b64 = STANDARD.encode("\0alice@fsmpmail.me.fsmp.alt\0alice-local-pw");
    w.write_all(format!("AUTH PLAIN {auth_b64}\r\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("235 "));
    w.write_all(b"MAIL FROM:<alice@fsmpmail.me.fsmp.alt>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    // Non-.fsmp.alt recipient MUST fail closed with 550!
    w.write_all(b"RCPT TO:<victim@gmail.com>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("550 "));
    w.write_all(b"RCPT TO:<bob@narrasite.com.fsmp.alt>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250 "));
    w.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    w.write_all(
        b"To: alice@fsmpmail.me.fsmp.alt\r\nSubject: Thunderbird E2E\r\nIn-Reply-To: <prev@fsmp.alt>\r\n\r\nHello from Thunderbird via FSMP 0.10.0!\r\n.\r\nQUIT\r\n",
    )
    .await
    .unwrap();
    drop(w);
    let submitted = smtp_task.await.unwrap();
    assert_eq!(submitted.len(), 1);
    let (_, parsed_mail) = &submitted[0];
    // bob was in RCPT TO but not in To/Cc => classified as BCC.
    assert_eq!(parsed_mail.bcc, vec!["bob@narrasite.com.fsmp.alt"]);

    // 2) Alice sends via full OHTTP/DNSSEC/KT/Witness/OTK/ArchiveProof pipeline.
    let (_sent_uid, deposited) = send_mail(
        &alice_profile,
        &alice_dev,
        &alice_db,
        &resolver,
        &ohttp,
        &OutboundMailRequest {
            to: vec!["bob@narrasite.com.fsmp.alt".into()],
            cc: vec![],
            bcc: vec![],
            subject: parsed_mail.subject.clone(),
            in_reply_to: parsed_mail.in_reply_to.clone(),
            references: vec![],
            text_plain: parsed_mail.text_plain.clone(),
            text_html: None,
            attachments: vec![],
            blind_pass: None,
            pow_m_kib: 1024,
            pow_t_cost: 1,
            pow_bits: 4,
        },
    )
    .await
    .unwrap();
    assert_eq!(deposited, 1);

    // Verify narra Archive Gateway recorded WORM entry #1.
    let worm: serde_json::Value = client
        .get(format!("{bob_dbx}/v1/archive/log"))
        .bearer_auth(bob_dbx_admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(worm["records"].as_array().unwrap().len(), 1);

    // 3) Bob polls via OHTTP, verifies Alice's KT-pinned key, ACKs/deletes frame from Dropbox.
    let got = poll_once(&bob_profile, &mut bob_dev, &bob_db, &resolver, &ohttp)
        .await
        .unwrap();
    assert_eq!(got, 1);
    // Polling again yields 0 because frame was ACKed and deleted!
    let got2 = poll_once(&bob_profile, &mut bob_dev, &bob_db, &resolver, &ohttp)
        .await
        .unwrap();
    assert_eq!(got2, 0);

    // 4) Real TCP IMAP4rev1 session to Bob's bridge.
    let bob_db = Arc::new(Mutex::new(bob_db));
    let imap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let imap_addr = imap_listener.local_addr().unwrap();
    let imap_db = Arc::clone(&bob_db);
    let imap_task = tokio::spawn(async move {
        let (stream, _) = imap_listener.accept().await.unwrap();
        handle_imap_session(stream, imap_db, "bob-local-pw".into())
            .await
            .unwrap();
    });

    let istream = TcpStream::connect(imap_addr).await.unwrap();
    let (ir, mut iw) = istream.into_split();
    let mut ireader = BufReader::new(ir);
    let mut buf = String::new();
    ireader.read_line(&mut buf).await.unwrap();
    iw.write_all(b"a1 LOGIN bob bob-local-pw\r\n")
        .await
        .unwrap();
    buf.clear();
    ireader.read_line(&mut buf).await.unwrap();
    assert!(buf.starts_with("a1 OK"));

    iw.write_all(b"a2 SELECT INBOX\r\n").await.unwrap();
    let mut select_out = String::new();
    loop {
        buf.clear();
        ireader.read_line(&mut buf).await.unwrap();
        select_out.push_str(&buf);
        if buf.starts_with("a2 ") {
            break;
        }
    }
    assert!(select_out.contains("* 1 EXISTS"));

    iw.write_all(b"a3 UID FETCH 1:* (UID FLAGS BODY.PEEK[])\r\n")
        .await
        .unwrap();
    let mut fetch_out = String::new();
    loop {
        buf.clear();
        ireader.read_line(&mut buf).await.unwrap();
        fetch_out.push_str(&buf);
        if buf.starts_with("a3 ") {
            break;
        }
    }
    assert!(fetch_out.contains("Thunderbird E2E"));
    assert!(fetch_out.contains("Hello from Thunderbird via FSMP 0.10.0!"));
    assert!(fetch_out.contains("X-FSMP-Trust-Status: verified-open-provider; domain=fsmpmail.me"));
    assert!(fetch_out.contains("In-Reply-To: <prev@fsmp.alt>"));

    iw.write_all(b"a4 UID STORE 1 +FLAGS (\\Deleted)\r\n")
        .await
        .unwrap();
    buf.clear();
    ireader.read_line(&mut buf).await.unwrap();
    assert!(buf.starts_with("a4 OK"));

    iw.write_all(b"a5 EXPUNGE\r\n").await.unwrap();
    loop {
        buf.clear();
        ireader.read_line(&mut buf).await.unwrap();
        if buf.starts_with("a5 ") {
            break;
        }
    }
    iw.write_all(b"a6 LOGOUT\r\n").await.unwrap();
    let _ = imap_task.await;
    assert_eq!(bob_db.lock().unwrap().count_folder("INBOX").unwrap(), 0);
}
