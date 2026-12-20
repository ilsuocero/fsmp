//! Adversarial tests verifying INV-15 through INV-20 (Split-plane, DoS lanes,
//! SSRF, strict `.fsmp.alt`/SMTP 550, encrypted vault/stable UIDs, HMAC rate-limit & TTL).

use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_bridge::smtp::{parse_rfc5322_message, validate_smtp_recipient};
use fsmp_crypto::{issue_blind_pass, solve_pow, Ed25519Keypair};
use fsmp_dropbox::UNIFORM_FRAME_TTL_S;
use fsmp_envelope::seal_cover_frame;
use fsmp_identity::{FsmpAddress, SenderTrustStatus};
use fsmp_tests::{now_s, spawn_dropbox};
use fsmp_transport::{IpRateLimiter, SsrfPolicy};
use fsmp_vault::{MailboxDb, StoredMessage};

#[tokio::test]
async fn inv_15_split_plane_dropbox_independent() {
    // Blind Dropbox accepts deposits for arbitrary opaque mailbox_id with NO Directory.
    let pass_kp = Ed25519Keypair::generate();
    let (dbx_url, _) = spawn_dropbox(pass_kp.public_key(), 10, 10, None).await;
    let mb_id = fsmp_crypto::random_bytes::<32>();
    let frame = seal_cover_frame(&mb_id);
    let pass = issue_blind_pass(&pass_kp, mb_id, now_s() + 3600);

    let resp = reqwest::Client::new()
        .post(format!("{dbx_url}/v1/frames"))
        .json(&serde_json::json!({
            "mailbox_id_hex": hex::encode(mb_id),
            "frame_b64": STANDARD.encode(frame),
            "blind_pass": pass
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
}

#[tokio::test]
async fn inv_16_isolated_pass_vs_pow_quotas() {
    let pass_kp = Ed25519Keypair::generate();
    // pow_cap = 1, pass_cap = 2.
    let (dbx_url, _) = spawn_dropbox(pass_kp.public_key(), 2, 1, None).await;
    let mb_id = fsmp_crypto::random_bytes::<32>();
    let client = reqwest::Client::new();

    // Fill PoW lane to 100%.
    let f1 = seal_cover_frame(&mb_id);
    let mut ch1 = Vec::new();
    ch1.extend_from_slice(&mb_id);
    ch1.extend_from_slice(blake3::hash(&f1).as_bytes());
    let pow1 = solve_pow(&ch1, 1024, 1, 4).unwrap();
    assert_eq!(
        client
            .post(format!("{dbx_url}/v1/frames"))
            .json(&serde_json::json!({
                "mailbox_id_hex": hex::encode(mb_id),
                "frame_b64": STANDARD.encode(f1),
                "pow": pow1
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    // Second PoW frame rejected (507 Insufficient Storage).
    let f2 = seal_cover_frame(&mb_id);
    let mut ch2 = Vec::new();
    ch2.extend_from_slice(&mb_id);
    ch2.extend_from_slice(blake3::hash(&f2).as_bytes());
    let pow2 = solve_pow(&ch2, 1024, 1, 4).unwrap();
    assert_eq!(
        client
            .post(format!("{dbx_url}/v1/frames"))
            .json(&serde_json::json!({
                "mailbox_id_hex": hex::encode(mb_id),
                "frame_b64": STANDARD.encode(f2),
                "pow": pow2
            }))
            .send()
            .await
            .unwrap()
            .status(),
        507
    );

    // Pass lane MUST STILL accept legitimate frames!
    let f_pass = seal_cover_frame(&mb_id);
    let pass = issue_blind_pass(&pass_kp, mb_id, now_s() + 3600);
    assert_eq!(
        client
            .post(format!("{dbx_url}/v1/frames"))
            .json(&serde_json::json!({
                "mailbox_id_hex": hex::encode(mb_id),
                "frame_b64": STANDARD.encode(f_pass),
                "blind_pass": pass
            }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

#[test]
fn inv_17_ssrf_and_redirect_blocked() {
    let policy = SsrfPolicy::default();
    for bad in [
        "http://dir.acme.com",
        "https://127.0.0.1/admin",
        "https://localhost/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal",
        "https://192.168.1.10/router",
        "https://[::1]/x",
        "https://user:pass@dir.acme.com/",
        "https://service.internal/",
    ] {
        assert!(
            policy.validate_url(bad).is_err(),
            "expected SSRF block for {bad}"
        );
    }
    assert!(policy
        .validate_url("https://dir.acme.com/v1/lookup")
        .is_ok());
}

#[test]
fn inv_18_strict_alt_grammar_and_smtp_550() {
    assert!(validate_smtp_recipient("<alice@acme.com>")
        .unwrap_err()
        .starts_with("550 "));
    assert!(validate_smtp_recipient("<alice@acme.com.fsmp>")
        .unwrap_err()
        .starts_with("550 "));
    assert!(validate_smtp_recipient("<alice@alba-mja2.fsmp.alt>")
        .unwrap_err()
        .starts_with("550 "));
    assert!(validate_smtp_recipient("<alice@acme.com.fsmp.alt>").is_ok());

    let parsed = parse_rfc5322_message(
        "To: bob@acme.com.fsmp.alt\r\nCc: carol@acme.com.fsmp.alt\r\nSubject: Thread\r\nIn-Reply-To: <m1@fsmp.alt>\r\nReferences: <m0@fsmp.alt> <m1@fsmp.alt>\r\nContent-Type: text/html\r\n\r\n<p>Hello</p>",
    );
    assert_eq!(parsed.cc, vec!["carol@acme.com.fsmp.alt"]);
    assert_eq!(parsed.in_reply_to.as_deref(), Some("<m1@fsmp.alt>"));
    assert_eq!(parsed.references.len(), 2);
    assert_eq!(parsed.text_html.as_deref(), Some("<p>Hello</p>"));
    assert!(FsmpAddress::parse("alice@acme.com.fsmp.alt").is_ok());
}

#[test]
fn inv_19_encrypted_vault_and_stable_imap_uids() {
    let tmp = std::env::temp_dir().join(format!(
        "fsmp-v1-mb-{}",
        hex::encode(fsmp_crypto::random_bytes::<6>())
    ));
    let db_path = tmp.join("mailbox.sqlite");
    let db = MailboxDb::open(&db_path, &[0x55; 32]).unwrap();

    let mk = |id: u8, subj: &str| StoredMessage {
        msg_id: [id; 16],
        folder: "INBOX".into(),
        from: "alice@acme.com.fsmp.alt".into(),
        to: vec!["bob@acme.com.fsmp.alt".into()],
        cc: vec![],
        subject: subj.into(),
        in_reply_to: None,
        references: vec![],
        body_text: "ULTRA-SECRET-PLAINTEXT-NEEDLE".into(),
        body_html: None,
        attachments: vec![],
        sent_at_s: now_s(),
        trust_status: SenderTrustStatus::VerifiedOpenProvider {
            fqdn: "acme.com".into(),
        },
        read: false,
    };

    let uid1 = db.insert_message(&mk(1, "First")).unwrap();
    let uid2 = db.insert_message(&mk(2, "Second")).unwrap();
    assert!(db.delete_by_uid(uid1).unwrap());
    let uid3 = db.insert_message(&mk(3, "Third")).unwrap();

    // Deleting uid1 MUST NOT shift uid2, and uid3 MUST be strictly greater.
    assert!(uid3 > uid2 && uid2 > uid1);
    let list = db.list_folder("INBOX").unwrap();
    assert_eq!(list[0].0, uid2);
    assert_eq!(list[1].0, uid3);

    // Raw SQLite file MUST NOT contain plaintext email body or subject.
    drop(db);
    let raw = std::fs::read(&db_path).unwrap();
    let lossy = String::from_utf8_lossy(&raw);
    assert!(!lossy.contains("ULTRA-SECRET-PLAINTEXT-NEEDLE"));
    assert!(!lossy.contains("Second"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn inv_20_hmac_rate_limit_and_uniform_ttl() {
    let limiter = IpRateLimiter::new([0x33; 32], Duration::from_secs(60), 2);
    let bucket_a = limiter.bucket_key("203.0.113.10");
    let bucket_b = limiter.bucket_key("203.0.113.11");
    assert_ne!(bucket_a, bucket_b);
    assert!(limiter.check_and_record("203.0.113.10"));
    assert!(limiter.check_and_record("203.0.113.10"));
    assert!(!limiter.check_and_record("203.0.113.10"));

    // Verify Dropbox ignores any client-supplied TTL field and enforces uniform 14d TTL.
    let pass_kp = Ed25519Keypair::generate();
    let (dbx_url, _) = spawn_dropbox(pass_kp.public_key(), 10, 10, None).await;
    let mb_id = fsmp_crypto::random_bytes::<32>();
    let frame = seal_cover_frame(&mb_id);
    let now = now_s();
    let pass = issue_blind_pass(&pass_kp, mb_id, now + 3600);
    let resp: serde_json::Value = reqwest::Client::new()
        .post(format!("{dbx_url}/v1/frames"))
        .json(&serde_json::json!({
            "mailbox_id_hex": hex::encode(mb_id),
            "frame_b64": STANDARD.encode(frame),
            "blind_pass": pass,
            "ttl_s": 60 // Ignored!
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let exp = resp["expires_at_s"].as_u64().unwrap();
    assert!(exp >= now + UNIFORM_FRAME_TTL_S - 5 && exp <= now + UNIFORM_FRAME_TTL_S + 5);
}
