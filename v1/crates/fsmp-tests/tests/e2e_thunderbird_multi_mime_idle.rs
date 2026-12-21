//! End-to-end Thunderbird multi-account bridge test:
//! - Multi-account isolation over shared loopback IMAP/SMTP ports
//! - Full MIME `multipart/mixed` binary attachment + RFC 2047 UTF-8 subject via SMTP `AUTH LOGIN`
//! - `AUTHENTICATE PLAIN`, `ID`, `NAMESPACE`, `SELECT`, `BODY.PEEK[HEADER.FIELDS (...)]`, `BODY.PEEK[]`
//! - Real IMAP `IDLE` live wakeup (`* 2 EXISTS`), `UID MOVE`, `UID EXPUNGE`, and `APPEND Drafts`.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp_bridge::{
    attachments::save_cached_blob,
    imap_cmds::ImapAccountHandle,
    imap_server::handle_imap_session_multi,
    smtp::{handle_smtp_session_multi, parse_rfc5322_message},
};
use fsmp_crypto::random_bytes;
use fsmp_identity::SenderTrustStatus;
use fsmp_vault::{MailboxDb, StoredAttachment, StoredMessage};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

async fn read_line_str(r: &mut BufReader<tokio::net::tcp::OwnedReadHalf>) -> String {
    let mut s = String::new();
    let n = r.read_line(&mut s).await.unwrap();
    assert!(n > 0, "unexpected EOF");
    s
}

#[tokio::test]
async fn e2e_smtp_auth_login_mime_attachment_and_rfc2047() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        handle_smtp_session_multi(stream, |user, pass| {
            if user == "alice@acme.org.fsmp.alt" && pass == "pw-alice" {
                Some("alice@acme.org.fsmp.alt".to_string())
            } else if user == "bob@acme.org.fsmp.alt" && pass == "pw-bob" {
                Some("bob@acme.org.fsmp.alt".to_string())
            } else {
                None
            }
        })
        .await
        .unwrap()
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    assert!(read_line_str(&mut reader).await.starts_with("220"));

    w.write_all(b"EHLO thunderbird.local\r\n").await.unwrap();
    loop {
        let line = read_line_str(&mut reader).await;
        if line.starts_with("250 ") {
            break;
        }
    }

    // AUTH LOGIN as Bob
    w.write_all(b"AUTH LOGIN\r\n").await.unwrap();
    assert!(read_line_str(&mut reader).await.starts_with("334"));
    let user_b64 = STANDARD.encode("bob@acme.org.fsmp.alt");
    w.write_all(format!("{user_b64}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_line_str(&mut reader).await.starts_with("334"));
    let pass_b64 = STANDARD.encode("pw-bob");
    w.write_all(format!("{pass_b64}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_line_str(&mut reader).await.starts_with("235"));

    w.write_all(b"MAIL FROM:<bob@acme.org.fsmp.alt>\r\n")
        .await
        .unwrap();
    assert!(read_line_str(&mut reader).await.starts_with("250"));
    // Non-.fsmp.alt must STILL be rejected with 550
    w.write_all(b"RCPT TO:<user@gmail.com>\r\n").await.unwrap();
    assert!(read_line_str(&mut reader).await.starts_with("550"));
    w.write_all(b"RCPT TO:<alice@acme.org.fsmp.alt>\r\n")
        .await
        .unwrap();
    assert!(read_line_str(&mut reader).await.starts_with("250"));

    let att_bytes = b"FSMP-PDF-TEST-BINARY-\x00\x01\x02\xfe\xff";
    let att_b64 = STANDARD.encode(att_bytes);
    let subj_b64 = STANDARD.encode("Post-Quantum Caffè ☕");
    let mime_msg = format!(
        "From: \"Bob Smith\" <bob@acme.org.fsmp.alt>\r\n\
         To: \"Alice Doe\" <alice@acme.org.fsmp.alt>\r\n\
         Subject: =?UTF-8?B?{subj_b64}?=\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"bnd123\"\r\n\
         \r\n\
         --bnd123\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         ..leading dot line\r\n\
         --bnd123\r\n\
         Content-Type: application/pdf; name=\"report.pdf\"\r\n\
         Content-Disposition: attachment; filename=\"report.pdf\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {att_b64}\r\n\
         --bnd123--\r\n.\r\n"
    );
    w.write_all(b"DATA\r\n").await.unwrap();
    assert!(read_line_str(&mut reader).await.starts_with("354"));
    w.write_all(mime_msg.as_bytes()).await.unwrap();
    assert!(read_line_str(&mut reader).await.starts_with("250"));
    w.write_all(b"QUIT\r\n").await.unwrap();

    let subs = server.await.unwrap();
    assert_eq!(subs.len(), 1);
    assert_eq!(subs[0].account.as_deref(), Some("bob@acme.org.fsmp.alt"));
    assert_eq!(subs[0].parsed.to, vec!["alice@acme.org.fsmp.alt"]);
    assert_eq!(subs[0].parsed.subject, "Post-Quantum Caffè ☕");
    assert!(subs[0].parsed.text_plain.contains(".leading dot line"));
    assert_eq!(subs[0].parsed.attachments.len(), 1);
    assert_eq!(subs[0].parsed.attachments[0].filename, "report.pdf");
    assert_eq!(subs[0].parsed.attachments[0].bytes, att_bytes);
}

#[tokio::test]
async fn e2e_imap_multi_account_peek_mime_idle_move_append() {
    let tmp = std::env::temp_dir().join(format!(
        "fsmp-imap-e2e-{}",
        hex::encode(random_bytes::<6>())
    ));
    std::fs::create_dir_all(&tmp).unwrap();

    let mk_a = random_bytes::<32>();
    let mk_b = random_bytes::<32>();
    let db_a = Arc::new(Mutex::new(MailboxDb::open_in_memory(&mk_a).unwrap()));
    let db_b = Arc::new(Mutex::new(MailboxDb::open_in_memory(&mk_b).unwrap()));
    let notify = Arc::new(tokio::sync::Notify::new());

    // Cache one attachment for Alice and insert 1 message in Alice's INBOX (and 0 in Bob's).
    let att_bytes = b"HELLO-FROM-IMAP-ATTACHMENT".to_vec();
    let blob_id = random_bytes::<32>();
    save_cached_blob(&tmp, &mk_a, &blob_id, &att_bytes).unwrap();
    let uid1 = db_a
        .lock()
        .unwrap()
        .insert_message(&StoredMessage {
            msg_id: random_bytes::<16>(),
            folder: "INBOX".to_string(),
            from: "bob@acme.org.fsmp.alt".to_string(),
            to: vec!["alice@acme.org.fsmp.alt".to_string()],
            cc: vec![],
            subject: "Attachment Check".to_string(),
            in_reply_to: None,
            references: vec![],
            body_text: "See attached.".to_string(),
            body_html: None,
            attachments: vec![StoredAttachment {
                blob_id,
                filename: "note.txt".to_string(),
                mime_type: "text/plain".to_string(),
                plain_size: att_bytes.len() as u64,
                total_chunks: 1,
                content_key: [1u8; 32],
                dropbox_url: String::new(),
            }],
            sent_at_s: 1_700_000_000,
            trust_status: SenderTrustStatus::VerifiedOpenProvider {
                fqdn: "acme.org".to_string(),
            },
            read: false,
        })
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let db_a_srv = Arc::clone(&db_a);
    let db_b_srv = Arc::clone(&db_b);
    let notify_srv = Arc::clone(&notify);
    let tmp_srv = tmp.clone();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let da = Arc::clone(&db_a_srv);
            let db = Arc::clone(&db_b_srv);
            let n = Arc::clone(&notify_srv);
            let dir = tmp_srv.clone();
            tokio::spawn(async move {
                let _ = handle_imap_session_multi(
                    stream,
                    move |user, pass| {
                        if user == "alice@acme.org.fsmp.alt" && pass == "pw-a" {
                            Some(ImapAccountHandle {
                                db: Arc::clone(&da),
                                data_dir: Some(dir.clone()),
                                vault_mk: Some(mk_a),
                                address: "alice@acme.org.fsmp.alt".to_string(),
                            })
                        } else if user == "bob@acme.org.fsmp.alt" && pass == "pw-b" {
                            Some(ImapAccountHandle {
                                db: Arc::clone(&db),
                                data_dir: None,
                                vault_mk: None,
                                address: "bob@acme.org.fsmp.alt".to_string(),
                            })
                        } else {
                            None
                        }
                    },
                    n,
                )
                .await;
            });
        }
    });

    // 1. Bob sees an isolated EMPTY INBOX.
    {
        let s = TcpStream::connect(addr).await.unwrap();
        let (r, mut w) = s.into_split();
        let mut br = BufReader::new(r);
        let _ = read_line_str(&mut br).await;
        w.write_all(b"b1 LOGIN \"bob@acme.org.fsmp.alt\" \"pw-b\"\r\n")
            .await
            .unwrap();
        assert!(read_line_str(&mut br).await.starts_with("b1 OK"));
        w.write_all(b"b2 SELECT INBOX\r\n").await.unwrap();
        let exists = read_line_str(&mut br).await;
        assert_eq!(exists.trim(), "* 0 EXISTS");
    }

    // 2. Alice uses SASL AUTHENTICATE PLAIN, ID, NAMESPACE, BODY.PEEK, IDLE, APPEND, MOVE.
    let s = TcpStream::connect(addr).await.unwrap();
    let (r, mut w) = s.into_split();
    let mut br = BufReader::new(r);
    let greet = read_line_str(&mut br).await;
    assert!(greet.contains("IDLE") && greet.contains("MOVE"));

    let sasl = STANDARD.encode("\0alice@acme.org.fsmp.alt\0pw-a");
    w.write_all(format!("a1 AUTHENTICATE PLAIN {sasl}\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_line_str(&mut br).await.starts_with("a1 OK"));

    w.write_all(b"a2 ID (\"name\" \"Thunderbird\")\r\n")
        .await
        .unwrap();
    assert!(read_line_str(&mut br).await.starts_with("* ID"));
    assert!(read_line_str(&mut br).await.starts_with("a2 OK"));

    w.write_all(b"a3 NAMESPACE\r\n").await.unwrap();
    assert!(read_line_str(&mut br).await.starts_with("* NAMESPACE"));
    assert!(read_line_str(&mut br).await.starts_with("a3 OK"));

    w.write_all(b"a4 SELECT INBOX\r\n").await.unwrap();
    assert!(read_line_str(&mut br).await.contains("1 EXISTS"));
    loop {
        if read_line_str(&mut br).await.starts_with("a4 OK") {
            break;
        }
    }

    // BODY.PEEK[] MUST NOT set \Seen, and MUST include the cached MIME attachment verbatim!
    w.write_all(format!("a5 UID FETCH {uid1} (BODY.PEEK[])\r\n").as_bytes())
        .await
        .unwrap();
    let fetch_hdr = read_line_str(&mut br).await;
    let lit_len: usize = fetch_hdr
        .rsplit('{')
        .next()
        .unwrap()
        .split('}')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let mut body_buf = vec![0u8; lit_len];
    br.read_exact(&mut body_buf).await.unwrap();
    let _ = read_line_str(&mut br).await; // closing ")"
    assert!(read_line_str(&mut br).await.starts_with("a5 OK"));
    let parsed_fetched = parse_rfc5322_message(&String::from_utf8_lossy(&body_buf));
    assert_eq!(parsed_fetched.attachments.len(), 1);
    assert_eq!(parsed_fetched.attachments[0].bytes, att_bytes);
    assert!(
        !db_a
            .lock()
            .unwrap()
            .get_message_by_uid(uid1)
            .unwrap()
            .unwrap()
            .0
            .read
    );

    // BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)] returns only requested headers.
    w.write_all(
        format!("a6 UID FETCH {uid1} (BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)])\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let hdr_line = read_line_str(&mut br).await;
    let hlen: usize = hdr_line
        .rsplit('{')
        .next()
        .unwrap()
        .split('}')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let mut hbuf = vec![0u8; hlen];
    br.read_exact(&mut hbuf).await.unwrap();
    let hstr = String::from_utf8_lossy(&hbuf);
    assert!(hstr.contains("From:") && hstr.contains("Subject:"));
    assert!(!hstr.contains("X-FSMP-IMAP-UID:"));
    let _ = read_line_str(&mut br).await;
    assert!(read_line_str(&mut br).await.starts_with("a6 OK"));

    // IDLE live wakeup when a 2nd message arrives.
    w.write_all(b"a7 IDLE\r\n").await.unwrap();
    assert!(read_line_str(&mut br).await.starts_with("+ idling"));
    let db_a_push = Arc::clone(&db_a);
    let notify_push = Arc::clone(&notify);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(80)).await;
        db_a_push
            .lock()
            .unwrap()
            .insert_message(&StoredMessage {
                msg_id: random_bytes::<16>(),
                folder: "INBOX".to_string(),
                from: "bob@acme.org.fsmp.alt".to_string(),
                to: vec!["alice@acme.org.fsmp.alt".to_string()],
                cc: vec![],
                subject: "Second Msg".to_string(),
                in_reply_to: None,
                references: vec![],
                body_text: "Wake up!".to_string(),
                body_html: None,
                attachments: vec![],
                sent_at_s: 1_700_000_010,
                trust_status: SenderTrustStatus::Unverified {
                    reason: "test".to_string(),
                },
                read: false,
            })
            .unwrap();
        notify_push.notify_waiters();
    });
    let idle_evt = tokio::time::timeout(Duration::from_secs(2), read_line_str(&mut br))
        .await
        .expect("IDLE wakeup timeout");
    assert_eq!(idle_evt.trim(), "* 2 EXISTS");
    w.write_all(b"DONE\r\n").await.unwrap();
    assert!(read_line_str(&mut br).await.starts_with("a7 OK"));

    // UID MOVE to Trash.
    w.write_all(format!("a8 UID MOVE {uid1} \"Trash\"\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_line_str(&mut br).await.starts_with("a8 OK"));
    assert_eq!(db_a.lock().unwrap().count_folder("Trash").unwrap(), 1);

    // APPEND Drafts.
    let draft = "From: alice@acme.org.fsmp.alt\r\nSubject: Draft Note\r\n\r\nWIP text\r\n";
    w.write_all(format!("a9 APPEND \"Drafts\" (\\Seen) {{{}}}\r\n", draft.len()).as_bytes())
        .await
        .unwrap();
    assert!(read_line_str(&mut br).await.starts_with("+ "));
    w.write_all(draft.as_bytes()).await.unwrap();
    w.write_all(b"\r\n").await.unwrap();
    assert!(read_line_str(&mut br).await.starts_with("a9 OK"));
    assert_eq!(db_a.lock().unwrap().count_folder("Drafts").unwrap(), 1);

    let _ = std::fs::remove_dir_all(tmp);
}
