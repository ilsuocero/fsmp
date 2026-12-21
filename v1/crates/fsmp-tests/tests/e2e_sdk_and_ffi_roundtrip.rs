//! End-to-end verification for the extracted `fsmp-client` Rust SDK and the
//! `fsmp-ffi` C-ABI shared/static library over live local Dropbox & OHTTP servers.

use std::ffi::{CStr, CString};
use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD, Engine};
use fsmp as fsmp_ffi;
use fsmp_client::{
    attachments::OutboundAttachment, FsmpClient, OpenRegisterRequest, OutboundMailRequest,
};
use fsmp_crypto::{random_bytes, Ed25519Keypair};
use fsmp_identity::{
    ComplianceMode, DnsTxtAnchor, DomainPolicy, ResolvedDnsRecord, StaticTestResolver,
};
use fsmp_tests::{now_s, spawn_directory, spawn_dropbox, spawn_ohttp};

fn temp_dir(label: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "fsmp-sdk-e2e-{label}-{}",
        hex::encode(random_bytes::<6>())
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn take_cjson(ptr: *mut std::os::raw::c_char) -> serde_json::Value {
    assert!(!ptr.is_null(), "FFI returned null pointer");
    let text = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap().to_string();
    unsafe { fsmp_ffi::fsmp_string_free(ptr) };
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("invalid json '{text}': {e}"))
}

#[tokio::test]
async fn e2e_fsmp_client_sdk_domain_send_poll_attachment() {
    let fqdn = "sdktest.org";
    let (dir_url, dir_kp, _admin) = spawn_directory(
        fqdn,
        DomainPolicy::OpenProvider,
        ComplianceMode::ModelA,
        vec![],
        None,
    )
    .await;
    let pass_kp = Ed25519Keypair::generate();
    let (dbx_url, _) = spawn_dropbox(pass_kp.public_key(), 10, 10, None).await;
    let (ohttp_url, _) = spawn_ohttp().await;

    let mut map = std::collections::HashMap::new();
    map.insert(
        fqdn.to_string(),
        ResolvedDnsRecord {
            anchor: DnsTxtAnchor {
                domain_root_pk: dir_kp.public_key(),
                directory_url: dir_url.clone(),
                policy: DomainPolicy::OpenProvider,
                compliance: ComplianceMode::ModelA,
                archive_pk: None,
                witnesses: vec![],
                witness_quorum: 0,
            },
            dnssec_validated: true,
        },
    );
    let resolver = StaticTestResolver::with_records(map);

    let dir_a = temp_dir("client-a");
    let dir_b = temp_dir("client-b");
    let client_a = FsmpClient::open(&dir_a, "pass-alice", true, false).unwrap();
    let client_b = FsmpClient::open(&dir_b, "pass-bob", true, false).unwrap();

    let alice = client_a
        .register_open_account(&OpenRegisterRequest {
            address: format!("alice@{fqdn}.fsmp.alt"),
            directory_url: dir_url.clone(),
            dropbox_url: dbx_url.clone(),
            ohttp_url: ohttp_url.clone(),
        })
        .await
        .unwrap();
    let bob = client_b
        .register_open_account(&OpenRegisterRequest {
            address: format!("bob@{fqdn}.fsmp.alt"),
            directory_url: dir_url,
            dropbox_url: dbx_url,
            ohttp_url,
        })
        .await
        .unwrap();

    let (_uid, _frames) = client_a
        .send_message(
            &alice.address,
            OutboundMailRequest {
                to: vec![bob.address.clone()],
                cc: vec![],
                bcc: vec![],
                subject: "SDK Hello".to_string(),
                in_reply_to: None,
                references: vec![],
                text_plain: "Sent via fsmp-client SDK!".to_string(),
                text_html: None,
                attachments: vec![OutboundAttachment {
                    filename: "hello.bin".to_string(),
                    mime_type: "application/octet-stream".to_string(),
                    bytes: b"FSMP-SDK-BYTES".to_vec(),
                }],
                blind_pass: None,
                pow_m_kib: 1024,
                pow_t_cost: 1,
                pow_bits: 4,
            },
            Some(&resolver),
        )
        .await
        .unwrap();

    let rx = client_b
        .poll_account(&bob.address, Some(&resolver))
        .await
        .unwrap();
    assert_eq!(rx, 1);

    let inbox = client_b.list_messages(&bob.address, "INBOX").unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].subject, "SDK Hello");
    assert_eq!(inbox[0].attachment_count, 1);

    let view = client_b.read_message(&bob.address, inbox[0].uid).unwrap();
    assert_eq!(view.body_text, "Sent via fsmp-client SDK!");
    assert_eq!(view.attachments, vec!["hello.bin"]);

    assert!(client_b
        .move_message(&bob.address, view.uid, "Archive")
        .unwrap());
    assert_eq!(
        client_b
            .list_messages(&bob.address, "Archive")
            .unwrap()
            .len(),
        1
    );
    assert!(client_b.delete_message(&bob.address, view.uid).unwrap());
    assert_eq!(
        client_b
            .list_messages(&bob.address, "Archive")
            .unwrap()
            .len(),
        0
    );

    let _ = std::fs::remove_dir_all(dir_a);
    let _ = std::fs::remove_dir_all(dir_b);
}

#[tokio::test]
async fn e2e_fsmp_ffi_c_abi_roundtrip_and_totp() {
    let pass_kp = Ed25519Keypair::generate();
    let (dbx_url, _) = spawn_dropbox(pass_kp.public_key(), 10, 10, None).await;
    let (ohttp_url, _) = spawn_ohttp().await;
    let dir = temp_dir("ffi");

    let dir_c = CString::new(dir.to_str().unwrap()).unwrap();
    let pass_c = CString::new("ffi-vault-pass").unwrap();
    let dbx_c = CString::new(dbx_url).unwrap();
    let ohttp_c = CString::new(ohttp_url).unwrap();
    let alice_local = CString::new("alice").unwrap();
    let bob_local = CString::new("bob").unwrap();
    let hint_c = CString::new("example").unwrap();

    // Run blocking C-ABI calls on spawn_blocking so FFI's owned tokio runtime never nests inside ours.
    let res = tokio::task::spawn_blocking(move || {
        assert_eq!(fsmp_ffi::fsmp_abi_version(), 1);
        let mut err_ptr: *mut std::os::raw::c_char = std::ptr::null_mut();
        let handle = unsafe {
            fsmp_ffi::fsmp_client_open(dir_c.as_ptr(), pass_c.as_ptr(), true, false, &mut err_ptr)
        };
        assert!(!handle.is_null(), "fsmp_client_open failed");

        let a = take_cjson(unsafe {
            fsmp_ffi::fsmp_client_create_self_certifying(
                handle,
                alice_local.as_ptr(),
                hint_c.as_ptr(),
                dbx_c.as_ptr(),
                ohttp_c.as_ptr(),
            )
        });
        assert_eq!(a["ok"], true, "create alice failed: {a}");
        let alice_addr = a["address"].as_str().unwrap().to_string();
        let alice_uri = a["contact_card_uri"].as_str().unwrap().to_string();

        let b = take_cjson(unsafe {
            fsmp_ffi::fsmp_client_create_self_certifying(
                handle,
                bob_local.as_ptr(),
                hint_c.as_ptr(),
                dbx_c.as_ptr(),
                ohttp_c.as_ptr(),
            )
        });
        assert_eq!(b["ok"], true);
        let bob_addr = b["address"].as_str().unwrap().to_string();
        let bob_uri = b["contact_card_uri"].as_str().unwrap().to_string();

        let alice_c = CString::new(alice_addr.clone()).unwrap();
        let bob_c = CString::new(bob_addr.clone()).unwrap();
        let bob_uri_c = CString::new(bob_uri).unwrap();
        let imp = take_cjson(unsafe {
            fsmp_ffi::fsmp_client_import_contact_card(handle, alice_c.as_ptr(), bob_uri_c.as_ptr())
        });
        assert_eq!(imp["ok"], true);
        let alice_uri_c = CString::new(alice_uri).unwrap();
        let imp2 = take_cjson(unsafe {
            fsmp_ffi::fsmp_client_import_contact_card(handle, bob_c.as_ptr(), alice_uri_c.as_ptr())
        });
        assert_eq!(imp2["ok"], true);

        let send_payload = serde_json::json!({
            "account": alice_addr,
            "to": [bob_addr],
            "subject": "FFI E2EE",
            "text_plain": "Hello across C ABI!",
            "attachments": [{
                "filename": "doc.txt",
                "mime_type": "text/plain",
                "bytes_b64": STANDARD.encode(b"C-ABI-ATT"),
            }],
            "pow_m_kib": 1024,
            "pow_t_cost": 1,
            "pow_bits": 4
        });
        let send_c = CString::new(send_payload.to_string()).unwrap();
        let sent = take_cjson(unsafe { fsmp_ffi::fsmp_client_send_json(handle, send_c.as_ptr()) });
        assert_eq!(sent["ok"], true, "send failed: {sent}");

        let polled = take_cjson(unsafe { fsmp_ffi::fsmp_client_poll_json(handle, bob_c.as_ptr()) });
        assert_eq!(polled["ok"], true);
        assert_eq!(polled["received"], 1);

        let inbox_c = CString::new("INBOX").unwrap();
        let list = take_cjson(unsafe {
            fsmp_ffi::fsmp_client_list_messages_json(handle, bob_c.as_ptr(), inbox_c.as_ptr())
        });
        assert_eq!(list["ok"], true);
        let uid = list["messages"][0]["uid"].as_i64().unwrap();
        let view = take_cjson(unsafe {
            fsmp_ffi::fsmp_client_read_message_json(handle, bob_c.as_ptr(), uid)
        });
        assert_eq!(view["body_text"], "Hello across C ABI!");
        assert_eq!(view["attachments"][0], "doc.txt");

        let bak_pw = CString::new("backup-pw-1234").unwrap();
        let bak = take_cjson(unsafe {
            fsmp_ffi::fsmp_client_export_backup_json(handle, alice_c.as_ptr(), bak_pw.as_ptr())
        });
        assert_eq!(bak["ok"], true);
        let shamir = take_cjson(unsafe {
            fsmp_ffi::fsmp_client_export_shamir_json(handle, alice_c.as_ptr())
        });
        assert_eq!(shamir["shares_json"].as_array().unwrap().len(), 5);

        let fqdn_c = CString::new("acme.com").unwrap();
        let totp = take_cjson(unsafe {
            fsmp_ffi::fsmp_totp_generate_json(fqdn_c.as_ptr(), std::ptr::null())
        });
        let sec = totp["secret_b32"].as_str().unwrap();
        let code = fsmp_crypto::totp_code_at(sec, now_s()).unwrap();
        let sec_c = CString::new(sec).unwrap();
        let code_c = CString::new(code).unwrap();
        let ver = take_cjson(unsafe {
            fsmp_ffi::fsmp_totp_verify_json(sec_c.as_ptr(), code_c.as_ptr(), now_s())
        });
        assert_eq!(ver["valid"], true);

        unsafe { fsmp_ffi::fsmp_client_close(handle) };
    })
    .await;
    res.unwrap();
    let _ = std::fs::remove_dir_all(dir);
}
