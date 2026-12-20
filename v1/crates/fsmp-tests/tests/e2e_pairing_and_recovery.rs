use std::net::SocketAddr;
use std::path::PathBuf;

use fsmp_bridge::{app_state::AppRuntime, config::BridgeProfile, ui_server::build_app_router};
use fsmp_crypto::{random_bytes, Ed25519Keypair, XWingKeypair};
use fsmp_directory::handlers_users::open_register_signing_bytes;
use fsmp_identity::{derive_subject_hash, ComplianceMode, DeviceGrant, DomainPolicy, FsmpAddress};
use fsmp_tests::{now_s, spawn_directory, spawn_dropbox, spawn_ohttp, spawn_router};

fn temp_dir(label: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "fsmp-pair-test-{label}-{}",
        hex::encode(random_bytes::<6>())
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

async fn spawn_bridge_app(label: &str) -> (String, String, AppRuntime, PathBuf) {
    let dir = temp_dir(label);
    let tok = hex::encode(random_bytes::<16>());
    let dummy: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let rt = AppRuntime::load_or_init(
        dir.clone(),
        Some("test-device-pass-123".to_string()),
        Some(tok.clone()),
        if label.starts_with("phone") {
            "android".to_string()
        } else {
            "tauri-desktop".to_string()
        },
        dummy,
        dummy,
        false,
        true,
    )
    .unwrap();
    let url = spawn_router(build_app_router(rt.clone())).await;
    (url, tok, rt, dir)
}

async fn seed_open_account(
    rt: &AppRuntime,
    dir_url: &str,
    fqdn: &str,
    local: &str,
    dbx_url: &str,
    ohttp_url: &str,
) -> (String, [u8; 16]) {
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
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{dir_url}/v1/register"))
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
    g.accounts.push(prof);
    rt.save_accounts(&g).unwrap();
    (address, dev_id)
}

async fn lookup_device_count(dir_url: &str, address: &str) -> usize {
    let parsed = FsmpAddress::parse(address).unwrap();
    let h = derive_subject_hash(&parsed);
    let resp: serde_json::Value = reqwest::Client::new()
        .post(format!("{dir_url}/v1/lookup"))
        .json(&serde_json::json!({ "subject_hash_hex": hex::encode(h) }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    resp["devices"].as_array().unwrap().len()
}

#[tokio::test]
async fn e2e_bidirectional_desktop_qr_pairing_and_recovery() {
    let fqdn = "pairtest.com";
    let (dir_url, _dkp, _adm) = spawn_directory(
        fqdn,
        DomainPolicy::OpenProvider,
        ComplianceMode::ModelA,
        vec![],
        None,
    )
    .await;
    let pass_issuer = Ed25519Keypair::generate();
    let (dbx_url, _dbx_adm) = spawn_dropbox(pass_issuer.public_key(), 16, 16, None).await;
    let (ohttp_url, _ocfg) = spawn_ohttp().await;

    let (desk_url, desk_tok, desk_rt, d1) = spawn_bridge_app("desktop1").await;
    let (phone_url, phone_tok, phone_rt, d2) = spawn_bridge_app("phone1").await;
    let (rec_pw_url, rec_pw_tok, rec_pw_rt, d3) = spawn_bridge_app("rec_pw").await;
    let (rec_vss_url, rec_vss_tok, rec_vss_rt, d4) = spawn_bridge_app("rec_vss").await;
    let client = reqwest::Client::new();

    // --- 1. Desktop -> Phone QR pairing ---
    let (alice, alice_desk_id) =
        seed_open_account(&desk_rt, &dir_url, fqdn, "alice", &dbx_url, &ohttp_url).await;
    assert_eq!(lookup_device_count(&dir_url, &alice).await, 1);

    let exp: serde_json::Value = client
        .post(format!("{desk_url}/api/pairing/export-start"))
        .bearer_auth(&desk_tok)
        .json(&serde_json::json!({ "address": alice }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(exp["ok"], true);
    let pair_uri = exp["pairing_uri"].as_str().unwrap().to_string();
    let pin = exp["pin"].as_str().unwrap().to_string();
    assert!(pair_uri.starts_with("fsmp1://pair-in/"));
    assert_eq!(pin.len(), 6);
    assert!(exp["qr_svg"].as_str().unwrap().contains("<svg"));
    assert_eq!(lookup_device_count(&dir_url, &alice).await, 2);

    // Wrong PIN must return 401.
    let bad_pin = if pin == "000000" { "111111" } else { "000000" };
    let bad = client
        .post(format!("{phone_url}/api/pairing/import"))
        .bearer_auth(&phone_tok)
        .json(&serde_json::json!({ "pairing_uri": pair_uri, "pin": bad_pin }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), 401);

    // Right PIN imports alice on phone with its own distinct device_id.
    let ok_imp = client
        .post(format!("{phone_url}/api/pairing/import"))
        .bearer_auth(&phone_tok)
        .json(&serde_json::json!({ "pairing_uri": pair_uri, "pin": pin }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_imp.status(), 200);
    let alice_on_phone = phone_rt.find_account(&alice).unwrap();
    assert_ne!(alice_on_phone.device_id, alice_desk_id);

    // --- 2. Phone -> Desktop pairing (Desktop ALWAYS emits QR) ---
    let (bob, bob_phone_id) =
        seed_open_account(&phone_rt, &dir_url, fqdn, "bob", &dbx_url, &ohttp_url).await;
    assert_eq!(lookup_device_count(&dir_url, &bob).await, 1);

    let rx: serde_json::Value = client
        .post(format!("{desk_url}/api/pairing/receive-start"))
        .bearer_auth(&desk_tok)
        .json(&serde_json::json!({
            "dropbox_url": dbx_url,
            "ohttp_url": ohttp_url,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rx_uri = rx["pairing_uri"].as_str().unwrap().to_string();
    let rx_pin = rx["pin"].as_str().unwrap().to_string();
    assert!(rx_uri.starts_with("fsmp1://pair-desktop/"));
    assert_eq!(rx_pin.len(), 6);
    assert!(rx["qr_svg"].as_str().unwrap().contains("<svg"));

    // Poll before phone scans -> waiting.
    let p1: serde_json::Value = client
        .post(format!("{desk_url}/api/pairing/receive-poll"))
        .bearer_auth(&desk_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p1["status"], "waiting");

    // Phone scans Desktop's QR + enters PIN and authorizes Desktop's own public keys.
    let fulfill = client
        .post(format!("{phone_url}/api/pairing/fulfill-desktop"))
        .bearer_auth(&phone_tok)
        .json(&serde_json::json!({
            "address": bob,
            "pairing_uri": rx_uri,
            "pin": rx_pin,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(fulfill.status(), 200);
    assert_eq!(lookup_device_count(&dir_url, &bob).await, 2);

    // Desktop poll completes and installs bob with Desktop's own device_id.
    let p2: serde_json::Value = client
        .post(format!("{desk_url}/api/pairing/receive-poll"))
        .bearer_auth(&desk_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p2["status"], "completed");
    assert_eq!(p2["address"], bob);
    let bob_on_desk = desk_rt.find_account(&bob).unwrap();
    assert_ne!(bob_on_desk.device_id, bob_phone_id);

    // --- 3. Password-protected recovery (.fsmp-backup) ---
    let pw_exp: serde_json::Value = client
        .post(format!("{phone_url}/api/recovery/export-password"))
        .bearer_auth(&phone_tok)
        .json(&serde_json::json!({
            "address": alice,
            "passphrase": "CorrectHorseBatteryStaple!",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pw_exp["ok"], true);
    let backup_content = pw_exp["content"].as_str().unwrap().to_string();

    let wrong_pw = client
        .post(format!("{rec_pw_url}/api/recovery/restore-password"))
        .bearer_auth(&rec_pw_tok)
        .json(&serde_json::json!({
            "content": backup_content,
            "passphrase": "WrongPassword999",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_pw.status(), 401);

    let ok_pw = client
        .post(format!("{rec_pw_url}/api/recovery/restore-password"))
        .bearer_auth(&rec_pw_tok)
        .json(&serde_json::json!({
            "content": backup_content,
            "passphrase": "CorrectHorseBatteryStaple!",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_pw.status(), 200);
    assert!(rec_pw_rt.find_account(&alice).is_some());
    assert_eq!(lookup_device_count(&dir_url, &alice).await, 3);

    // --- 4. Five passwordless 3-of-5 Feldman VSS shares (.fsmp-share) ---
    let sh_exp: serde_json::Value = client
        .post(format!("{phone_url}/api/recovery/export-shares"))
        .bearer_auth(&phone_tok)
        .json(&serde_json::json!({ "address": bob }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(sh_exp["ok"], true);
    let files = sh_exp["files"].as_array().unwrap();
    assert_eq!(files.len(), 5);
    let shares: Vec<String> = files
        .iter()
        .map(|f| f["content"].as_str().unwrap().to_string())
        .collect();

    // Only 2 shares must fail (400).
    let two = client
        .post(format!("{rec_vss_url}/api/recovery/restore-shares"))
        .bearer_auth(&rec_vss_tok)
        .json(&serde_json::json!({ "shares_json": [&shares[0], &shares[2]] }))
        .send()
        .await
        .unwrap();
    assert_eq!(two.status(), 400);

    // Tampered share #1 must fail Feldman verification (400).
    let mut tampered: serde_json::Value = serde_json::from_str(&shares[0]).unwrap();
    let orig = tampered["share"]["y_lo"][0].as_u64().unwrap() as u8;
    tampered["share"]["y_lo"][0] = serde_json::json!(orig ^ 1);
    let tampered_str = serde_json::to_string(&tampered).unwrap();
    let bad_vss = client
        .post(format!("{rec_vss_url}/api/recovery/restore-shares"))
        .bearer_auth(&rec_vss_tok)
        .json(&serde_json::json!({ "shares_json": [tampered_str, &shares[2], &shares[4]] }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_vss.status(), 400);

    // Any 3 valid shares (#1, #3, #5) resurrect bob with ZERO password!
    let ok_vss = client
        .post(format!("{rec_vss_url}/api/recovery/restore-shares"))
        .bearer_auth(&rec_vss_tok)
        .json(&serde_json::json!({ "shares_json": [&shares[0], &shares[2], &shares[4]] }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_vss.status(), 200);
    assert!(rec_vss_rt.find_account(&bob).is_some());
    assert_eq!(lookup_device_count(&dir_url, &bob).await, 3);

    for d in [d1, d2, d3, d4] {
        let _ = std::fs::remove_dir_all(d);
    }
}
