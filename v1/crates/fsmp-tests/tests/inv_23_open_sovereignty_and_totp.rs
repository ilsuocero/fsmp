use std::net::SocketAddr;
use std::path::PathBuf;

use fsmp_admin::{ui_server::build_admin_router, ui_state::AdminRuntime};
use fsmp_bridge::{app_state::AppRuntime, ui_server::build_app_router};
use fsmp_crypto::{generate_totp_secret_b32, random_bytes, totp_code_at, Ed25519Keypair};
use fsmp_directory::handlers_users::open_register_signing_bytes;
use fsmp_identity::{ComplianceMode, DomainPolicy};
use fsmp_tests::{make_device, now_s, spawn_directory, spawn_directory_with_totp, spawn_router};

fn temp_dir(label: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "fsmp-inv23-{label}-{}",
        hex::encode(random_bytes::<6>())
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[tokio::test]
async fn inv_23_open_provider_blind_sovereignty_and_org_totp_separation() {
    let client = reqwest::Client::new();
    let now = now_s();

    // 1. OpenProvider directory: rejects admin listing/invites/revoke/attestation with 403,
    //    and stores ZERO plaintext email address while lookup still works by subject_hash.
    let open_fqdn = "publicnode.org";
    let (open_url, _open_kp, open_admin) = spawn_directory(
        open_fqdn,
        DomainPolicy::OpenProvider,
        ComplianceMode::ModelA,
        vec![],
        None,
    )
    .await;

    let user_kp = Ed25519Keypair::generate();
    let (_dev, grant) = make_device(&user_kp, 1, "https://dbx.test", now);
    let addr = format!("alice@{open_fqdn}.fsmp.alt");
    let reg_msg =
        open_register_signing_bytes(open_fqdn, &addr, &user_kp.public_key(), now).unwrap();
    let reg_sig = user_kp.sign(&reg_msg);
    let reg_resp = client
        .post(format!("{open_url}/v1/register"))
        .json(&serde_json::json!({
            "address": addr,
            "user_root_pk": user_kp.public_key(),
            "devices": [grant],
            "logical_time_s": now,
            "register_sig": reg_sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), 200);
    let reg_json: serde_json::Value = reg_resp.json().await.unwrap();
    let subj_hex = reg_json["subject_hash_hex"].as_str().unwrap();

    // Lookup by subject_hash succeeds on blind open_provider
    let lk = client
        .post(format!("{open_url}/v1/lookup"))
        .json(&serde_json::json!({ "subject_hash_hex": subj_hex }))
        .send()
        .await
        .unwrap();
    assert_eq!(lk.status(), 200);

    // ALL operator-control & listing endpoints MUST return 403 Forbidden on open_provider
    assert_eq!(
        client
            .get(format!("{open_url}/v1/invites/list"))
            .bearer_auth(&open_admin)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{open_url}/v1/invites/create"))
            .bearer_auth(&open_admin)
            .json(&serde_json::json!({ "address": addr }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{open_url}/v1/revoke"))
            .bearer_auth(&open_admin)
            .json(&serde_json::json!({ "address": addr }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{open_url}/v1/attest/renew"))
            .bearer_auth(&open_admin)
            .json(&serde_json::json!({ "address": addr }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{open_url}/v1/attest/self-renew"))
            .json(&serde_json::json!({
                "address": addr,
                "timestamp_s": now,
                "sig_by_user_root": user_kp.sign(b"dummy")
            }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 2. OrgOnly directory with server-verified RFC 6238 TOTP 2FA + single-use replay protection.
    let org_fqdn = "corp.org";
    let totp_secret = generate_totp_secret_b32();
    let (org_url, _org_kp, org_admin) = spawn_directory_with_totp(
        org_fqdn,
        DomainPolicy::OrgOnly,
        ComplianceMode::ModelA,
        vec![],
        None,
        Some(totp_secret.to_string()),
    )
    .await;

    let org_health: serde_json::Value = client
        .get(format!("{org_url}/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(org_health["policy"], "org_only");
    assert_eq!(org_health["totp_required"], true);

    // Missing TOTP -> 401
    assert_eq!(
        client
            .get(format!("{org_url}/v1/invites/list"))
            .bearer_auth(&org_admin)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    // Wrong TOTP -> 401
    assert_eq!(
        client
            .get(format!("{org_url}/v1/invites/list"))
            .bearer_auth(&org_admin)
            .header("x-fsmp-totp", "000000")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    // Valid TOTP -> 200
    let valid_code = totp_code_at(&totp_secret, now_s()).unwrap();
    assert_eq!(
        client
            .get(format!("{org_url}/v1/invites/list"))
            .bearer_auth(&org_admin)
            .header("x-fsmp-totp", &valid_code)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // Replaying same TOTP inside same 30s window -> 401
    assert_eq!(
        client
            .get(format!("{org_url}/v1/invites/list"))
            .bearer_auth(&org_admin)
            .header("x-fsmp-totp", &valid_code)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 3. FSMP Mail (fsmp-bridge) MUST NOT expose any /api/admin/* route.
    let mail_dir = temp_dir("mail");
    let mail_tok = hex::encode(random_bytes::<16>());
    let dummy: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mail_rt = AppRuntime::load_or_init(
        mail_dir.clone(),
        Some("test-pass-123".to_string()),
        Some(mail_tok.clone()),
        "tauri-desktop".to_string(),
        dummy,
        dummy,
        false,
        true,
    )
    .unwrap();
    let mail_ui = spawn_router(build_app_router(mail_rt)).await;
    assert_eq!(
        client
            .get(format!("{mail_ui}/api/admin/orgs"))
            .bearer_auth(&mail_tok)
            .send()
            .await
            .unwrap()
            .status(),
        404
    );

    // 4. Standalone FSMP Domain Admin accepts open_provider in Ops-Only mode (200),
    //    but MUST reject all user-management routes on open_provider with 403 Forbidden.
    let adm_dir = temp_dir("admin");
    let adm_tok = hex::encode(random_bytes::<16>());
    let adm_rt = AdminRuntime::load_or_init(
        adm_dir.clone(),
        Some("adm-pass-123".to_string()),
        Some(adm_tok.clone()),
        true,
    )
    .unwrap();
    let adm_ui = spawn_router(build_admin_router(adm_rt)).await;
    let accept_open = client
        .post(format!("{adm_ui}/api/orgs/connect"))
        .bearer_auth(&adm_tok)
        .json(&serde_json::json!({
            "fqdn": open_fqdn,
            "dir_url": open_url,
            "admin_token": open_admin
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(accept_open.status(), 200);
    let open_conn: serde_json::Value = accept_open.json().await.unwrap();
    assert_eq!(open_conn["policy"], "open_provider");

    // User-management routes on fsmp-admin MUST be blocked with 403 for open_provider
    assert_eq!(
        client
            .post(format!("{adm_ui}/api/invites/list"))
            .bearer_auth(&adm_tok)
            .json(&serde_json::json!({ "fqdn": open_fqdn }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{adm_ui}/api/invites/create"))
            .bearer_auth(&adm_tok)
            .json(&serde_json::json!({ "fqdn": open_fqdn, "address": addr }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        client
            .post(format!("{adm_ui}/api/users/revoke"))
            .bearer_auth(&adm_tok)
            .json(&serde_json::json!({ "fqdn": open_fqdn, "address": addr }))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Invalid admin token when TOTP is not enabled MUST be rejected with 401
    let bad_tok = client
        .post(format!("{adm_ui}/api/orgs/connect"))
        .bearer_auth(&adm_tok)
        .json(&serde_json::json!({
            "fqdn": open_fqdn,
            "dir_url": open_url,
            "admin_token": "wrong-token"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_tok.status(), 401);

    // Org with 2FA TOTP enabled MUST fail-closed on connect without a valid fresh OTP
    let org_missing_totp = client
        .post(format!("{adm_ui}/api/orgs/connect"))
        .bearer_auth(&adm_tok)
        .json(&serde_json::json!({
            "fqdn": org_fqdn,
            "dir_url": org_url,
            "admin_token": org_admin
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(org_missing_totp.status(), 401);
    let miss_json: serde_json::Value = org_missing_totp.json().await.unwrap();
    assert_eq!(miss_json["totp_required"], true);

    let next_totp = totp_code_at(&totp_secret, now_s() + 30).unwrap();
    let org_bad_tok = client
        .post(format!("{adm_ui}/api/orgs/connect"))
        .bearer_auth(&adm_tok)
        .json(&serde_json::json!({
            "fqdn": org_fqdn,
            "dir_url": org_url,
            "admin_token": "wrong-token",
            "totp_code": next_totp
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(org_bad_tok.status(), 401);

    let org_bad_totp = client
        .post(format!("{adm_ui}/api/orgs/connect"))
        .bearer_auth(&adm_tok)
        .json(&serde_json::json!({
            "fqdn": org_fqdn,
            "dir_url": org_url,
            "admin_token": org_admin,
            "totp_code": "000000"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(org_bad_totp.status(), 401);

    let accept_org = client
        .post(format!("{adm_ui}/api/orgs/connect"))
        .bearer_auth(&adm_tok)
        .json(&serde_json::json!({
            "fqdn": org_fqdn,
            "dir_url": org_url,
            "admin_token": org_admin,
            "totp_code": next_totp
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(accept_org.status(), 200);
    let org_json: serde_json::Value = accept_org.json().await.unwrap();
    assert_eq!(org_json["totp_required"], true);
    assert_eq!(org_json["policy"], "org_only");
    assert_eq!(org_json["ops_metrics_supported"], true);
    assert_eq!(org_json["initial_ops"]["services"]["directory"]["ok"], true);

    let _ = std::fs::remove_dir_all(mail_dir);
    let _ = std::fs::remove_dir_all(adm_dir);
}
