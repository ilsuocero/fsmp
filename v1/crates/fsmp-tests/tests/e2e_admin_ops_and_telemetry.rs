//! End-to-end test for zero-PII Ops telemetry, GC/VACUUM, and live tuning
//! across `fsmp-directory`, `fsmp-dropbox`, `fsmp-ohttp`, `fsmp-witness`, and `fsmp-admin`.

use std::path::PathBuf;

use fsmp_admin::{ui_server::build_admin_router, ui_state::AdminRuntime};
use fsmp_crypto::{random_bytes, Ed25519Keypair};
use fsmp_directory::handlers_users::open_register_signing_bytes;
use fsmp_identity::{ComplianceMode, DomainPolicy};
use fsmp_tests::{
    make_device, now_s, spawn_directory, spawn_dropbox, spawn_ohttp_with_admin, spawn_router,
    spawn_witness_with_admin,
};

fn temp_dir(label: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "fsmp-ops-e2e-{label}-{}",
        hex::encode(random_bytes::<6>())
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[tokio::test]
async fn e2e_admin_ops_telemetry_gc_tuning_zero_pii() {
    let client = reqwest::Client::new();
    let now = now_s();
    let open_fqdn = "publicrelay.org";
    let (dir_url, _dir_kp, dir_admin) = spawn_directory(
        open_fqdn,
        DomainPolicy::OpenProvider,
        ComplianceMode::ModelA,
        vec![],
        None,
    )
    .await;
    let pass_kp = Ed25519Keypair::generate();
    let (dbx_url, dbx_admin) = spawn_dropbox(pass_kp.public_key(), 10, 10, None).await;
    let (ohttp_url, _ohttp_cfg) = spawn_ohttp_with_admin(200, &dir_admin, None).await;
    let (wit_url, _wit_kp) = spawn_witness_with_admin(&dir_admin, None).await;

    // Register a blind open_provider user with a distinctive email to verify zero PII leakage.
    let secret_email = format!("secret-person-xyz@{open_fqdn}.fsmp.alt");
    let user_kp = Ed25519Keypair::generate();
    let (_dev, grant) = make_device(&user_kp, 1, &dbx_url, now);
    let reg_msg =
        open_register_signing_bytes(open_fqdn, &secret_email, &user_kp.public_key(), now).unwrap();
    let reg_resp = client
        .post(format!("{dir_url}/v1/register"))
        .json(&serde_json::json!({
            "address": secret_email,
            "user_root_pk": user_kp.public_key(),
            "devices": [grant],
            "logical_time_s": now,
            "register_sig": user_kp.sign(&reg_msg),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), 200);

    // Boot FSMP Domain Admin UI and connect the open_provider node.
    let adm_dir = temp_dir("adm");
    let adm_tok = hex::encode(random_bytes::<16>());
    let adm_rt = AdminRuntime::load_or_init(
        adm_dir.clone(),
        Some("test-pass-123".to_string()),
        Some(adm_tok.clone()),
        true,
    )
    .unwrap();
    let adm_ui = spawn_router(build_admin_router(adm_rt)).await;

    let conn = client
        .post(format!("{adm_ui}/api/orgs/connect"))
        .bearer_auth(&adm_tok)
        .json(&serde_json::json!({
            "fqdn": open_fqdn,
            "dir_url": dir_url,
            "dbx_url": dbx_url,
            "ohttp_url": ohttp_url,
            "witness_url": wit_url,
            "admin_token": dir_admin,
            "dropbox_admin_token": dbx_admin,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(conn.status(), 200);
    let conn_json: serde_json::Value = conn.json().await.unwrap();
    assert_eq!(conn_json["policy"], "open_provider");
    assert_eq!(conn_json["ops_metrics_supported"], true);

    // Fetch Ops metrics for all 4 services and assert zero PII leakage.
    let metrics_resp = client
        .post(format!("{adm_ui}/api/ops/metrics"))
        .bearer_auth(&adm_tok)
        .json(&serde_json::json!({ "fqdn": open_fqdn }))
        .send()
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), 200);
    let raw_text = metrics_resp.text().await.unwrap();
    assert!(
        !raw_text.contains("secret-person-xyz"),
        "ops telemetry MUST NEVER leak email addresses!"
    );
    let m: serde_json::Value = serde_json::from_str(&raw_text).unwrap();
    assert_eq!(m["services"]["directory"]["ops_supported"], true);
    assert_eq!(m["services"]["directory"]["metrics"]["kt_tree_size"], 1);
    assert!(m["services"]["directory"]["metrics"]["active_invites"].is_null());
    assert_eq!(m["services"]["dropbox"]["ops_supported"], true);
    assert_eq!(m["services"]["ohttp"]["ops_supported"], true);
    assert_eq!(m["services"]["witness"]["ops_supported"], true);
    assert!(m["services"]["directory"]["system"]["rss_kib"].is_number());

    // Run manual GC + VACUUM via admin console.
    let gc_resp = client
        .post(format!("{adm_ui}/api/ops/gc"))
        .bearer_auth(&adm_tok)
        .json(&serde_json::json!({ "fqdn": open_fqdn }))
        .send()
        .await
        .unwrap();
    assert_eq!(gc_resp.status(), 200);
    let gc: serde_json::Value = gc_resp.json().await.unwrap();
    assert_eq!(gc["ok"], true);

    // Tune Dropbox PoW and both rate limits live without restarting!
    let tune_resp = client
        .post(format!("{adm_ui}/api/ops/tune"))
        .bearer_auth(&adm_tok)
        .json(&serde_json::json!({
            "fqdn": open_fqdn,
            "min_pow_m_kib": 8192,
            "min_pow_t_cost": 2,
            "min_pow_bits": 7,
            "dropbox_rate_limit_per_min": 420,
            "ohttp_rate_limit_per_min": 333,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(tune_resp.status(), 200);

    // Confirm Dropbox /v1/health advertises the new live PoW immediately.
    let dbx_health: serde_json::Value = client
        .get(format!("{dbx_url}/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(dbx_health["pow"]["m_cost_kib"], 8192);
    assert_eq!(dbx_health["pow"]["t_cost"], 2);
    assert_eq!(dbx_health["pow"]["difficulty_bits"], 7);

    // Unauthenticated /api/ops/metrics direct on dropbox/ohttp/witness MUST return 401.
    assert_eq!(
        client
            .get(format!("{dbx_url}/v1/ops/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .get(format!("{ohttp_url}/v1/ops/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        client
            .get(format!("{wit_url}/v1/ops/metrics"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    let _ = std::fs::remove_dir_all(adm_dir);
}
