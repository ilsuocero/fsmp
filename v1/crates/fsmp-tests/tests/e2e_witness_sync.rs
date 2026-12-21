use std::sync::{Arc, Mutex};
use std::time::Duration;

use fsmp_crypto::{Ed25519Keypair, Ed25519Signature, XWingKeypair};
use fsmp_directory::{db::DirectoryDb, DirectoryState};
use fsmp_identity::{ComplianceMode, DeviceGrant, DomainManifest, DomainPolicy};
use fsmp_kt::{verify_witness_quorum, SignedTreeHead, WitnessCosignature};
use fsmp_tests::{now_s, spawn_router, spawn_witness};

#[tokio::test]
async fn directory_auto_syncs_two_witnesses_across_tree_growth() {
    let (w1_url, w1_kp) = spawn_witness().await;
    let (w2_url, w2_kp) = spawn_witness().await;
    let witness_pks = vec![w1_kp.public_key(), w2_kp.public_key()];

    let fqdn = "autosync.com";
    let dir_kp = Ed25519Keypair::generate();
    let admin = "sync-admin-token-0123456789".to_string();
    let manifest = DomainManifest {
        fqdn: fqdn.to_string(),
        domain_root_pk: dir_kp.public_key(),
        directory_url: "https://dir.autosync.com".to_string(),
        policy: DomainPolicy::OrgOnly,
        compliance: ComplianceMode::ModelA,
        archive_pk: None,
        witnesses: witness_pks.clone(),
        witness_quorum: 2,
        seq: 1,
        issued_at_s: now_s(),
        sig: Ed25519Signature([0u8; 64]),
    }
    .sign(&dir_kp)
    .expect("sign manifest");

    let state = DirectoryState {
        fqdn: fqdn.to_string(),
        domain_kp: dir_kp,
        manifest,
        admin_token: admin.clone(),
        admin_totp_secret: None,
        used_totp_steps: Arc::new(Mutex::new(std::collections::HashSet::new())),
        db: Arc::new(Mutex::new(
            DirectoryDb::open_in_memory(fqdn).expect("dir db"),
        )),
        witness_notify: Arc::new(tokio::sync::Notify::new()),
        started_at_s: now_s(),
        data_dir: None,
        db_path: None,
        ops_log: fsmp_transport::OpsLogRing::new(),
    };
    fsmp_directory::cosigner::spawn_witness_cosigner(state.clone(), vec![w1_url, w2_url]);
    let dir_url = spawn_router(fsmp_directory::build_router(state)).await;

    let client = reqwest::Client::new();
    let now = now_s();

    // Register user 1 (tree_size = 1) and wait for automatic quorum=2 cosigning.
    let u1_root = Ed25519Keypair::generate();
    let u1_dev = Ed25519Keypair::generate();
    let u1_spk = XWingKeypair::generate().expect("u1 spk");
    let u1_grant = DeviceGrant::issue(
        &u1_root,
        [1u8; 16],
        u1_dev.public_key(),
        u1_spk.public_key(),
        "https://dbx.autosync.com".to_string(),
        now,
        now + 86_400,
    )
    .expect("u1 grant");
    let reg1: serde_json::Value = client
        .post(format!("{dir_url}/v1/register"))
        .bearer_auth(&admin)
        .json(&serde_json::json!({
            "address": "alice@autosync.com.fsmp.alt",
            "user_root_pk": u1_root.public_key(),
            "devices": [u1_grant],
            "logical_time_s": now
        }))
        .send()
        .await
        .expect("reg1")
        .json()
        .await
        .expect("reg1 json");
    let hash1 = reg1["subject_hash_hex"]
        .as_str()
        .expect("hash1")
        .to_string();

    let (sth1, cosigs1) = wait_for_quorum(&client, &dir_url, &hash1, 1, 2).await;
    verify_witness_quorum(&sth1, &cosigs1, &witness_pks, 2).expect("quorum 2 at tree_size=1");

    // Register user 2 (tree_size = 2) -> exercises real RFC 6962 consistency proof path.
    let u2_root = Ed25519Keypair::generate();
    let u2_dev = Ed25519Keypair::generate();
    let u2_spk = XWingKeypair::generate().expect("u2 spk");
    let u2_grant = DeviceGrant::issue(
        &u2_root,
        [2u8; 16],
        u2_dev.public_key(),
        u2_spk.public_key(),
        "https://dbx.autosync.com".to_string(),
        now,
        now + 86_400,
    )
    .expect("u2 grant");
    let reg2: serde_json::Value = client
        .post(format!("{dir_url}/v1/register"))
        .bearer_auth(&admin)
        .json(&serde_json::json!({
            "address": "bob@autosync.com.fsmp.alt",
            "user_root_pk": u2_root.public_key(),
            "devices": [u2_grant],
            "logical_time_s": now
        }))
        .send()
        .await
        .expect("reg2")
        .json()
        .await
        .expect("reg2 json");
    let hash2 = reg2["subject_hash_hex"]
        .as_str()
        .expect("hash2")
        .to_string();

    let (sth2, cosigs2) = wait_for_quorum(&client, &dir_url, &hash2, 2, 2).await;
    verify_witness_quorum(&sth2, &cosigs2, &witness_pks, 2).expect("quorum 2 at tree_size=2");
}

async fn wait_for_quorum(
    client: &reqwest::Client,
    dir_url: &str,
    subject_hash_hex: &str,
    expected_tree_size: u64,
    expected_cosigs: usize,
) -> (SignedTreeHead, Vec<WitnessCosignature>) {
    for _ in 0..40 {
        let resp: serde_json::Value = client
            .post(format!("{dir_url}/v1/lookup"))
            .json(&serde_json::json!({ "subject_hash_hex": subject_hash_hex }))
            .send()
            .await
            .expect("lookup")
            .json()
            .await
            .expect("lookup json");
        let sth: SignedTreeHead = serde_json::from_value(resp["sth"].clone()).expect("sth");
        let cosigs: Vec<WitnessCosignature> =
            serde_json::from_value(resp["witness_cosigs"].clone()).expect("cosigs");
        if sth.tree_size == expected_tree_size && cosigs.len() == expected_cosigs {
            return (sth, cosigs);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for tree_size={expected_tree_size} with {expected_cosigs} cosigs");
}
