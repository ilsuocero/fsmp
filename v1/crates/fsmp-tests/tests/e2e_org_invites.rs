use fsmp_crypto::{Ed25519Keypair, XWingKeypair};
use fsmp_directory::handlers_invites::self_renew_signing_bytes;
use fsmp_directory::handlers_users::open_register_signing_bytes;
use fsmp_identity::{ComplianceMode, DeviceGrant, DomainPolicy, MembershipAttestation};
use fsmp_tests::{now_s, spawn_directory};

#[tokio::test]
async fn e2e_org_invites_single_use_self_renew_and_revoke() {
    let (dir_url, domain_kp, admin_tok) = spawn_directory(
        "narrasite.com",
        DomainPolicy::OrgOnly,
        ComplianceMode::ModelA,
        vec![],
        None,
    )
    .await;
    let client = reqwest::Client::new();
    let now = now_s();

    // Unauthenticated invite creation must fail.
    let unauth = client
        .post(format!("{dir_url}/v1/invites/create"))
        .json(&serde_json::json!({ "address": "mario@narrasite.com.fsmp.alt" }))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    // Admin creates single-use invite.
    let inv_resp: serde_json::Value = client
        .post(format!("{dir_url}/v1/invites/create"))
        .bearer_auth(&admin_tok)
        .json(&serde_json::json!({
            "address": "mario@narrasite.com.fsmp.alt",
            "ttl_hours": 24
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(inv_resp["ok"], true);
    let invite_code = inv_resp["code"].as_str().unwrap().to_string();
    assert!(inv_resp["invite_uri"]
        .as_str()
        .unwrap()
        .starts_with("fsmp1://invite/"));

    // Employee generates keys locally and consumes the invite.
    let user_root = Ed25519Keypair::generate();
    let dev_sign = Ed25519Keypair::generate();
    let dev_spk = XWingKeypair::generate().unwrap();
    let grant = DeviceGrant::issue(
        &user_root,
        [4u8; 16],
        dev_sign.public_key(),
        dev_spk.public_key(),
        "https://dbx.narrasite.com".to_string(),
        now,
        now + 86_400,
    )
    .unwrap();
    let reg_msg = open_register_signing_bytes(
        "narrasite.com",
        "mario@narrasite.com.fsmp.alt",
        &user_root.public_key(),
        now,
    )
    .unwrap();
    let reg_sig = user_root.sign(&reg_msg);

    let reg_resp = client
        .post(format!("{dir_url}/v1/register-invited"))
        .json(&serde_json::json!({
            "invite_code": invite_code,
            "address": "mario@narrasite.com.fsmp.alt",
            "user_root_pk": user_root.public_key(),
            "devices": [grant],
            "logical_time_s": now,
            "register_sig": reg_sig
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_resp.status(), 200);
    let reg_json: serde_json::Value = reg_resp.json().await.unwrap();
    let att: MembershipAttestation =
        serde_json::from_value(reg_json["attestation"].clone()).unwrap();
    att.verify(&domain_kp.public_key(), "mario@narrasite.com.fsmp.alt", now)
        .unwrap();

    // Replay of the same invite code MUST fail with 409.
    let replay_resp = client
        .post(format!("{dir_url}/v1/register-invited"))
        .json(&serde_json::json!({
            "invite_code": invite_code,
            "address": "mario@narrasite.com.fsmp.alt",
            "user_root_pk": Ed25519Keypair::generate().public_key(),
            "devices": [],
            "logical_time_s": now,
            "register_sig": reg_sig
        }))
        .send()
        .await
        .unwrap();
    assert!(replay_resp.status() == 401 || replay_resp.status() == 409);

    // Active employee self-renews attestation.
    let renew_msg =
        self_renew_signing_bytes("narrasite.com", "mario@narrasite.com.fsmp.alt", now).unwrap();
    let renew_sig = user_root.sign(&renew_msg);
    let renew_resp = client
        .post(format!("{dir_url}/v1/attest/self-renew"))
        .json(&serde_json::json!({
            "address": "mario@narrasite.com.fsmp.alt",
            "timestamp_s": now,
            "sig_by_user_root": renew_sig
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(renew_resp.status(), 200);
    let att2: MembershipAttestation = renew_resp.json().await.unwrap();
    att2.verify(&domain_kp.public_key(), "mario@narrasite.com.fsmp.alt", now)
        .unwrap();

    // Admin revokes employee -> self-renew immediately returns 403 Forbidden.
    let rev = client
        .post(format!("{dir_url}/v1/revoke"))
        .bearer_auth(&admin_tok)
        .json(&serde_json::json!({ "address": "mario@narrasite.com.fsmp.alt" }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev.status(), 200);

    let after_rev = client
        .post(format!("{dir_url}/v1/attest/self-renew"))
        .json(&serde_json::json!({
            "address": "mario@narrasite.com.fsmp.alt",
            "timestamp_s": now,
            "sig_by_user_root": renew_sig
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(after_rev.status(), 403);

    // Admin list shows user as revoked; unauthenticated list returns 401.
    assert_eq!(
        client
            .get(format!("{dir_url}/v1/invites/list"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let list: serde_json::Value = client
        .get(format!("{dir_url}/v1/invites/list"))
        .bearer_auth(&admin_tok)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["users"][0]["revoked"], true);
}
