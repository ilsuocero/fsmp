use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use ed25519_dalek::SigningKey;
use fsmp_identity::{has_leading_zero_bits, MailboxClaim};
use fsmp_wire::{
    compute_content_digest, compute_frame_stamp_hash, compute_prekey_hint, decrypt_sovereign_cert,
    derive_cert_key_argon2id, derive_org_escrow_xwing, open_asymmetric_frame,
    open_asymmetric_frame_with_escrow, verify_delivery_receipt, verify_prekey_record,
    verify_relay_auth, verify_sender_claim_binding, xwing_from_seed96, AttachmentPointer, AuthMode,
    EnvelopeContent, PrekeyPublicRecord, SignedDeliveryReceipt, SovereignCertEnvelope,
    XWingKeyPair, FRAME_SIZE,
};
use serde::Deserialize;
use serde_json::Value;

const VECTORS_JSON: &str = include_str!("../../../tests/vectors/fsmp-v0.9-vectors.json");

fn decode32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .expect("valid hex")
        .try_into()
        .expect("32 bytes")
}

fn derive_user_keys_from_seed_hex(seed_hex: &str) -> (SigningKey, XWingKeyPair) {
    let seed = decode32(seed_hex);
    let master_sk = *blake3::Hasher::new()
        .update(b"FSMP-MASTER-SK-v1")
        .update(&seed)
        .finalize()
        .as_bytes();
    let x_sk = *blake3::Hasher::new()
        .update(b"FSMP-X25519-SK-v1")
        .update(&seed)
        .finalize()
        .as_bytes();
    let ml_d = *blake3::Hasher::new()
        .update(b"FSMP-MLKEM-D-v1")
        .update(&seed)
        .finalize()
        .as_bytes();
    let ml_z = *blake3::Hasher::new()
        .update(b"FSMP-MLKEM-Z-v1")
        .update(&seed)
        .finalize()
        .as_bytes();
    (
        SigningKey::from_bytes(&master_sk),
        xwing_from_seed96(x_sk, ml_d, ml_z).expect("valid xwing seed"),
    )
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct VecDecryptedCert {
    address: String,
    seed_hex: String,
}

#[test]
fn verifies_v09_canonical_wire_xwing_frames_receipts_and_argon2id() {
    let v: Value = serde_json::from_str(VECTORS_JSON).expect("parse v0.9 vectors");
    let wc = &v["wireAndCrypto"];
    let dt = &v["domainTagAndAddresses"];
    let mc = &v["mailboxClaimsAndRedirects"];
    let now_ms = v["fixedTimestampMs"].as_u64().unwrap();

    // 1. Cross-language keypair derivation parity (Ed25519 + X25519 + ML-KEM-768)
    let (alice_ed, alice_xw) =
        derive_user_keys_from_seed_hex(dt["alice"]["seedHex"].as_str().unwrap());
    let (bob_ed, bob_xw) = derive_user_keys_from_seed_hex(dt["bob"]["seedHex"].as_str().unwrap());
    assert_eq!(
        hex::encode(alice_ed.verifying_key().to_bytes()),
        dt["alice"]["ed25519PkHex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(alice_xw.x25519_pk),
        dt["alice"]["x25519PkHex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&alice_xw.mlkem_ek),
        dt["alice"]["mlkem768PkHex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(bob_ed.verifying_key().to_bytes()),
        dt["bob"]["ed25519PkHex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(bob_xw.x25519_pk),
        dt["bob"]["x25519PkHex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(&bob_xw.mlkem_ek),
        dt["bob"]["mlkem768PkHex"].as_str().unwrap()
    );

    // 2. Prekey hint & signed prekey verification
    let ephem_x = decode32(wc["xwingCombiner"]["ephemXPkHex"].as_str().unwrap());
    let recip_x = decode32(wc["xwingCombiner"]["recipXPkHex"].as_str().unwrap());
    assert_eq!(
        hex::encode(compute_prekey_hint(&ephem_x, &recip_x)),
        wc["xwingCombiner"]["prekeyHintHex"].as_str().unwrap()
    );
    let pk_rec: PrekeyPublicRecord =
        serde_json::from_value(wc["prekeyRecord"].clone()).expect("parse prekey record");
    verify_prekey_record(
        &pk_rec,
        dt["bob"]["mailboxTagHex"].as_str().unwrap(),
        dt["bob"]["ed25519PkHex"].as_str().unwrap(),
        now_ms,
    )
    .expect("verify prekey record");

    // 3. Delivery receipt & EnvelopeContent canonical digest (FSMP-ENVELOPE-DIGEST-v2)
    let dr_val = &wc["deliveryReceipt"];
    let dr = SignedDeliveryReceipt {
        msg_id: dr_val["msgId"].as_str().unwrap().to_string(),
        content_digest_hex: dr_val["contentDigestHex"].as_str().unwrap().to_string(),
        recipient_address: dr_val["recipientAddress"].as_str().unwrap().to_string(),
        recipient_ed25519_pk: decode32(dr_val["recipientEd25519PkHex"].as_str().unwrap()),
        delivered_at_utc: dr_val["deliveredAtUtc"].as_str().unwrap().to_string(),
        sig_hex: dr_val["sigHex"].as_str().unwrap().to_string(),
    };
    verify_delivery_receipt(&dr).expect("verify delivery receipt vector");

    let cd_val = &wc["contentDigest"]["content"];
    let atts: Vec<AttachmentPointer> = cd_val["attachments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| AttachmentPointer {
            filename: a["filename"].as_str().unwrap().to_string(),
            mime_type: a["mimeType"].as_str().unwrap().to_string(),
            real_size: a["realSize"].as_u64().unwrap(),
            k_blob: decode32(a["kBlobHex"].as_str().unwrap()),
            plaintext_blake3: decode32(a["plaintextBlake3Hex"].as_str().unwrap()),
            locators: a["locators"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| l.as_str().unwrap().to_string())
                .collect(),
        })
        .collect();
    let sample_content = EnvelopeContent {
        msg_id: cd_val["msgId"].as_str().unwrap().to_string(),
        thread_id: cd_val["threadId"].as_str().unwrap().to_string(),
        in_reply_to: cd_val["inReplyTo"].as_str().map(str::to_string),
        sent_at_utc: cd_val["sentAtUtc"].as_str().unwrap().to_string(),
        sender_address: cd_val["senderAddress"].as_str().unwrap().to_string(),
        sender_ed25519_pk: decode32(cd_val["senderEd25519PkHex"].as_str().unwrap()),
        sender_x25519_pk: decode32(cd_val["senderX25519PkHex"].as_str().unwrap()),
        recipient_address: cd_val["recipientAddress"].as_str().unwrap().to_string(),
        subject: cd_val["subject"].as_str().unwrap().to_string(),
        body_markdown: cd_val["bodyMarkdown"].as_str().unwrap().to_string(),
        reply_pass_token: cd_val["replyPassTokenHex"].as_str().map(decode32),
        attachments: atts,
        request_delivery_receipt: cd_val["requestDeliveryReceipt"].as_bool().unwrap(),
        delivery_receipt: Some(dr),
        identity_attestation: None,
        compliance_audited: cd_val["complianceAudited"].as_bool().unwrap(),
        compliance_notice: cd_val["complianceNotice"].as_str().map(str::to_string),
    };
    assert_eq!(
        hex::encode(compute_content_digest(&sample_content)),
        wc["contentDigest"]["digestHex"].as_str().unwrap()
    );

    // 4. Relay Auth v2 verification
    let ra = &wc["relayAuth"];
    let hdrs = &ra["headers"];
    verify_relay_auth(
        hdrs["X-FSMP-Auth-Pk"].as_str().unwrap(),
        hdrs["X-FSMP-Auth-Ts"]
            .as_str()
            .unwrap()
            .parse::<u64>()
            .unwrap(),
        hdrs["X-FSMP-Auth-Sig"].as_str().unwrap(),
        ra["action"].as_str().unwrap(),
        ra["mailboxTagHex"].as_str().unwrap(),
        ra["scope"].as_str().unwrap(),
    )
    .expect("verify FSMP-RELAY-AUTH-v2 header");

    // 5. Open JS-sealed 4096B FSMP02 frames in Rust (SignedNonRepudiable, Deniable 2-DH, Model B Escrow)
    let alice_claim: MailboxClaim =
        serde_json::from_value(mc["aliceGenesisClaim"].clone()).unwrap();
    let bob_claim: MailboxClaim = serde_json::from_value(mc["bobOrgClaim"].clone()).unwrap();

    let frame_sa: [u8; FRAME_SIZE] = B64
        .decode(wc["frames"]["signedModelABase64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let stamp_sa = compute_frame_stamp_hash(&frame_sa);
    assert_eq!(
        hex::encode(stamp_sa),
        wc["frames"]["signedModelAStampHex"].as_str().unwrap()
    );
    assert!(has_leading_zero_bits(&stamp_sa, 8));
    let opened_sa = open_asymmetric_frame(&frame_sa, &alice_xw).expect("open JS signedModelA");
    assert!(opened_sa.auth_verified);
    let env_sa = opened_sa.envelope.unwrap();
    assert_eq!(env_sa.auth_mode, AuthMode::SignedNonRepudiable);
    assert_eq!(env_sa.content.subject, "Signed Model A Vector");
    verify_sender_claim_binding(
        &env_sa.content,
        &bob_claim.address,
        &bob_claim.ed25519_pk_hex,
        &bob_claim.x25519_pk_hex,
    )
    .expect("bind sender bob");

    let frame_da: [u8; FRAME_SIZE] = B64
        .decode(wc["frames"]["deniableModelABase64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let stamp_da = compute_frame_stamp_hash(&frame_da);
    assert_eq!(
        hex::encode(stamp_da),
        wc["frames"]["deniableModelAStampHex"].as_str().unwrap()
    );
    let opened_da = open_asymmetric_frame(&frame_da, &alice_xw).expect("open JS deniableModelA");
    assert!(opened_da.auth_verified);
    let env_da = opened_da.envelope.unwrap();
    assert_eq!(env_da.auth_mode, AuthMode::DeniableConfidential);
    assert_eq!(env_da.content.subject, "Deniable 2-DH Vector");
    verify_sender_claim_binding(
        &env_da.content,
        &bob_claim.address,
        &bob_claim.ed25519_pk_hex,
        &bob_claim.x25519_pk_hex,
    )
    .expect("bind sender bob 2dh");

    let frame_sb: [u8; FRAME_SIZE] = B64
        .decode(wc["frames"]["signedModelBBase64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let stamp_sb = compute_frame_stamp_hash(&frame_sb);
    assert_eq!(
        hex::encode(stamp_sb),
        wc["frames"]["signedModelBStampHex"].as_str().unwrap()
    );
    let opened_sb = open_asymmetric_frame(&frame_sb, &bob_xw).expect("open JS signedModelB as bob");
    assert!(opened_sb.auth_verified);
    let env_sb = opened_sb.envelope.unwrap();
    assert!(env_sb.content.compliance_audited);
    verify_sender_claim_binding(
        &env_sb.content,
        &alice_claim.address,
        &alice_claim.ed25519_pk_hex,
        &alice_claim.x25519_pk_hex,
    )
    .expect("bind sender alice");

    // Also open signedModelB using Organization Model B Escrow Keypair!
    let org_seed = decode32(dt["acme"]["orgRootSeedHex"].as_str().unwrap());
    let (_, escrow_kp) = derive_org_escrow_xwing(&org_seed).unwrap();
    let opened_escrow =
        open_asymmetric_frame_with_escrow(&frame_sb, &escrow_kp).expect("open Model B via escrow");
    assert_eq!(
        opened_escrow.envelope.unwrap().content.body_markdown,
        "Canonical Model B 3-of-5 X-Wing escrow body."
    );

    // 6. Argon2id key derivation & fsmp-encrypted-cert-v2 decryption
    let a2 = &wc["argon2id"];
    let salt: [u8; 16] = hex::decode(a2["saltHex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let derived = derive_cert_key_argon2id(
        a2["passphrase"].as_str().unwrap(),
        &salt,
        a2["mCostKib"].as_u64().unwrap() as u32,
        a2["tCost"].as_u64().unwrap() as u32,
        a2["pCost"].as_u64().unwrap() as u32,
    )
    .expect("argon2id key");
    assert_eq!(hex::encode(derived), a2["derivedKeyHex"].as_str().unwrap());

    let cert_env: SovereignCertEnvelope =
        serde_json::from_value(wc["encryptedCertV2"].clone()).unwrap();
    let dec: VecDecryptedCert =
        decrypt_sovereign_cert(&cert_env, a2["passphrase"].as_str().unwrap())
            .expect("decrypt JS encryptedCertV2 in Rust");
    assert_eq!(dec.address, dt["alice"]["address"].as_str().unwrap());
    assert_eq!(dec.seed_hex, dt["alice"]["seedHex"].as_str().unwrap());
}
