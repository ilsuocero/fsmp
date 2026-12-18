use fsmp_identity::{
    compute_cds_bind_digest, compute_domain_commit, compute_kt_leaf_hash,
    confusable_address_skeleton, derive_domain_tag4, derive_mailbox_tag, derive_sovereign_domain,
    hrw_rank_relays, is_reserved_domain_skeleton, kt_parent_hash, label_skeleton,
    reserved_skeletons_blake3_hex, reserved_skeletons_count, verify_domain_dns_proof,
    verify_kt_consistency_proof, verify_kt_inclusion_proof, verify_kt_sth, AddressRedirect,
    DomainMailboxRevocation, DomainMode, DomainRootClaim, FsmpAddress, KtInclusionProof,
    KtLogEntryMeta, MailboxClaim, RelayCandidate, SignedTreeHead,
};
use serde_json::Value;

const VECTORS_JSON: &str = include_str!("../../../tests/vectors/fsmp-v0.9-vectors.json");

fn decode32(hex_str: &str) -> [u8; 32] {
    hex::decode(hex_str)
        .expect("valid hex")
        .try_into()
        .expect("32 bytes")
}

#[test]
fn verifies_v09_canonical_identity_kt_and_hrw_vectors() {
    let v: Value = serde_json::from_str(VECTORS_JSON).expect("parse v0.9 vectors");
    assert_eq!(v["version"].as_str(), Some("0.9.0"));

    // 1. Reserved skeletons parity
    let skels = &v["reservedSkeletons"];
    assert_eq!(
        reserved_skeletons_count() as u64,
        skels["count"].as_u64().unwrap()
    );
    assert_eq!(
        reserved_skeletons_blake3_hex(),
        skels["blake3Hex"].as_str().unwrap()
    );
    for sample in skels["samples"].as_array().unwrap() {
        let inp = sample["input"].as_str().unwrap();
        let exp_skel = sample["skeleton"].as_str().unwrap();
        let exp_res = sample["reserved"].as_bool().unwrap();
        let got = label_skeleton(inp);
        assert_eq!(got, exp_skel);
        assert_eq!(is_reserved_domain_skeleton(&got), exp_res);
    }

    // 2. Domain tag4 & mailbox addresses
    let dt = &v["domainTagAndAddresses"];
    let celeste_pk = decode32(dt["celeste"]["domainPkHex"].as_str().unwrap());
    assert_eq!(
        derive_domain_tag4(&celeste_pk),
        dt["celeste"]["tag4"].as_str().unwrap()
    );
    assert_eq!(
        derive_sovereign_domain("celeste", &celeste_pk).unwrap(),
        dt["celeste"]["domain"].as_str().unwrap()
    );

    let acme_pk = decode32(dt["acme"]["domainPkHex"].as_str().unwrap());
    assert_eq!(
        derive_domain_tag4(&acme_pk),
        dt["acme"]["tag4"].as_str().unwrap()
    );
    assert_eq!(dt["acme"]["domain"].as_str().unwrap(), "acme.example");
    assert!(!is_reserved_domain_skeleton(&label_skeleton("postalibera")));
    for term in ["ministero", "finanzamt", "shurta", "keisatsu"] {
        assert!(is_reserved_domain_skeleton(&label_skeleton(term)));
    }

    let alice_ed = decode32(dt["alice"]["ed25519PkHex"].as_str().unwrap());
    assert_eq!(
        hex::encode(derive_mailbox_tag(&alice_ed)),
        dt["alice"]["mailboxTagHex"].as_str().unwrap()
    );
    let alice_addr = FsmpAddress::parse(dt["alice"]["address"].as_str().unwrap()).unwrap();
    assert_eq!(
        alice_addr.prefix_bucket_hex(),
        dt["alice"]["prefixBucketHex"].as_str().unwrap()
    );
    let conf_sample =
        FsmpAddress::parse(dt["alice"]["confusableSampleInput"].as_str().unwrap()).unwrap();
    assert_eq!(
        confusable_address_skeleton(&conf_sample),
        dt["alice"]["confusableSampleSkeleton"].as_str().unwrap()
    );

    // 3. DomainRootClaim + DomainCommit + DNS-v2 proof
    let drc = &v["domainRootClaim"];
    let open_claim: DomainRootClaim = serde_json::from_value(drc["openClaim"].clone()).unwrap();
    assert_eq!(
        open_claim.canonical_string().unwrap(),
        drc["openCanonical"].as_str().unwrap()
    );
    let open_hash = open_claim.verify(8).expect("verify open DomainRootClaim");
    assert_eq!(
        hex::encode(open_hash),
        drc["openClaimHashHex"].as_str().unwrap()
    );
    let commit = compute_domain_commit(
        &decode32(drc["commitSaltHex"].as_str().unwrap()),
        &open_claim.domain,
        &open_claim.domain_pk_hex,
    );
    assert_eq!(
        hex::encode(commit),
        drc["openDomainCommitHex"].as_str().unwrap()
    );

    let org_claim: DomainRootClaim =
        serde_json::from_value(drc["sovereignOrgClaim"].clone()).unwrap();
    let org_hash = org_claim.verify(8).expect("verify org DomainRootClaim");
    assert_eq!(
        hex::encode(org_hash),
        drc["sovereignOrgClaimHashHex"].as_str().unwrap()
    );
    let dns = &drc["dnsAnchoredProof"];
    verify_domain_dns_proof(
        dns["fqdn"].as_str().unwrap(),
        dns["domainPkHex"].as_str().unwrap(),
        DomainMode::Org,
        dns["sigHex"].as_str().unwrap(),
    )
    .expect("verify FSMP-DOM-DNS-v2 proof");

    // 4. MailboxClaims, Rotations, Redirects, cert2, invite2, Revocation
    let mc = &v["mailboxClaimsAndRedirects"];
    let alice_gen: MailboxClaim = serde_json::from_value(mc["aliceGenesisClaim"].clone()).unwrap();
    let alice_gen_hash = alice_gen
        .verify_against_domain(
            &open_claim,
            None,
            8,
            Some(v["fixedTimestampMs"].as_u64().unwrap()),
        )
        .expect("verify alice genesis claim");
    assert_eq!(
        hex::encode(alice_gen_hash),
        mc["aliceGenesisClaimHashHex"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(compute_cds_bind_digest(
            &alice_addr,
            &alice_gen.ed25519_pk_hex
        )),
        mc["aliceCdsBindDigestHex"].as_str().unwrap()
    );

    let alice_ep2: MailboxClaim = serde_json::from_value(mc["aliceEpoch2Claim"].clone()).unwrap();
    let alice_ep2_hash = alice_ep2
        .verify_against_domain(
            &open_claim,
            Some(&alice_gen.ed25519_pk_hex),
            8,
            Some(v["fixedTimestampMs"].as_u64().unwrap()),
        )
        .expect("verify alice user-only epoch 2 rotation");
    assert_eq!(
        hex::encode(alice_ep2_hash),
        mc["aliceEpoch2ClaimHashHex"].as_str().unwrap()
    );

    let redirect: AddressRedirect = serde_json::from_value(mc["addressRedirect"].clone()).unwrap();
    redirect
        .verify()
        .expect("verify dual-signed AddressRedirect");

    let now_ms = v["fixedTimestampMs"].as_u64().unwrap();
    let bob_org: MailboxClaim = serde_json::from_value(mc["bobOrgClaim"].clone()).unwrap();
    let bob_hash = bob_org
        .verify_against_domain(&org_claim, None, 8, Some(now_ms))
        .expect("verify bob cert2 org claim");
    assert_eq!(
        hex::encode(bob_hash),
        mc["bobOrgClaimHashHex"].as_str().unwrap()
    );

    let carol_org: MailboxClaim = serde_json::from_value(mc["carolOrgClaim"].clone()).unwrap();
    carol_org
        .verify_against_domain(&org_claim, None, 8, Some(now_ms))
        .expect("verify carol invite2 org claim");

    let bob_rev: DomainMailboxRevocation =
        serde_json::from_value(mc["bobRevocation"].clone()).unwrap();
    bob_rev.verify().expect("verify DomainMailboxRevocation");

    // 5. Key Transparency (RFC 6962) & HRW ranking with /24 deduplication
    let kt = &v["keyTransparencyAndHrw"];
    let entries: Vec<KtLogEntryMeta> = serde_json::from_value(kt["entries"].clone()).unwrap();
    let leaves_hex: Vec<String> = serde_json::from_value(kt["leafHashesHex"].clone()).unwrap();
    for (entry, exp_hex) in entries.iter().zip(leaves_hex.iter()) {
        assert_eq!(hex::encode(compute_kt_leaf_hash(entry)), *exp_hex);
    }
    assert_eq!(
        hex::encode(kt_parent_hash(
            &decode32(&leaves_hex[0]),
            &decode32(&leaves_hex[1])
        )),
        kt["parent01Hex"].as_str().unwrap()
    );

    let sth1: SignedTreeHead = serde_json::from_value(kt["sth1"].clone()).unwrap();
    let sth3: SignedTreeHead = serde_json::from_value(kt["sth3"].clone()).unwrap();
    verify_kt_sth(&sth1).expect("verify STH1");
    verify_kt_sth(&sth3).expect("verify STH3");

    let inc1: KtInclusionProof = serde_json::from_value(kt["inclusionLeaf1"].clone()).unwrap();
    let inc2: KtInclusionProof = serde_json::from_value(kt["inclusionLeaf2"].clone()).unwrap();
    verify_kt_inclusion_proof(&inc1, &sth3).expect("verify KT inclusion leaf 1");
    verify_kt_inclusion_proof(&inc2, &sth3).expect("verify KT inclusion leaf 2");

    let cons_proof: Vec<String> = serde_json::from_value(kt["consistency1To3"].clone()).unwrap();
    verify_kt_consistency_proof(1, 3, &sth1.root_hex, &sth3.root_hex, &cons_proof)
        .expect("verify KT consistency 1 -> 3");

    let candidates: Vec<RelayCandidate> =
        serde_json::from_value(kt["hrwCandidates"].clone()).unwrap();
    let mirror_ranked = hrw_rank_relays(
        b"FSMP-MIRROR-v1",
        org_claim.domain.as_bytes(),
        &candidates,
        3,
        false,
    );
    let mirror_ids: Vec<String> = mirror_ranked.into_iter().map(|c| c.relay_id).collect();
    let exp_mirror_ids: Vec<String> =
        serde_json::from_value(kt["mirrorRankedIds"].clone()).unwrap();
    assert_eq!(mirror_ids, exp_mirror_ids);

    let bob_tag = decode32(dt["bob"]["mailboxTagHex"].as_str().unwrap());
    let transport_ranked = hrw_rank_relays(b"FSMP-TRANSPORT-v1", &bob_tag, &candidates, 3, false);
    let transport_ids: Vec<String> = transport_ranked.into_iter().map(|c| c.relay_id).collect();
    let exp_transport_ids: Vec<String> =
        serde_json::from_value(kt["transportRankedIds"].clone()).unwrap();
    assert_eq!(transport_ids, exp_transport_ids);
}
