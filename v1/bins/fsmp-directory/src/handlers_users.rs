//! User lookup, signed open registration, device rotation/revocation, and org attestations.

use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use fsmp_crypto::{cbor_encode, Ed25519PublicKey, Ed25519Signature};
use fsmp_identity::{
    derive_subject_hash, DeviceGrant, DomainPolicy, FsmpAddress, MembershipAttestation,
    RevokeDevice,
};
use fsmp_kt::{InclusionProof, KtEntry, KtEntryKind, SignedTreeHead, WitnessCosignature};
use serde::{Deserialize, Serialize};

use crate::{
    db::UserDirectoryRecord,
    handlers_kt::{check_admin_auth, err_resp, now_s},
    DirectoryState,
};

pub fn open_register_signing_bytes(
    fqdn: &str,
    canonical_address: &str,
    user_root_pk: &Ed25519PublicKey,
    logical_time_s: u64,
) -> Result<Vec<u8>, fsmp_crypto::CryptoError> {
    #[derive(Serialize)]
    struct Body<'a> {
        tag: &'static str,
        fqdn: &'a str,
        address: &'a str,
        user_root_pk: &'a Ed25519PublicKey,
        logical_time_s: u64,
    }
    cbor_encode(&Body {
        tag: "FSMP-V1-OPEN-REGISTER",
        fqdn,
        address: canonical_address,
        user_root_pk,
        logical_time_s,
    })
}

pub fn device_update_signing_bytes(
    fqdn: &str,
    canonical_address: &str,
    devices: &[DeviceGrant],
    revocations: &[RevokeDevice],
    logical_time_s: u64,
) -> Result<Vec<u8>, fsmp_crypto::CryptoError> {
    #[derive(Serialize)]
    struct Body<'a> {
        tag: &'static str,
        fqdn: &'a str,
        address: &'a str,
        devices: &'a [DeviceGrant],
        revocations: &'a [RevokeDevice],
        logical_time_s: u64,
    }
    cbor_encode(&Body {
        tag: "FSMP-V1-DEVICE-UPDATE",
        fqdn,
        address: canonical_address,
        devices,
        revocations,
        logical_time_s,
    })
}

#[derive(Debug, Deserialize)]
pub struct LookupRequest {
    pub subject_hash_hex: String,
}

#[derive(Debug, Serialize)]
pub struct LookupResponse {
    pub user_root_pk: Ed25519PublicKey,
    pub devices: Vec<DeviceGrant>,
    pub revoked: bool,
    pub revoked_at_s: Option<u64>,
    pub kt_entry: KtEntry,
    pub inclusion_proof: InclusionProof,
    pub sth: SignedTreeHead,
    pub witness_cosigs: Vec<WitnessCosignature>,
}

pub async fn lookup(
    State(st): State<DirectoryState>,
    Json(req): Json<LookupRequest>,
) -> Result<Json<LookupResponse>, (StatusCode, Json<serde_json::Value>)> {
    let raw_hash = hex::decode(req.subject_hash_hex.trim())
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "invalid subject_hash_hex"))?;
    let subject_hash: [u8; 32] = raw_hash
        .try_into()
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "subject_hash must be 32 bytes"))?;

    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let rec = db
        .get_user(&subject_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "not found"))?;

    let inclusion_proof = db
        .inclusion_proof(rec.kt_leaf_index)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let sth = SignedTreeHead::sign(
        &st.domain_kp,
        st.fqdn.clone(),
        db.kt_log.len(),
        db.kt_log.root_hash(),
        now_s(),
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let witness_cosigs = db
        .list_cosigs(sth.tree_size)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;

    Ok(Json(LookupResponse {
        user_root_pk: rec.user_root_pk,
        devices: rec.devices,
        revoked: rec.revoked,
        revoked_at_s: rec.revoked_at_s,
        kt_entry: rec.kt_entry,
        inclusion_proof,
        sth,
        witness_cosigs,
    }))
}

#[derive(Debug, Deserialize)]
pub struct RegisterRequest {
    pub address: String,
    pub user_root_pk: Ed25519PublicKey,
    pub devices: Vec<DeviceGrant>,
    pub logical_time_s: Option<u64>,
    pub register_sig: Option<Ed25519Signature>,
}

pub async fn register_user(
    State(st): State<DirectoryState>,
    headers: HeaderMap,
    Json(req): Json<RegisterRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let parsed = FsmpAddress::parse(&req.address)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    if parsed.fqdn() != Some(st.fqdn.as_str()) {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "address does not belong to this directory domain",
        ));
    }
    let t = req.logical_time_s.unwrap_or_else(now_s);
    let canonical = parsed.canonical();

    match st.manifest.policy {
        DomainPolicy::OrgOnly => {
            check_admin_auth(&st, &headers)?;
        }
        DomainPolicy::OpenProvider => {
            let sig = req.register_sig.as_ref().ok_or_else(|| {
                err_resp(
                    StatusCode::UNAUTHORIZED,
                    "open_provider requires register_sig signed by user_root_pk",
                )
            })?;
            let msg = open_register_signing_bytes(&st.fqdn, &canonical, &req.user_root_pk, t)
                .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
            req.user_root_pk
                .verify(&msg, sig)
                .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid register_sig"))?;
        }
    }

    for g in &req.devices {
        g.verify(&req.user_root_pk, t)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    }

    let subject_hash = derive_subject_hash(&parsed);
    let mut db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    if db
        .get_user(&subject_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .is_some()
    {
        return Err(err_resp(StatusCode::CONFLICT, "address already registered"));
    }

    let seq = db.kt_log.len() + 1;
    let entry = KtEntry {
        domain: st.fqdn.clone(),
        seq,
        logical_time_s: t,
        kind: KtEntryKind::UserRegistration {
            subject_hash,
            user_root_pk: req.user_root_pk,
        },
    };
    let leaf_index = db
        .append_kt(entry.clone())
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    // Blind public providers: NEVER store plaintext email addresses in SQLite.
    let stored_address = match st.manifest.policy {
        DomainPolicy::OrgOnly => canonical,
        DomainPolicy::OpenProvider => String::new(),
    };
    let rec = UserDirectoryRecord {
        subject_hash,
        address: stored_address,
        user_root_pk: req.user_root_pk,
        devices: req.devices,
        revoked: false,
        revoked_at_s: None,
        kt_leaf_index: leaf_index,
        kt_entry: entry,
    };
    db.upsert_user(&rec)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let sth = SignedTreeHead::sign(
        &st.domain_kp,
        st.fqdn.clone(),
        db.kt_log.len(),
        db.kt_log.root_hash(),
        t,
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    drop(db);
    st.witness_notify.notify_one();
    Ok(Json(serde_json::json!({
        "ok": true,
        "subject_hash_hex": hex::encode(subject_hash),
        "kt_leaf_index": leaf_index,
        "sth": sth
    })))
}

#[derive(Debug, Deserialize)]
pub struct UpdateDevicesRequest {
    pub address: String,
    pub devices: Vec<DeviceGrant>,
    pub revocations: Vec<RevokeDevice>,
    pub logical_time_s: u64,
    pub sig_by_user_root: Ed25519Signature,
}

pub async fn update_devices(
    State(st): State<DirectoryState>,
    Json(req): Json<UpdateDevicesRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let parsed = FsmpAddress::parse(&req.address)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let canonical = parsed.canonical();
    let subject_hash = derive_subject_hash(&parsed);

    let mut db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let mut rec = db
        .get_user(&subject_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "user not found"))?;
    if rec.revoked {
        return Err(err_resp(StatusCode::FORBIDDEN, "user is revoked"));
    }
    let msg = device_update_signing_bytes(
        &st.fqdn,
        &canonical,
        &req.devices,
        &req.revocations,
        req.logical_time_s,
    )
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    rec.user_root_pk
        .verify(&msg, &req.sig_by_user_root)
        .map_err(|_| err_resp(StatusCode::UNAUTHORIZED, "invalid sig_by_user_root"))?;

    for g in &req.devices {
        g.verify(&rec.user_root_pk, req.logical_time_s)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
        let seq = db.kt_log.len() + 1;
        let encoded =
            cbor_encode(g).map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
        let gh = fsmp_crypto::derive_key("FSMP-V1-GRANT-HASH", &encoded);
        db.append_kt(KtEntry {
            domain: st.fqdn.clone(),
            seq,
            logical_time_s: req.logical_time_s,
            kind: KtEntryKind::DeviceGrantUpdate {
                subject_hash,
                device_id: g.device_id,
                grant_hash: gh,
            },
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    }
    for rv in &req.revocations {
        rv.verify(&rec.user_root_pk)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
        let seq = db.kt_log.len() + 1;
        db.append_kt(KtEntry {
            domain: st.fqdn.clone(),
            seq,
            logical_time_s: req.logical_time_s,
            kind: KtEntryKind::DeviceRevocation {
                subject_hash,
                device_id: rv.device_id,
                revoked_at_s: rv.revoked_at_s,
            },
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    }

    let revoked_ids: std::collections::HashSet<[u8; 16]> =
        req.revocations.iter().map(|r| r.device_id).collect();
    let mut updated: Vec<DeviceGrant> = rec
        .devices
        .into_iter()
        .filter(|d| !revoked_ids.contains(&d.device_id))
        .collect();
    for g in req.devices {
        if revoked_ids.contains(&g.device_id) {
            continue;
        }
        updated.retain(|d| d.device_id != g.device_id);
        updated.push(g);
    }
    rec.devices = updated;
    db.upsert_user(&rec)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;

    let sth = SignedTreeHead::sign(
        &st.domain_kp,
        st.fqdn.clone(),
        db.kt_log.len(),
        db.kt_log.root_hash(),
        req.logical_time_s,
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    drop(db);
    st.witness_notify.notify_one();
    Ok(Json(serde_json::json!({
        "ok": true,
        "active_devices": rec.devices.len(),
        "sth": sth
    })))
}

#[derive(Debug, Deserialize)]
pub struct RenewAttestRequest {
    pub address: String,
    pub ttl_s: Option<u64>,
    pub now_s: Option<u64>,
}

pub async fn renew_attestation(
    State(st): State<DirectoryState>,
    headers: HeaderMap,
    Json(req): Json<RenewAttestRequest>,
) -> Result<Json<MembershipAttestation>, (StatusCode, Json<serde_json::Value>)> {
    if st.manifest.policy != DomainPolicy::OrgOnly {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "open_provider mailboxes do not use org attestations",
        ));
    }
    check_admin_auth(&st, &headers)?;
    let parsed = FsmpAddress::parse(&req.address)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let subject_hash = derive_subject_hash(&parsed);
    let db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let rec = db
        .get_user(&subject_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "user not found"))?;
    if rec.revoked {
        return Err(err_resp(StatusCode::FORBIDDEN, "user is revoked"));
    }
    let issued = req.now_s.unwrap_or_else(now_s);
    let ttl = req.ttl_s.unwrap_or(24 * 3600).min(72 * 3600);
    let att = MembershipAttestation::issue(
        &st.domain_kp,
        st.fqdn.clone(),
        rec.address,
        rec.user_root_pk,
        issued,
        issued + ttl,
        db.kt_log.len(),
    )
    .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    Ok(Json(att))
}

#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    pub address: String,
    pub revoked_at_s: Option<u64>,
}

pub async fn revoke_user(
    State(st): State<DirectoryState>,
    headers: HeaderMap,
    Json(req): Json<RevokeRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    if st.manifest.policy != DomainPolicy::OrgOnly {
        return Err(err_resp(
            StatusCode::FORBIDDEN,
            "open_provider mailboxes are user-sovereign and cannot be revoked by operator",
        ));
    }
    check_admin_auth(&st, &headers)?;
    let parsed = FsmpAddress::parse(&req.address)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, &e.to_string()))?;
    let subject_hash = derive_subject_hash(&parsed);
    let revoked_at = req.revoked_at_s.unwrap_or_else(now_s);

    let mut db = st
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "lock poisoned"))?;
    let mut rec = db
        .get_user(&subject_hash)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| err_resp(StatusCode::NOT_FOUND, "user not found"))?;
    rec.revoked = true;
    rec.revoked_at_s = Some(revoked_at);
    rec.devices.clear();

    let seq = db.kt_log.len() + 1;
    let entry = KtEntry {
        domain: st.fqdn.clone(),
        seq,
        logical_time_s: revoked_at,
        kind: KtEntryKind::UserRevocation {
            subject_hash,
            revoked_at_s: revoked_at,
        },
    };
    let idx = db
        .append_kt(entry)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    db.upsert_user(&rec)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let sth = SignedTreeHead::sign(
        &st.domain_kp,
        st.fqdn.clone(),
        db.kt_log.len(),
        db.kt_log.root_hash(),
        revoked_at,
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    drop(db);
    st.witness_notify.notify_one();
    Ok(Json(
        serde_json::json!({ "ok": true, "kt_leaf_index": idx, "sth": sth }),
    ))
}
