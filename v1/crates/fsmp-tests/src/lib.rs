//! Shared fixture helpers for FSMP v1.0 adversarial and E2E test suites.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use fsmp_crypto::{Ed25519Keypair, Ed25519Signature, OhttpKeypair};
use fsmp_directory::{db::DirectoryDb, DirectoryState};
use fsmp_dropbox::{archive_gw::ArchiveGatewayConfig, db::DropboxDb, DropboxConfig, DropboxState};
use fsmp_envelope::{AuthMode, DeviceKeyState, EnvelopeKind, InnerEnvelope, MailBody, MailHeaders};
use fsmp_identity::{ComplianceMode, DeviceGrant, DomainManifest, DomainPolicy};
use fsmp_ohttp::OhttpState;
use fsmp_transport::{build_http_client, IpRateLimiter, SsrfPolicy};
use fsmp_witness::{db::WitnessDb, WitnessServiceState};

pub fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub async fn spawn_router(router: Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr: SocketAddr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    format!("http://{addr}")
}

pub fn make_device(
    user_root: &Ed25519Keypair,
    dev_id_byte: u8,
    dropbox_url: &str,
    now: u64,
) -> (DeviceKeyState, DeviceGrant) {
    let dev = DeviceKeyState::generate([dev_id_byte; 16]).expect("device keygen");
    let grant = DeviceGrant::issue(
        user_root,
        dev.device_id,
        dev.sign_kp.public_key(),
        dev.spk.public_key(),
        dropbox_url.to_string(),
        now,
        now + 86_400 * 30,
    )
    .expect("grant issue");
    (dev, grant)
}

pub fn make_mail_envelope(
    sender_address: &str,
    sender_dev: &DeviceKeyState,
    sender_grant: DeviceGrant,
    to: Vec<String>,
    subject: &str,
    body: &str,
    now: u64,
) -> InnerEnvelope {
    let mut env = InnerEnvelope {
        version: 1,
        msg_id: fsmp_crypto::random_bytes::<16>(),
        kind: EnvelopeKind::Mail,
        auth_mode: AuthMode::SignedNonRepudiable,
        sender_address: sender_address.to_string(),
        sender_device_id: sender_dev.device_id,
        sender_device_grant: sender_grant,
        sender_membership: None,
        auth_proof: Vec::new(),
        headers: MailHeaders {
            to,
            cc: Vec::new(),
            subject: subject.to_string(),
            in_reply_to: None,
            references: Vec::new(),
            sent_at_s: now,
        },
        body: MailBody {
            text_plain: body.to_string(),
            text_html: None,
        },
        attachments: Vec::new(),
        receipt_requested: false,
        reply_pass_token: None,
    };
    env.sign_non_repudiable(&sender_dev.sign_kp)
        .expect("sign env");
    env
}

pub async fn spawn_directory(
    fqdn: &str,
    policy: DomainPolicy,
    compliance: ComplianceMode,
    witness_pks: Vec<fsmp_crypto::Ed25519PublicKey>,
    archive_pk: Option<fsmp_crypto::XWingPublicKey>,
) -> (String, Ed25519Keypair, String) {
    spawn_directory_with_totp(fqdn, policy, compliance, witness_pks, archive_pk, None).await
}

pub async fn spawn_directory_with_totp(
    fqdn: &str,
    policy: DomainPolicy,
    compliance: ComplianceMode,
    witness_pks: Vec<fsmp_crypto::Ed25519PublicKey>,
    archive_pk: Option<fsmp_crypto::XWingPublicKey>,
    totp_secret: Option<String>,
) -> (String, Ed25519Keypair, String) {
    let kp = Ed25519Keypair::generate();
    let admin = "test-admin-token-0123456789".to_string();
    let quorum = witness_pks.len() as u8;
    let manifest = DomainManifest {
        fqdn: fqdn.to_string(),
        domain_root_pk: kp.public_key(),
        directory_url: "https://dir.test".to_string(),
        policy,
        compliance,
        archive_pk,
        witnesses: witness_pks,
        witness_quorum: quorum,
        seq: 1,
        issued_at_s: now_s(),
        sig: Ed25519Signature([0u8; 64]),
    }
    .sign(&kp)
    .expect("sign manifest");
    let state = DirectoryState {
        fqdn: fqdn.to_string(),
        domain_kp: kp.clone(),
        manifest,
        admin_token: admin.clone(),
        admin_totp_secret: totp_secret.map(zeroize::Zeroizing::new),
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
    let url = spawn_router(fsmp_directory::build_router(state)).await;
    (url, kp, admin)
}

pub async fn spawn_witness() -> (String, Ed25519Keypair) {
    spawn_witness_with_admin("test-admin-token-0123456789", None).await
}

pub async fn spawn_witness_with_admin(
    admin_token: &str,
    totp_secret: Option<String>,
) -> (String, Ed25519Keypair) {
    let kp = Ed25519Keypair::generate();
    let state = WitnessServiceState {
        kp: kp.clone(),
        db: Arc::new(Mutex::new(WitnessDb::open_in_memory().expect("wit db"))),
        ops_auth: fsmp_transport::OpsAuth::new(
            admin_token.to_string(),
            totp_secret.map(zeroize::Zeroizing::new),
        ),
        started_at_s: now_s(),
        data_dir: None,
        db_path: None,
        ops_log: fsmp_transport::OpsLogRing::new(),
        cosigs_issued: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        equivocations_detected: Arc::new(std::sync::atomic::AtomicU64::new(0)),
    };
    let url = spawn_router(fsmp_witness::build_router(state)).await;
    (url, kp)
}

pub async fn spawn_dropbox(
    pass_issuer_pk: fsmp_crypto::Ed25519PublicKey,
    pass_cap: usize,
    pow_cap: usize,
    archive_gw: Option<ArchiveGatewayConfig>,
) -> (String, String) {
    spawn_dropbox_with_totp(pass_issuer_pk, pass_cap, pow_cap, archive_gw, None).await
}

pub async fn spawn_dropbox_with_totp(
    pass_issuer_pk: fsmp_crypto::Ed25519PublicKey,
    pass_cap: usize,
    pow_cap: usize,
    archive_gw: Option<ArchiveGatewayConfig>,
    totp_secret: Option<String>,
) -> (String, String) {
    let admin = "dropbox-admin-token-0123456789".to_string();
    let state = DropboxState {
        config: DropboxConfig {
            pass_issuer_pk,
            min_pow_m_kib: 1024,
            min_pow_t_cost: 1,
            min_pow_bits: 4,
            pass_lane_cap_per_mailbox: pass_cap,
            pow_lane_cap_per_mailbox: pow_cap,
            max_blobs_total: 64,
            admin_token: admin.clone(),
            archive_gateway: archive_gw,
        },
        db: Arc::new(Mutex::new(DropboxDb::open_in_memory().expect("dbx db"))),
        limiter: Arc::new(IpRateLimiter::new([7u8; 32], Duration::from_secs(60), 500)),
        live_pow: Arc::new(Mutex::new(fsmp_dropbox::LivePow {
            m_cost_kib: 1024,
            t_cost: 1,
            difficulty_bits: 4,
        })),
        ops_auth: fsmp_transport::OpsAuth::new(
            admin.clone(),
            totp_secret.map(zeroize::Zeroizing::new),
        ),
        started_at_s: now_s(),
        data_dir: None,
        db_path: None,
        ops_log: fsmp_transport::OpsLogRing::new(),
        frames_deposited: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        blobs_uploaded: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        last_gc_purged: Arc::new(std::sync::atomic::AtomicU64::new(0)),
    };
    let url = spawn_router(fsmp_dropbox::build_router(state)).await;
    (url, admin)
}

pub async fn spawn_ohttp_with_limit(max_per_min: u32) -> (String, fsmp_crypto::OhttpConfig) {
    spawn_ohttp_with_admin(max_per_min, "test-admin-token-0123456789", None).await
}

pub async fn spawn_ohttp_with_admin(
    max_per_min: u32,
    admin_token: &str,
    totp_secret: Option<String>,
) -> (String, fsmp_crypto::OhttpConfig) {
    let kp = OhttpKeypair::generate(1).expect("ohttp kp");
    let cfg = kp.config();
    let state = OhttpState {
        kp,
        ssrf_policy: SsrfPolicy::for_local_tests(),
        client: build_http_client(10).expect("client"),
        limiter: Arc::new(IpRateLimiter::new(
            [5u8; 32],
            Duration::from_secs(60),
            max_per_min,
        )),
        ops_auth: fsmp_transport::OpsAuth::new(
            admin_token.to_string(),
            totp_secret.map(zeroize::Zeroizing::new),
        ),
        started_at_s: now_s(),
        ops_log: fsmp_transport::OpsLogRing::new(),
        relayed_ok: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        upstream_errors: Arc::new(std::sync::atomic::AtomicU64::new(0)),
    };
    let url = spawn_router(fsmp_ohttp::build_router(state)).await;
    (url, cfg)
}

pub async fn spawn_ohttp() -> (String, fsmp_crypto::OhttpConfig) {
    spawn_ohttp_with_limit(500).await
}
