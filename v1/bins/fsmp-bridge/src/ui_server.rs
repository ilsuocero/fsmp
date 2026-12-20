//! Combined local loopback WebUI, multi-account background poller,
//! automatic Org `MembershipAttestation` self-renewal, and IMAP/SMTP bridge.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    http::{header, StatusCode},
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use fsmp_crypto::cbor_encode;
use fsmp_identity::{DohResolver, DomainPolicy, MembershipAttestation};
use fsmp_transport::{OhttpTransport, SsrfPolicy};
use serde::Serialize;
use tokio::net::TcpListener;

use crate::{
    app_state::AppRuntime,
    config::BridgeProfile,
    imap_server::handle_imap_session,
    outbound::{send_mail, OutboundMailRequest},
    poller::{poll_once, refill_otks_if_needed},
    serve::DEFAULT_DOH_ENDPOINTS,
    smtp::handle_smtp_session,
    ui_api, ui_api_admin, ui_api_mail, ui_api_pairing, ui_api_pairing_rx, ui_api_recovery,
    ui_api_recovery_vss,
};

const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLE_CSS: &str = include_str!("../ui/style.css");
const APP_JS: &str = include_str!("../ui/app.js");
const PAIRING_JS: &str = include_str!("../ui/pairing.js");

pub struct AppDaemonConfig {
    pub data_dir: PathBuf,
    pub http_addr: SocketAddr,
    pub imap_addr: SocketAddr,
    pub smtp_addr: SocketAddr,
    pub shell_kind: String,
    pub vault_pass: Option<String>,
    pub admin_token: Option<String>,
    pub strict_dnssec: bool,
    pub allow_local: bool,
}

pub struct AppDaemonHandle {
    pub http_addr: SocketAddr,
    pub admin_token: String,
}

async fn serve_index() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        INDEX_HTML,
    )
}

async fn serve_css() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        STYLE_CSS,
    )
}

async fn serve_js() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        APP_JS,
    )
}

async fn serve_pairing_js() -> impl IntoResponse {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                "application/javascript; charset=utf-8",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        PAIRING_JS,
    )
}

pub fn build_app_router(rt: AppRuntime) -> Router {
    Router::new()
        .route("/", get(serve_index))
        .route("/style.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/pairing.js", get(serve_pairing_js))
        .route("/health", get(ui_api::health))
        .route("/api/status", get(ui_api::get_status))
        .route("/api/accounts/open", post(ui_api::create_open_account))
        .route(
            "/api/accounts/invite",
            post(ui_api::activate_invite_account),
        )
        .route(
            "/api/accounts/self-cert",
            post(ui_api::create_self_cert_account),
        )
        .route("/api/accounts/delete", post(ui_api::delete_account))
        .route("/api/messages", get(ui_api_mail::list_messages))
        .route("/api/messages/send", post(ui_api_mail::send_message_api))
        .route("/api/messages/poll", post(ui_api_mail::trigger_poll))
        .route("/api/messages/read", post(ui_api_mail::mark_read))
        .route("/api/contacts", get(ui_api_mail::list_contacts))
        .route("/api/contacts/import", post(ui_api_mail::import_card))
        .route("/api/admin/orgs", get(ui_api_admin::list_orgs))
        .route("/api/admin/orgs/connect", post(ui_api_admin::connect_org))
        .route("/api/admin/orgs/remove", post(ui_api_admin::remove_org))
        .route(
            "/api/admin/init-domain",
            post(ui_api_admin::admin_init_domain),
        )
        .route(
            "/api/admin/invites/create",
            post(ui_api_admin::admin_create_invite),
        )
        .route(
            "/api/admin/invites/list",
            post(ui_api_admin::admin_list_invites),
        )
        .route(
            "/api/admin/users/revoke",
            post(ui_api_admin::admin_revoke_user),
        )
        .route("/api/admin/health", post(ui_api_admin::admin_health))
        .route(
            "/api/pairing/export-start",
            post(ui_api_pairing::export_start),
        )
        .route("/api/pairing/import", post(ui_api_pairing::import_pairing))
        .route(
            "/api/pairing/receive-start",
            post(ui_api_pairing_rx::receive_start),
        )
        .route(
            "/api/pairing/fulfill-desktop",
            post(ui_api_pairing_rx::fulfill_desktop),
        )
        .route(
            "/api/pairing/receive-poll",
            post(ui_api_pairing_rx::receive_poll),
        )
        .route(
            "/api/pairing/receive-cancel",
            post(ui_api_pairing_rx::receive_cancel),
        )
        .route(
            "/api/recovery/export-password",
            post(ui_api_recovery::export_password),
        )
        .route(
            "/api/recovery/restore-password",
            post(ui_api_recovery::restore_password),
        )
        .route(
            "/api/recovery/export-shares",
            post(ui_api_recovery_vss::export_shares),
        )
        .route(
            "/api/recovery/restore-shares",
            post(ui_api_recovery_vss::restore_shares),
        )
        .with_state(rt)
}

pub async fn start_app_daemon(
    cfg: AppDaemonConfig,
) -> Result<AppDaemonHandle, Box<dyn std::error::Error>> {
    let rt = AppRuntime::load_or_init(
        cfg.data_dir,
        cfg.vault_pass,
        cfg.admin_token,
        cfg.shell_kind,
        cfg.smtp_addr,
        cfg.imap_addr,
        cfg.strict_dnssec,
        cfg.allow_local,
    )?;

    let http_listener = match TcpListener::bind(cfg.http_addr).await {
        Ok(l) => l,
        Err(_) => {
            let fallback = SocketAddr::from(([127, 0, 0, 1], 0));
            TcpListener::bind(fallback).await?
        }
    };
    let bound_http = http_listener.local_addr()?;
    let router = build_app_router(rt.clone());
    tokio::spawn(async move {
        let _ = axum::serve(http_listener, router).await;
    });

    spawn_poller_thread(rt.clone());
    spawn_primary_imap_smtp(rt.clone(), cfg.imap_addr, cfg.smtp_addr);

    tracing::info!(
        http = %bound_http,
        imap = %cfg.imap_addr,
        smtp = %cfg.smtp_addr,
        shell = %rt.shell_kind,
        "FSMP 0.10.0 local app daemon ready"
    );
    Ok(AppDaemonHandle {
        http_addr: bound_http,
        admin_token: rt.admin_token,
    })
}

fn spawn_poller_thread(rt: AppRuntime) {
    std::thread::spawn(move || {
        let Ok(local_rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        local_rt.block_on(async move {
            let ssrf = if rt.allow_local {
                SsrfPolicy::for_local_tests()
            } else {
                SsrfPolicy::default()
            };
            let doh_list: Vec<String> = DEFAULT_DOH_ENDPOINTS
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            let Ok(resolver) = DohResolver::new(doh_list, rt.strict_dnssec) else {
                return;
            };
            loop {
                let profiles: Vec<BridgeProfile> = rt
                    .accounts
                    .lock()
                    .map(|g| g.accounts.clone())
                    .unwrap_or_default();
                for mut prof in profiles {
                    let _ = maybe_self_renew_attestation(&rt, &mut prof).await;
                    let Ok(ohttp_cfg) =
                        OhttpTransport::fetch_config(&prof.ohttp_relay_url, ssrf).await
                    else {
                        continue;
                    };
                    let Ok(transport) =
                        OhttpTransport::new(prof.ohttp_relay_url.clone(), ohttp_cfg, ssrf)
                    else {
                        continue;
                    };
                    let Ok(mut dev) = prof.device_state() else {
                        continue;
                    };
                    let Ok(db) = rt.open_account_db(&prof) else {
                        continue;
                    };
                    if let Ok(added) =
                        refill_otks_if_needed(&mut prof, &mut dev, &db, &transport, 16).await
                    {
                        if added > 0 {
                            update_account_profile(&rt, &prof);
                        }
                    }
                    if let Err(e) = poll_once(&prof, &mut dev, &db, &resolver, &transport).await {
                        tracing::debug!(addr = %prof.address, error = %e, "poll deferred");
                    }
                }
                tokio::select! {
                    _ = rt.poll_notify.notified() => {},
                    _ = tokio::time::sleep(Duration::from_secs(15)) => {},
                }
            }
        });
    });
}

fn update_account_profile(rt: &AppRuntime, updated: &BridgeProfile) {
    if let Ok(mut g) = rt.accounts.lock() {
        if let Some(slot) = g
            .accounts
            .iter_mut()
            .find(|a| a.address.eq_ignore_ascii_case(&updated.address))
        {
            *slot = updated.clone();
            let _ = rt.save_accounts(&g);
        }
    }
}

async fn maybe_self_renew_attestation(rt: &AppRuntime, prof: &mut BridgeProfile) -> Result<(), ()> {
    if prof.domain_policy != Some(DomainPolicy::OrgOnly) {
        return Ok(());
    }
    let dir_url = prof.directory_url.as_deref().ok_or(())?;
    let now = ui_api::now_s();
    let needs_renew = match &prof.membership_attestation {
        Some(att) => att.expires_at_s <= now.saturating_add(24 * 3600),
        None => true,
    };
    if !needs_renew {
        return Ok(());
    }
    let root_kp = rt.load_user_root_kp(&prof.address).map_err(|_| ())?;
    let fqdn = fsmp_identity::FsmpAddress::parse(&prof.address)
        .ok()
        .and_then(|a| a.fqdn().map(str::to_string))
        .ok_or(())?;
    #[derive(Serialize)]
    struct RenewBody<'a> {
        tag: &'static str,
        fqdn: &'a str,
        address: &'a str,
        timestamp_s: u64,
    }
    let msg = cbor_encode(&RenewBody {
        tag: "FSMP-V1-ATTEST-SELF-RENEW",
        fqdn: &fqdn,
        address: &prof.address,
        timestamp_s: now,
    })
    .map_err(|_| ())?;
    let sig = root_kp.sign(&msg);
    let client = fsmp_transport::build_http_client(10).map_err(|_| ())?;
    let resp = client
        .post(format!(
            "{}/v1/attest/self-renew",
            dir_url.trim_end_matches('/')
        ))
        .json(&serde_json::json!({
            "address": prof.address,
            "timestamp_s": now,
            "sig_by_user_root": sig,
        }))
        .send()
        .await
        .map_err(|_| ())?;
    if !resp.status().is_success() {
        return Err(());
    }
    let att: MembershipAttestation = resp.json().await.map_err(|_| ())?;
    prof.membership_attestation = Some(att);
    update_account_profile(rt, prof);
    Ok(())
}

fn spawn_primary_imap_smtp(rt: AppRuntime, imap_addr: SocketAddr, smtp_addr: SocketAddr) {
    let rt_imap = rt.clone();
    tokio::spawn(async move {
        let Ok(listener) = TcpListener::bind(imap_addr).await else {
            tracing::warn!(%imap_addr, "IMAP loopback port unavailable");
            return;
        };
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let primary = rt_imap
                .accounts
                .lock()
                .ok()
                .and_then(|g| g.accounts.first().cloned());
            let Some(prof) = primary else {
                continue;
            };
            let Ok(db) = rt_imap.open_account_db(&prof) else {
                continue;
            };
            let db_arc = Arc::new(Mutex::new(db));
            let pw = prof.local_password.clone();
            tokio::spawn(async move {
                let _ = handle_imap_session(stream, db_arc, pw).await;
            });
        }
    });

    tokio::spawn(async move {
        let Ok(listener) = TcpListener::bind(smtp_addr).await else {
            tracing::warn!(%smtp_addr, "SMTP loopback port unavailable");
            return;
        };
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            let rt_conn = rt.clone();
            tokio::spawn(async move {
                let primary = rt_conn
                    .accounts
                    .lock()
                    .ok()
                    .and_then(|g| g.accounts.first().cloned());
                let Some(prof) = primary else {
                    return;
                };
                let Ok(submitted) = handle_smtp_session(stream, Some(&prof.local_password)).await
                else {
                    return;
                };
                for (_rcpts, parsed) in submitted {
                    let req = OutboundMailRequest {
                        to: parsed.to,
                        cc: parsed.cc,
                        bcc: parsed.bcc,
                        subject: parsed.subject,
                        in_reply_to: parsed.in_reply_to,
                        references: parsed.references,
                        text_plain: parsed.text_plain,
                        text_html: parsed.text_html,
                        blind_pass: None,
                        pow_m_kib: 16_384,
                        pow_t_cost: 2,
                        pow_bits: 10,
                    };
                    let rt_send = rt_conn.clone();
                    let prof_send = prof.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let Ok(lrt) = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                        else {
                            return;
                        };
                        lrt.block_on(async move {
                            let ssrf = if rt_send.allow_local {
                                SsrfPolicy::for_local_tests()
                            } else {
                                SsrfPolicy::default()
                            };
                            let doh: Vec<String> = DEFAULT_DOH_ENDPOINTS
                                .iter()
                                .map(|s| (*s).to_string())
                                .collect();
                            let Ok(resolver) = DohResolver::new(doh, rt_send.strict_dnssec) else {
                                return;
                            };
                            let Ok(cfg) =
                                OhttpTransport::fetch_config(&prof_send.ohttp_relay_url, ssrf)
                                    .await
                            else {
                                return;
                            };
                            let Ok(tr) =
                                OhttpTransport::new(prof_send.ohttp_relay_url.clone(), cfg, ssrf)
                            else {
                                return;
                            };
                            let Ok(dev) = prof_send.device_state() else {
                                return;
                            };
                            let Ok(db) = rt_send.open_account_db(&prof_send) else {
                                return;
                            };
                            let _ = send_mail(&prof_send, &dev, &db, &resolver, &tr, &req).await;
                        });
                    })
                    .await;
                }
            });
        }
    });
}
