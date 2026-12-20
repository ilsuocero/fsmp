//! Background multi-account poller, automatic Org attestation self-renewal,
//! and primary loopback IMAP4rev1/SMTP listeners for `fsmp-bridge app`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
    ui_api,
};

pub(crate) fn spawn_poller_thread(rt: AppRuntime) {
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
                    let ohttp_cfg = match OhttpTransport::fetch_config(&prof.ohttp_relay_url, ssrf)
                        .await
                    {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::warn!(addr = %prof.address, error = %e, "ohttp config fetch failed");
                            continue;
                        }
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
                    match refill_otks_if_needed(&mut prof, &mut dev, &db, &transport, 16).await {
                        Ok(added) if added > 0 => update_account_profile(&rt, &prof),
                        Err(e) => tracing::warn!(addr = %prof.address, error = %e, "otk refill failed"),
                        _ => {}
                    }
                    if let Err(e) = poll_once(&prof, &mut dev, &db, &resolver, &transport).await {
                        tracing::warn!(addr = %prof.address, error = %e, "poll deferred");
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

pub(crate) fn spawn_primary_imap_smtp(
    rt: AppRuntime,
    imap_addr: SocketAddr,
    smtp_addr: SocketAddr,
) {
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
                        attachments: Vec::new(),
                        blind_pass: None,
                        pow_m_kib: fsmp_crypto::DEFAULT_POW_M_KIB,
                        pow_t_cost: fsmp_crypto::DEFAULT_POW_T_COST,
                        pow_bits: fsmp_crypto::DEFAULT_POW_BITS,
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
                            if let Err(e) =
                                send_mail(&prof_send, &dev, &db, &resolver, &tr, &req).await
                            {
                                tracing::warn!(addr = %prof_send.address, error = %e, "smtp send failed");
                            }
                        });
                    })
                    .await;
                }
            });
        }
    });
}
