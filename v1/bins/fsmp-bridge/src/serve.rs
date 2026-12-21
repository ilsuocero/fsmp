//! Live `fsmp-bridge serve` runner wiring SMTP outbound send, background poller/OTK refill,
//! and loopback IMAP4rev1 without holding locks across `.await` points.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fsmp_crypto::Argon2Params;
use fsmp_identity::DohResolver;
use fsmp_transport::{OhttpTransport, SsrfPolicy};
use fsmp_vault::MailboxDb;
use tokio::net::TcpListener;

use crate::{
    config::BridgeProfile,
    imap_server::handle_imap_session,
    outbound::{send_mail, OutboundMailRequest},
    poller::{poll_once, refill_otks_if_needed},
    smtp::handle_smtp_session,
};

pub const DEFAULT_DOH_ENDPOINTS: &[&str] = &[
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
    "https://doh.sb/dns-query",
];

pub struct ServeArgs {
    pub profile_path: PathBuf,
    pub db_path: PathBuf,
    pub passphrase: String,
    pub smtp_addr: SocketAddr,
    pub imap_addr: SocketAddr,
    pub allow_local: bool,
    pub strict_dnssec: bool,
    pub doh_endpoints: Vec<String>,
    pub pow_m_kib: u32,
    pub pow_t_cost: u32,
    pub pow_bits: u8,
}

pub async fn run_bridge_daemon(args: ServeArgs) -> Result<(), Box<dyn std::error::Error>> {
    let profile = BridgeProfile::load_encrypted(&args.profile_path, args.passphrase.as_bytes())?;
    let mk = profile.vault_master_key()?;
    let ssrf_policy = if args.allow_local {
        SsrfPolicy::for_local_tests()
    } else {
        SsrfPolicy::default()
    };

    let doh_list = if args.doh_endpoints.is_empty() {
        DEFAULT_DOH_ENDPOINTS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        args.doh_endpoints.clone()
    };
    let resolver = Arc::new(DohResolver::new(doh_list, args.strict_dnssec)?);
    let ohttp_cfg = OhttpTransport::fetch_config(&profile.ohttp_relay_url, ssrf_policy).await?;
    let transport = Arc::new(OhttpTransport::new(
        profile.ohttp_relay_url.clone(),
        ohttp_cfg,
        ssrf_policy,
    )?);

    let imap_db = Arc::new(Mutex::new(MailboxDb::open(&args.db_path, &mk)?));
    let smtp_listener = TcpListener::bind(args.smtp_addr).await?;
    let imap_listener = TcpListener::bind(args.imap_addr).await?;
    tracing::info!(
        smtp = %args.smtp_addr,
        imap = %args.imap_addr,
        addr = %profile.address,
        "fsmp-bridge serve ready"
    );

    // Dedicated outbound worker thread owns its `MailboxDb` handle (`rusqlite::Connection` is !Sync).
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<OutboundMailRequest>(64);
    let w_prof = profile.clone();
    let w_db_path = args.db_path.clone();
    let w_mk = *mk;
    let w_resolver = Arc::clone(&resolver);
    let w_transport = Arc::clone(&transport);
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        rt.block_on(async move {
            let Ok(dev) = w_prof.device_state() else {
                return;
            };
            let Ok(db) = MailboxDb::open(&w_db_path, &w_mk) else {
                return;
            };
            while let Some(req) = out_rx.recv().await {
                match send_mail(
                    &w_prof,
                    &dev,
                    &db,
                    w_resolver.as_ref(),
                    w_transport.as_ref(),
                    &req,
                )
                .await
                {
                    Ok((uid, n)) => tracing::info!(uid, frames = n, "outbound mail sealed"),
                    Err(e) => tracing::warn!(error = %e, "outbound send failed"),
                }
            }
        });
    });

    // 1) SMTP listener: validates AUTH PLAIN + 550 fail-closed, queues to outbound worker.
    let smtp_pw = profile.local_password.clone();
    let (pow_m, pow_t, pow_b) = (args.pow_m_kib, args.pow_t_cost, args.pow_bits);
    let smtp_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = smtp_listener.accept().await else {
                continue;
            };
            let pw = smtp_pw.clone();
            let tx = out_tx.clone();
            tokio::spawn(async move {
                let Ok(submitted) = handle_smtp_session(stream, Some(&pw)).await else {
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
                        attachments: parsed.attachments,
                        blind_pass: None,
                        pow_m_kib: pow_m,
                        pow_t_cost: pow_t,
                        pow_bits: pow_b,
                    };
                    if let Err(e) = tx.send(req).await {
                        tracing::warn!(error = %e, "outbound queue closed");
                    }
                }
            });
        }
    });

    // 2) Dedicated background poller & OTK refill thread (every 15s, owns its `MailboxDb` handle).
    let mut poll_prof = profile.clone();
    let poll_prof_path = args.profile_path.clone();
    let poll_pass = args.passphrase.clone();
    let poll_db_path = args.db_path.clone();
    let poll_mk = *mk;
    let poll_resolver = Arc::clone(&resolver);
    let poll_transport = Arc::clone(&transport);
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        rt.block_on(async move {
            let Ok(mut dev) = poll_prof.device_state() else {
                return;
            };
            let Ok(db) = MailboxDb::open(&poll_db_path, &poll_mk) else {
                return;
            };
            let mut interval = tokio::time::interval(Duration::from_secs(15));
            loop {
                interval.tick().await;
                if let Ok(added) = refill_otks_if_needed(
                    &mut poll_prof,
                    &mut dev,
                    &db,
                    poll_transport.as_ref(),
                    16,
                )
                .await
                {
                    if added > 0 {
                        let _ = poll_prof.save_encrypted(
                            &poll_prof_path,
                            poll_pass.as_bytes(),
                            Argon2Params::production(),
                        );
                    }
                }
                if let Err(e) = poll_once(
                    &poll_prof,
                    &mut dev,
                    &db,
                    poll_resolver.as_ref(),
                    poll_transport.as_ref(),
                )
                .await
                {
                    tracing::debug!(error = %e, "poll tick deferred");
                }
            }
        });
    });

    // 3) IMAP4rev1 listener (synchronous lock held only inside single commands).
    let imap_pw = profile.local_password.clone();
    let imap_task = tokio::spawn(async move {
        loop {
            if let Ok((stream, _)) = imap_listener.accept().await {
                let pw = imap_pw.clone();
                let d = Arc::clone(&imap_db);
                tokio::spawn(async move {
                    let _ = handle_imap_session(stream, d, pw).await;
                });
            }
        }
    });

    let _ = tokio::join!(smtp_task, imap_task);
    Ok(())
}
