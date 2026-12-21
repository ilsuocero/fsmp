//! Automatic background KT Witness cosigner for `fsmp-directory`.

use std::collections::HashSet;
use std::time::Duration;

use fsmp_kt::{SignedTreeHead, WitnessCosignature};
use serde::Deserialize;

use crate::{handlers_kt::now_s, DirectoryState};

#[derive(Debug, Deserialize)]
struct CheckpointResp {
    sth: SignedTreeHead,
}

#[derive(Debug, Deserialize)]
struct CosignResp {
    cosig: WitnessCosignature,
}

/// Pushes the current KT `SignedTreeHead` (plus RFC 6962 consistency proof when
/// needed) to every configured Witness URL and stores verified co-signatures.
pub async fn sync_witnesses_once(
    st: &DirectoryState,
    witness_urls: &[String],
    client: &reqwest::Client,
) -> usize {
    let (cur_size, root_hash, existing_pks) = {
        let Ok(db) = st.db.lock() else {
            return 0;
        };
        let sz = db.kt_log.len();
        if sz == 0 {
            return 0;
        }
        let cosigs = db.list_cosigs(sz).unwrap_or_default();
        let pks: HashSet<_> = cosigs.into_iter().map(|c| c.witness_pk).collect();
        (sz, db.kt_log.root_hash(), pks)
    };

    if st
        .manifest
        .witnesses
        .iter()
        .all(|pk| existing_pks.contains(pk))
    {
        return 0;
    }

    let Ok(sth) =
        SignedTreeHead::sign(&st.domain_kp, st.fqdn.clone(), cur_size, root_hash, now_s())
    else {
        tracing::error!(domain = %st.fqdn, "failed to sign STH for witness sync");
        return 0;
    };

    let mut stored = 0usize;
    for raw_url in witness_urls {
        let base = raw_url.trim().trim_end_matches('/');
        if base.is_empty() {
            continue;
        }

        let cp_url = format!("{base}/v1/checkpoint/{}", st.fqdn);
        let cp_resp = match client.get(&cp_url).send().await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(witness = %base, error = %e, "checkpoint fetch failed");
                continue;
            }
        };

        let consistency_proof = match cp_resp.status().as_u16() {
            200 => {
                let parsed: CheckpointResp = match cp_resp.json().await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(witness = %base, error = %e, "invalid checkpoint json");
                        continue;
                    }
                };
                if parsed.sth.tree_size == cur_size
                    && fsmp_crypto::ct_eq(&parsed.sth.root_hash, &root_hash)
                {
                    None
                } else if parsed.sth.tree_size < cur_size {
                    let proof_res = {
                        let Ok(db) = st.db.lock() else {
                            continue;
                        };
                        db.consistency_proof(parsed.sth.tree_size)
                    };
                    match proof_res {
                        Ok(p) => Some(p),
                        Err(e) => {
                            tracing::error!(
                                witness = %base,
                                old_size = parsed.sth.tree_size,
                                cur_size,
                                error = %e,
                                "failed to compute consistency proof"
                            );
                            continue;
                        }
                    }
                } else {
                    tracing::error!(
                        witness = %base,
                        witness_tree_size = parsed.sth.tree_size,
                        cur_size,
                        "witness checkpoint ahead of or diverged from local KT log"
                    );
                    continue;
                }
            }
            404 => None,
            code => {
                tracing::warn!(witness = %base, status = code, "unexpected checkpoint status");
                continue;
            }
        };

        let cosign_url = format!("{base}/v1/cosign");
        let payload = serde_json::json!({
            "domain_pk": st.domain_kp.public_key(),
            "sth": sth,
            "consistency_proof": consistency_proof
        });
        let resp = match client.post(&cosign_url).json(&payload).send().await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(witness = %base, error = %e, "witness cosign request failed");
                continue;
            }
        };

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            tracing::warn!(witness = %base, %status, body = %body, "witness rejected cosign");
            continue;
        }

        let cosig_resp: CosignResp = match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(witness = %base, error = %e, "invalid cosign response json");
                continue;
            }
        };
        if !st.manifest.witnesses.contains(&cosig_resp.cosig.witness_pk) {
            tracing::warn!(witness = %base, "cosignature returned by untrusted witness key");
            continue;
        }
        if cosig_resp.cosig.verify(&sth).is_err() {
            tracing::warn!(witness = %base, "cosignature verification failed");
            continue;
        }
        let store_res = {
            let Ok(mut db) = st.db.lock() else {
                continue;
            };
            db.store_cosig(&cosig_resp.cosig)
        };
        if let Err(e) = store_res {
            tracing::error!(witness = %base, error = %e, "failed to persist witness cosig");
            continue;
        }
        stored += 1;
    }

    stored
}

/// Spawns a background task that keeps witness co-signatures synchronized with
/// the latest KT tree head (triggered immediately on log mutations and every 15s).
pub fn spawn_witness_cosigner(st: DirectoryState, witness_urls: Vec<String>) {
    if witness_urls.is_empty() || st.manifest.witnesses.is_empty() {
        return;
    }
    let client = match fsmp_transport::build_http_client(15) {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "unable to build HTTP client for witness cosigner");
            return;
        }
    };
    tokio::spawn(async move {
        loop {
            let n = sync_witnesses_once(&st, &witness_urls, &client).await;
            if n > 0 {
                tracing::info!(domain = %st.fqdn, stored = n, "synced witness cosignatures");
                st.ops_log
                    .push("info", format!("synced {n} witness cosignature(s)"));
            }
            tokio::select! {
                _ = st.witness_notify.notified() => {},
                _ = tokio::time::sleep(Duration::from_secs(15)) => {},
            }
        }
    });
}
