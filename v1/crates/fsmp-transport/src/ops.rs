//! Zero-PII operational telemetry, ring-buffer logs, and constant-time admin+TOTP auth.

use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const MAX_LOG_ENTRIES: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpsLogEntry {
    pub ts_s: u64,
    pub level: String,
    pub event: String,
}

#[derive(Clone, Default)]
pub struct OpsLogRing {
    entries: Arc<Mutex<VecDeque<OpsLogEntry>>>,
}

impl OpsLogRing {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES))),
        }
    }

    pub fn push(&self, level: &str, event: impl Into<String>) {
        let ts_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= MAX_LOG_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(OpsLogEntry {
                ts_s,
                level: level.to_string(),
                event: event.into(),
            });
        }
    }

    pub fn snapshot(&self) -> Vec<OpsLogEntry> {
        self.entries
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }
}

#[derive(Clone)]
pub struct OpsAuth {
    admin_token: String,
    totp_secret: Option<Zeroizing<String>>,
    used_totp: Arc<Mutex<HashSet<(u64, String)>>>,
}

impl OpsAuth {
    pub fn new(admin_token: String, totp_secret: Option<Zeroizing<String>>) -> Self {
        Self {
            admin_token,
            totp_secret,
            used_totp: Arc::new(Mutex::new(HashSet::new())),
        }
    }

    pub fn totp_required(&self) -> bool {
        self.totp_secret.is_some()
    }

    /// Validates `Authorization: Bearer <token>` in constant time and, when configured,
    /// enforces single-use RFC 6238 TOTP from `X-FSMP-TOTP`.
    pub fn check(
        &self,
        bearer_header: Option<&str>,
        totp_header: Option<&str>,
        now_s: u64,
    ) -> Result<(), &'static str> {
        let tok_ok = bearer_header
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(|tok| fsmp_crypto::ct_eq(tok.as_bytes(), self.admin_token.as_bytes()))
            .unwrap_or(false);
        if !tok_ok {
            return Err("admin token required");
        }
        if let Some(secret) = &self.totp_secret {
            let code = totp_header
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("TOTP code required (X-FSMP-TOTP)")?;
            let step = fsmp_crypto::verify_totp_step(secret, code, now_s)
                .map_err(|_| "invalid TOTP code")?;
            let cur_step = now_s / 30;
            let mut used = self.used_totp.lock().map_err(|_| "lock poisoned")?;
            used.retain(|(s, _)| s.saturating_add(2) >= cur_step);
            if !used.insert((step, code.to_string())) {
                return Err("TOTP code already used");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemMetrics {
    pub uptime_s: u64,
    pub rss_kib: Option<u64>,
    pub db_bytes: Option<u64>,
    pub disk_total_bytes: Option<u64>,
    pub disk_avail_bytes: Option<u64>,
}

fn read_rss_kib() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn read_db_bytes(db_path: Option<&Path>) -> Option<u64> {
    let path = db_path?;
    let mut total = std::fs::metadata(path).ok()?.len();
    for suffix in ["-wal", "-shm"] {
        let side = format!("{}{suffix}", path.display());
        if let Ok(meta) = std::fs::metadata(side) {
            total = total.saturating_add(meta.len());
        }
    }
    Some(total)
}

fn read_disk_bytes(data_dir: Option<&Path>) -> (Option<u64>, Option<u64>) {
    let Some(dir) = data_dir else {
        return (None, None);
    };
    let Ok(out) = std::process::Command::new("df")
        .args(["-Pk"])
        .arg(dir)
        .output()
    else {
        return (None, None);
    };
    if !out.status.success() {
        return (None, None);
    }
    let Ok(text) = std::str::from_utf8(&out.stdout) else {
        return (None, None);
    };
    let Some(last) = text.lines().last() else {
        return (None, None);
    };
    let parts: Vec<&str> = last.split_whitespace().collect();
    if parts.len() < 4 {
        return (None, None);
    }
    let total = parts[1].parse::<u64>().ok().map(|k| k.saturating_mul(1024));
    let avail = parts[3].parse::<u64>().ok().map(|k| k.saturating_mul(1024));
    (total, avail)
}

pub fn collect_system_metrics(
    started_at_s: u64,
    now_s: u64,
    data_dir: Option<&Path>,
    db_path: Option<&Path>,
) -> SystemMetrics {
    let (disk_total_bytes, disk_avail_bytes) = read_disk_bytes(data_dir);
    SystemMetrics {
        uptime_s: now_s.saturating_sub(started_at_s),
        rss_kib: read_rss_kib(),
        db_bytes: read_db_bytes(db_path),
        disk_total_bytes,
        disk_avail_bytes,
    }
}

pub fn unix_now_s() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
