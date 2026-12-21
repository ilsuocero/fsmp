// FSMP Domain Admin 0.10.0 — Zero-PII Node Ops, Telemetry, GC & Live Tuning helper.
// ZERO cryptography in JavaScript.
window.FsmpOps = (function () {
  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]
    );

  function fmtBytes(b) {
    if (b == null || Number.isNaN(b)) return "n/a";
    if (b < 1024) return b + " B";
    if (b < 1024 * 1024) return (b / 1024).toFixed(1) + " KiB";
    if (b < 1024 * 1024 * 1024) return (b / (1024 * 1024)).toFixed(1) + " MiB";
    return (b / (1024 * 1024 * 1024)).toFixed(2) + " GiB";
  }

  function fmtUptime(s) {
    if (s == null) return "n/a";
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    return h > 0 ? `${h}h ${m}m` : `${m}m ${s % 60}s`;
  }

  function setStatus(id, msg, isErr = false) {
    const el = $(id);
    if (!el) return;
    el.textContent = msg;
    el.className = "inline-status" + (isErr ? " err" : "");
    el.classList.remove("hidden");
  }

  function renderServiceCard(name, svc) {
    const ok = !!svc?.reachable && svc?.ok !== false;
    const badge = !svc?.reachable
      ? `<span class="pill bad">OFFLINE</span>`
      : svc?.auth_ok === false && svc?.ops_supported
      ? `<span class="pill accent">AUTH / 2FA</span>`
      : svc?.ops_supported === false
      ? `<span class="pill accent">LEGACY</span>`
      : `<span class="pill ok">ONLINE</span>`;
    const sys = svc?.system || {};
    const rows = [];
    if (svc?.version) rows.push(["Version", esc(svc.version)]);
    if (svc?.error) rows.push(["Note", esc(svc.error)]);
    if (sys.uptime_s != null) rows.push(["Uptime", fmtUptime(sys.uptime_s)]);
    if (sys.rss_kib != null) rows.push(["RAM (RSS)", fmtBytes(sys.rss_kib * 1024)]);
    if (sys.db_bytes != null) rows.push(["SQLite DB", fmtBytes(sys.db_bytes)]);
    if (sys.disk_avail_bytes != null && sys.disk_total_bytes) {
      const pct = Math.round((sys.disk_avail_bytes / sys.disk_total_bytes) * 100);
      rows.push(["Disk Free", `${fmtBytes(sys.disk_avail_bytes)} (${pct}%)`]);
    }
    if (name === "directory" && svc?.metrics) {
      rows.push(["KT Tree Size", String(svc.metrics.kt_tree_size ?? 0)]);
      rows.push(["Witness Cosigs", `${svc.metrics.witness_cosigs ?? 0}/${svc.metrics.witness_quorum ?? 0}`]);
      if (svc.metrics.active_invites != null) rows.push(["Active Invites", String(svc.metrics.active_invites)]);
    }
    if (name === "dropbox" && svc?.storage) {
      rows.push(["Pending / Exp", `${svc.storage.pending_frames ?? 0} / ${svc.storage.expired_frames ?? 0}`]);
      rows.push(["Blobs", `${svc.storage.blob_count ?? 0} (${fmtBytes(svc.storage.blob_bytes)})`]);
      rows.push(["OTK Pool", String(svc.storage.otk_count ?? 0)]);
      if (svc.pow) rows.push(["PoW", `${svc.pow.m_cost_kib}/${svc.pow.t_cost}/${svc.pow.difficulty_bits}`]);
    }
    if (name === "ohttp" && svc?.counters) {
      rows.push(["Relayed OK", String(svc.counters.relayed_ok ?? 0)]);
      rows.push(["Upstream Err", String(svc.counters.upstream_errors ?? 0)]);
    }
    if (svc?.rate_limit) {
      rows.push(["Rate Limit", `${svc.rate_limit.max_per_min}/m (rej ${svc.rate_limit.rejected ?? 0})`]);
    }
    if (name === "witness" && svc?.metrics) {
      rows.push(["Domains", String(svc.metrics.domains_monitored ?? 0)]);
      rows.push(["Cosigs Issued", String(svc.metrics.cosigs_issued ?? 0)]);
      rows.push(["Equivocations", String(svc.metrics.equivocations_detected ?? 0)]);
    }
    return `<div class="svc-card ${ok ? "ok" : "bad"}">
      <div class="svc-title"><span>${esc(name)}</span>${badge}</div>
      ${rows.map(([k, v]) => `<div class="svc-stat"><span>${k}</span><strong>${v}</strong></div>`).join("")}
    </div>`;
  }

  function renderOps(data) {
    const services = data.services || {};
    const names = ["directory", "dropbox", "ohttp", "witness"];
    $("opsGrid").innerHTML = names.map((n) => renderServiceCard(n, services[n])).join("");
    const onlineCount = names.filter((n) => services[n]?.reachable).length;
    const pill = $("opsStatusPill");
    pill.textContent = `${onlineCount}/4 REACHABLE`;
    pill.className = "pill " + (onlineCount === 4 ? "ok" : onlineCount > 0 ? "accent" : "bad");

    if (services.dropbox?.pow) {
      $("tunePowM").placeholder = services.dropbox.pow.m_cost_kib;
      $("tunePowT").placeholder = services.dropbox.pow.t_cost;
      $("tunePowB").placeholder = services.dropbox.pow.difficulty_bits;
    }
    if (services.dropbox?.rate_limit?.max_per_min) {
      $("tuneDbxRl").placeholder = services.dropbox.rate_limit.max_per_min;
    }
    if (services.ohttp?.rate_limit?.max_per_min) {
      $("tuneOhttpRl").placeholder = services.ohttp.rate_limit.max_per_min;
    }

    const logs = [];
    names.forEach((n) => {
      (services[n]?.logs || []).forEach((e) => logs.push({ svc: n, ...e }));
    });
    logs.sort((a, b) => (b.ts_s || 0) - (a.ts_s || 0));
    $("opsLogs").innerHTML = logs.length
      ? logs.slice(0, 80).map((l) => {
          const cls = l.level === "error" ? "log-error" : l.level === "warn" ? "log-warn" : "log-info";
          const t = l.ts_s ? new Date(l.ts_s * 1000).toLocaleTimeString() : "--:--";
          return `<div class="log-line ${cls}">[${esc(t)}] <strong>${esc(l.svc)}</strong> ${esc(l.level.toUpperCase())}: ${esc(l.event)}</div>`;
        }).join("")
      : `<p class="muted">No sanitized events returned yet (upgrade VPS binaries to 0.10.0+ for live Ops telemetry &amp; logs).</p>`;
  }

  return { renderOps, setStatus, fmtBytes };
})();
