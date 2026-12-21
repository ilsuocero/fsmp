// FSMP Mail 0.11.0 local WebUI core — ZERO cryptography in JavaScript.
// All crypto, DNS, OHTTP, KT, Outbox, and Vault operations run strictly in Rust.
(function () {
  let token =
    window.__FSMP_DESKTOP_TOKEN__ ||
    (window.FsmpBridgeCtl && window.FsmpBridgeCtl.getAdminToken
      ? window.FsmpBridgeCtl.getAdminToken()
      : "");
  if (!token && window.location.hash) {
    const m = window.location.hash.match(/[#&]token=([^&]+)/);
    if (m) {
      token = decodeURIComponent(m[1]);
      try { window.history.replaceState(null, "", window.location.pathname); } catch (_) {}
    }
  }
  const shell =
    window.__FSMP_APP_SHELL__ ||
    (window.FsmpBridgeCtl && window.FsmpBridgeCtl.getShell
      ? window.FsmpBridgeCtl.getShell()
      : "cli");

  let state = { accounts: [], imap_addr: "127.0.0.1:1143", smtp_addr: "127.0.0.1:1025" };
  let activeAccount = "";
  let currentView = "mail";
  let prevOutboxSending = 0;
  let prevOutboxFailed = 0;

  if (shell === "android") {
    document.querySelectorAll(".desktop-only").forEach((el) => el.classList.add("hidden"));
  } else {
    document.querySelectorAll(".mobile-only").forEach((el) => el.classList.add("hidden"));
  }

  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]
    );

  function bindCombo(selId, customId) {
    const sel = $(selId);
    const custom = $(customId);
    if (!sel || !custom) return;
    sel.onchange = () => {
      const isCustom = sel.value === "__custom__";
      custom.classList.toggle("hidden", !isCustom);
      if (isCustom) custom.focus();
    };
  }

  function readCombo(selId, customId) {
    const sel = $(selId);
    const custom = $(customId);
    if (!sel) return "";
    return sel.value === "__custom__" ? (custom ? custom.value.trim() : "") : sel.value;
  }

  function toast(msg, isErr = false, persist = false) {
    const el = $("toast");
    if (!el) return;
    el.textContent = msg;
    el.className = "banner" + (isErr ? " err" : "");
    el.onclick = () => {
      clearTimeout(toast._t);
      el.className = "banner";
      el.textContent = "Ready.";
    };
    clearTimeout(toast._t);
    if (!persist) {
      toast._t = setTimeout(() => {
        el.className = "banner";
        el.textContent = "Ready.";
      }, isErr ? 15000 : 6000);
    }
  }

  function copyText(label, val) {
    navigator.clipboard?.writeText(String(val || "")).then(
      () => toast(`Copied ${label}`),
      () => toast(`Copy failed for ${label}`, true)
    );
  }

  async function api(path, method = "GET", body = null) {
    const opts = { method, headers: { Authorization: "Bearer " + token } };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || "HTTP " + res.status);
    return data;
  }

  function trustBadge(header) {
    const h = String(header || "");
    if (h.includes("outbox-sending")) {
      return `<span class="trust-pill trust-tofu">⏳ Sending...</span>`;
    }
    if (h.includes("outbox-failed")) {
      return `<span class="trust-pill trust-bad">⚠ Send failed</span>`;
    }
    if (h.includes("local-sent")) {
      return `<span class="trust-pill trust-gold">✓ Sent PQ</span>`;
    }
    if (h.includes("verified-org-dnssec")) {
      return `<span class="trust-pill trust-gold">✓ Verified Org (DNSSEC)</span>`;
    }
    if (h.includes("verified-open-provider;")) {
      return `<span class="trust-pill trust-gold">✓ Public Node</span>`;
    }
    if (h.includes("verified-self-certifying")) {
      return `<span class="trust-pill trust-gold">✓ QR Key-Only</span>`;
    }
    if (h.includes("tofu-no-dnssec")) {
      return `<span class="trust-pill trust-tofu">⚠ TOFU (No DNSSEC)</span>`;
    }
    return `<span class="trust-pill trust-bad">${esc(h.split(";")[0] || "unverified")}</span>`;
  }

  function switchView(v) {
    if (v === "inbox" || v === "sent" || v === "outbox") {
      const folder = v === "sent" ? "Sent" : v === "outbox" ? "Outbox" : "INBOX";
      v = "mail";
      window.FsmpMail?.setFolder(folder, false);
    }
    currentView = v;
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
    document.querySelectorAll(".view").forEach((s) => s.classList.add("hidden"));
    const target = $("view-" + v);
    if (target) target.classList.remove("hidden");
    if (v === "mail") window.FsmpMail?.refreshMessages(false);
    else if (v === "accounts") renderAccounts();
    else if (v === "backup") window.FsmpPairing?.refreshBackupView();
    else if (v === "contacts") loadContacts();
    else if (v === "bridge") renderBridgeInfo();
  }

  async function refreshStatus(silent = false) {
    try {
      state = await api("/api/status");
      const ver = `v${state.version} • ${state.shell}`;
      $("verLabel").textContent = ver;
      const accounts = state.accounts || [];
      if (!accounts.length) {
        activeAccount = "";
        $("statusPill").className = "pill warn";
        $("statusPill").textContent = "WELCOME";
        $("hdrIdentity").textContent = "No account configured yet — open Accounts to get started";
      } else {
        if (!activeAccount || !accounts.some((a) => a.address === activeAccount)) {
          activeAccount = accounts[0].address;
        }
        $("statusPill").className = "pill ok";
        $("statusPill").textContent = `ONLINE (${accounts.length})`;
        const primary = accounts[0];
        $("hdrIdentity").textContent = `${primary.address} (${accounts.length} active) • IMAP ${state.imap_addr}`;
      }
      const totalUnread = accounts.reduce((s, a) => s + (a.unread_count || 0), 0);
      const totalOutbox = accounts.reduce((s, a) => s + (a.outbox_count || 0), 0);
      const totalSending = accounts.reduce((s, a) => s + (a.outbox_sending_count || 0), 0);
      const totalFailed = accounts.reduce((s, a) => s + (a.outbox_failed_count || 0), 0);
      $("unreadBadge").textContent = totalUnread;
      $("unreadBadge").classList.toggle("hidden", totalUnread === 0);
      $("outboxBadge").textContent = totalOutbox;
      $("outboxBadge").className = "badge " + (totalFailed > 0 ? "danger" : "warn") + (totalOutbox === 0 ? " hidden" : "");

      if (totalSending > 0) {
        toast(`⏳ Sending ${totalSending} message(s) in Outbox...`, false, true);
      } else if (prevOutboxSending > 0 && totalSending === 0) {
        if (totalFailed > prevOutboxFailed) {
          toast("⚠ Delivery failed — open Outbox to edit or retry", true);
        } else {
          toast("✓ Message delivered (moved to Sent)!");
        }
      }
      prevOutboxSending = totalSending;
      prevOutboxFailed = totalFailed;

      if (currentView === "mail") window.FsmpMail?.refreshMessages(silent);
      if (currentView === "accounts" && !silent) renderAccounts();
      if (currentView === "backup" && !silent) window.FsmpPairing?.refreshBackupView();
      if (currentView === "bridge" && !silent) renderBridgeInfo();
    } catch (e) {
      $("statusPill").className = "pill danger";
      $("statusPill").textContent = "OFFLINE";
      if (!silent) toast("Status error: " + e.message, true);
    }
  }

  function renderAccounts() {
    const box = $("accountsList");
    if (!state.accounts.length) {
      box.innerHTML = `<p class="muted">No accounts created yet. Use one of the 3 options below or link from another device.</p>`;
      return;
    }
    box.innerHTML = state.accounts
      .map((a) => {
        const exp = a.policy === "org_only" && a.attestation_expires_at_s
          ? ` • Org membership auto-renews (valid until ${new Date(a.attestation_expires_at_s * 1000).toLocaleDateString()})`
          : "";
        const qr = a.self_card_qr_svg
          ? `<div style="margin-top:8px">${a.self_card_qr_svg}<div class="code-box">${esc(a.self_card_uri)}</div></div>`
          : "";
        const linkBtn =
          shell === "android"
            ? `<button class="btn btn-ghost btn-sm" data-link-desktop="${esc(a.address)}" type="button">🖥️ Link Desktop (QR)</button>`
            : `<button class="btn btn-ghost btn-sm" data-link-export="${esc(a.address)}" type="button">📱 Link Phone</button>`;
        return `<div class="kv-row" style="flex-direction:column;align-items:stretch">
          <div class="row-between">
            <div><strong>${esc(a.address)}</strong><div class="muted">${esc(a.policy)} • Inbox: ${a.inbox_count || 0} • Outbox: ${a.outbox_count || 0} • Sent: ${a.sent_count || 0}${esc(exp)}</div><div class="muted">Dropbox: ${esc(a.dropbox_url)} • OHTTP: ${esc(a.ohttp_relay_url)}</div></div>
            <div class="row-gap">${linkBtn}<button class="btn btn-ghost btn-sm" data-backup="${esc(a.address)}" type="button">💾 Backup</button><button class="btn btn-danger btn-sm" data-del="${esc(a.address)}" type="button">Remove</button></div>
          </div>${qr}
        </div>`;
      })
      .join("");
    box.querySelectorAll("[data-link-export]").forEach((b) => (b.onclick = () => window.FsmpPairing?.openExportPairing(b.dataset.linkExport)));
    box.querySelectorAll("[data-link-desktop]").forEach((b) => (b.onclick = () => window.FsmpPairing?.openFulfillDesktop(b.dataset.linkDesktop)));
    box.querySelectorAll("[data-backup]").forEach((b) => (b.onclick = () => { window.FsmpPairing?.selectBackupAccount(b.dataset.backup); switchView("backup"); }));
    box.querySelectorAll("[data-del]").forEach((b) => {
      b.onclick = async () => {
        await api("/api/accounts/delete", "POST", { address: b.dataset.del });
        toast("Account removed");
        refreshStatus(false);
      };
    });
  }

  function renderBridgeInfo() {
    const box = $("bridgeInfo");
    if (!state.accounts.length) {
      box.innerHTML = `<p class="muted">Create an account first to view your loopback Thunderbird / K-9 credentials.</p>`;
      return;
    }
    const items = state.accounts.map((p) => `
      <div class="kv-row"><span>Username / Email</span><div class="row-gap"><code>${esc(p.address)}</code><button class="btn btn-ghost btn-sm" data-cp="${esc(p.address)}" data-lbl="Email" type="button">Copy</button></div></div>
      <div class="kv-row"><span>Local password</span><div class="row-gap"><code>${esc(p.local_password)}</code><button class="btn btn-ghost btn-sm" data-cp="${esc(p.local_password)}" data-lbl="Password" type="button">Copy</button></div></div>`).join(`<div class="divider"></div>`);
    box.innerHTML = items + `
      <div class="divider"></div>
      <div class="kv-row"><span>IMAP (Security: None • IDLE/MOVE/MIME)</span><code>${esc(state.imap_addr)}</code></div>
      <div class="kv-row"><span>SMTP (Security: None • PLAIN/LOGIN)</span><code>${esc(state.smtp_addr)}</code></div>`;
    box.querySelectorAll("[data-cp]").forEach((b) => (b.onclick = () => copyText(b.dataset.lbl, b.dataset.cp)));
  }

  async function loadContacts() {
    if (!activeAccount) {
      $("contactsList").innerHTML = `<p class="muted">Create an account first.</p>`;
      $("pinsList").innerHTML = "";
      return;
    }
    try {
      const data = await api(`/api/contacts?account=${encodeURIComponent(activeAccount)}`);
      $("contactsList").innerHTML = data.contacts.length
        ? data.contacts.map((c) => `<div class="kv-row"><code>${esc(c.address)}</code><span class="muted">expires ${new Date(c.expires_at_s * 1000).toLocaleDateString()}</span></div>`).join("")
        : `<p class="muted">No QR contacts imported yet.</p>`;
      $("pinsList").innerHTML = data.pinned_domains.length
        ? data.pinned_domains.map((p) => `<div class="kv-row"><code>${esc(p.fqdn)}</code>${p.dnssec_verified ? `<span class="trust-pill trust-gold">DNSSEC AD=1</span>` : `<span class="trust-pill trust-tofu">Multi-DoH TOFU</span>`}</div>`).join("")
        : `<p class="muted">No anchored domains yet (pinned automatically on first send/receive).</p>`;
    } catch (e) { toast("Contacts error: " + e.message, true); }
  }

  bindCombo("openDomainSel", "openDomainCustom");
  bindCombo("openOhttpSel", "openOhttpCustom");
  bindCombo("scDbxSel", "scDbxCustom");
  bindCombo("scOhttpSel", "scOhttpCustom");

  document.querySelectorAll(".nav-item").forEach((b) => (b.onclick = () => switchView(b.dataset.view)));
  $("btnRefresh").onclick = async () => {
    await api("/api/messages/poll", "POST").catch(() => {});
    toast("Syncing mailboxes via OHTTP...");
    setTimeout(() => refreshStatus(false), 1500);
  };
  $("btnCreateOpen").onclick = async () => {
    try {
      const r = await api("/api/accounts/open", "POST", {
        local: $("openLocal").value.replace(/\s+/g, "").toLowerCase(),
        domain: readCombo("openDomainSel", "openDomainCustom").replace(/\s+/g, "").toLowerCase(),
        ohttp_url: readCombo("openOhttpSel", "openOhttpCustom").trim(),
      });
      activeAccount = r.address; toast("Account created: " + r.address); await refreshStatus(false); switchView("mail");
    } catch (e) { toast("Error: " + e.message, true); }
  };
  $("btnActivateInvite").onclick = async () => {
    try {
      const r = await api("/api/accounts/invite", "POST", { invite_uri: $("inviteUri").value.trim() });
      activeAccount = r.address; $("inviteUri").value = ""; toast("Org mailbox activated: " + r.address); await refreshStatus(false); switchView("mail");
    } catch (e) { toast("Invite error: " + e.message, true); }
  };
  $("btnCreateSelfCert").onclick = async () => {
    try {
      const r = await api("/api/accounts/self-cert", "POST", {
        local: $("scLocal").value.replace(/\s+/g, "").toLowerCase(),
        hint: $("scHint").value.trim(),
        dropbox_url: readCombo("scDbxSel", "scDbxCustom").trim(),
        ohttp_url: readCombo("scOhttpSel", "scOhttpCustom").trim(),
      });
      activeAccount = r.address; toast("QR identity generated: " + r.address); await refreshStatus(false);
    } catch (e) { toast("Error: " + e.message, true); }
  };
  $("btnImportCard").onclick = async () => {
    try {
      const r = await api("/api/contacts/import", "POST", { account: activeAccount, uri: $("impCardUri").value.trim() });
      $("impCardUri").value = ""; toast("Contact verified: " + r.address); loadContacts();
    } catch (e) { toast("Import error: " + e.message, true); }
  };

  window.FsmpApp = {
    api, toast, copyText, esc, shell, bindCombo, readCombo, trustBadge,
    getState: () => state,
    getToken: () => token,
    getActiveAccount: () => activeAccount,
    setActiveAccount: (a) => { activeAccount = a; },
    refreshStatus, switchView,
  };

  refreshStatus(false);
  setInterval(() => refreshStatus(true), 5000);
})();
