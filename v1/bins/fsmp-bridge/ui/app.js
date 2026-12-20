// FSMP Mail 0.10.0 local WebUI — ZERO cryptography in JavaScript.
// All crypto, DNS, OHTTP, KT, and Vault operations run strictly in Rust.
(function () {
  const token =
    window.__FSMP_DESKTOP_TOKEN__ ||
    (window.FsmpBridgeCtl && window.FsmpBridgeCtl.getAdminToken
      ? window.FsmpBridgeCtl.getAdminToken()
      : "");
  const shell =
    window.__FSMP_APP_SHELL__ ||
    (window.FsmpBridgeCtl && window.FsmpBridgeCtl.getShell
      ? window.FsmpBridgeCtl.getShell()
      : "cli");

  let state = { accounts: [], imap_addr: "127.0.0.1:1143", smtp_addr: "127.0.0.1:1025" };
  let activeAccount = "";
  let activeFolder = "INBOX";
  let currentView = "inbox";
  let currentMessage = null;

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
    const sync = () => {
      const isCustom = sel.value === "__custom__";
      custom.classList.toggle("hidden", !isCustom);
      if (isCustom) custom.focus();
    };
    sel.onchange = sync;
  }

  function readCombo(selId, customId) {
    const sel = $(selId);
    const custom = $(customId);
    if (!sel) return "";
    return sel.value === "__custom__" ? (custom ? custom.value.trim() : "") : sel.value;
  }

  function toast(msg, isErr = false) {
    const el = $("toast");
    el.textContent = msg;
    el.className = "toast" + (isErr ? " err" : "");
    el.onclick = () => el.classList.add("hidden");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add("hidden"), isErr ? 12000 : 5000);
  }

  async function api(path, method = "GET", body = null) {
    const opts = {
      method,
      headers: { Authorization: "Bearer " + token },
    };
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
    if (h.includes("verified-org-dnssec") || h.includes("verified-open-provider;") || h.includes("verified-self-certifying")) {
      return `<span class="trust-pill trust-gold">✓ ${esc(h.split(";")[0])}</span>`;
    }
    if (h.includes("tofu-no-dnssec")) {
      return `<span class="trust-pill trust-tofu">⚠ TOFU (No DNSSEC)</span>`;
    }
    if (h.includes("local-sent")) {
      return `<span class="trust-pill trust-gold">✓ Sent PQ</span>`;
    }
    return `<span class="trust-pill trust-bad">${esc(h || "unverified")}</span>`;
  }

  function switchView(v) {
    currentView = v;
    document.querySelectorAll(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
    document.querySelectorAll(".view").forEach((s) => s.classList.add("hidden"));
    const titles = {
      inbox: "Inbox",
      sent: "Sent",
      compose: "New Encrypted Message",
      contacts: "QR Contacts & Anchored Domains",
      accounts: "Accounts & Setup",
      backup: "Backup & Recovery",
      bridge: "Thunderbird / K-9 Bridge",
      admin: "Domain Admin (Org)",
    };
    $("viewTitle").textContent = titles[v] || "FSMP Mail";
    if (v === "inbox" || v === "sent") {
      activeFolder = v === "inbox" ? "INBOX" : "Sent";
      $("view-messages").classList.remove("hidden");
      $("msgReader").classList.add("hidden");
      $("msgList").classList.remove("hidden");
      loadMessages();
    } else if (v === "compose") {
      $("cmpFrom").value = activeAccount || "(no account)";
      $("view-compose").classList.remove("hidden");
    } else if (v === "contacts") {
      $("view-contacts").classList.remove("hidden");
      loadContacts();
    } else if (v === "accounts") {
      $("view-accounts").classList.remove("hidden");
      renderAccounts();
    } else if (v === "backup") {
      $("view-backup").classList.remove("hidden");
      if (window.FsmpPairing) window.FsmpPairing.refreshBackupView();
    } else if (v === "bridge") {
      $("view-bridge").classList.remove("hidden");
      renderBridgeInfo();
    } else if (v === "admin") {
      $("view-admin").classList.remove("hidden");
      loadAdminOrgs();
    }
  }

  async function refreshStatus() {
    try {
      state = await api("/api/status");
      $("verLabel").textContent = `v${state.version} • ${state.shell}`;
      const sel = $("accountSelect");
      const prev = activeAccount;
      sel.innerHTML = "";
      if (state.accounts.length === 0) {
        const o = document.createElement("option");
        o.value = "";
        o.textContent = "(create an account)";
        sel.appendChild(o);
        activeAccount = "";
      } else {
        state.accounts.forEach((a) => {
          const o = document.createElement("option");
          o.value = a.address;
          o.textContent = `${a.address} (${a.policy})`;
          sel.appendChild(o);
        });
        activeAccount = state.accounts.some((a) => a.address === prev)
          ? prev
          : state.accounts[0].address;
        sel.value = activeAccount;
      }
      const cur = state.accounts.find((a) => a.address === activeAccount);
      $("unreadBadge").textContent = cur ? cur.unread_count : 0;
      if (currentView === "inbox" || currentView === "sent") loadMessages();
      if (currentView === "accounts") renderAccounts();
      if (currentView === "backup" && window.FsmpPairing) window.FsmpPairing.refreshBackupView();
      if (currentView === "bridge") renderBridgeInfo();
    } catch (e) {
      toast("Status error: " + e.message, true);
    }
  }

  async function loadMessages() {
    const list = $("msgList");
    if (!activeAccount) {
      list.innerHTML = `<div class="card"><p class="muted">No account configured yet. Open <strong>Accounts &amp; Setup</strong> to create a public mailbox on <code>fsmpmail.me</code>, activate an organization invite (e.g. <code>acme.com</code>), or generate a key-only QR identity.</p></div>`;
      return;
    }
    try {
      const data = await api(`/api/messages?account=${encodeURIComponent(activeAccount)}&folder=${activeFolder}`);
      if (!data.messages.length) {
        list.innerHTML = `<div class="card"><p class="muted">No messages in ${activeFolder}.</p></div>`;
        return;
      }
      list.innerHTML = data.messages
        .map(
          (m) => `
          <div class="msg-row ${m.read ? "" : "unread"}" data-uid="${m.imap_uid}">
            <div class="msg-top"><span>${esc(m.subject || "(no subject)")}</span><span class="muted">${new Date(m.sent_at_s * 1000).toLocaleString()}</span></div>
            <div class="msg-sub"><span>${esc(activeFolder === "INBOX" ? m.from : m.to.join(", "))}</span>${trustBadge(m.trust_header)}<button type="button" class="btn btn-danger msg-del-btn" data-del-uid="${m.imap_uid}" title="Delete message">🗑</button></div>
          </div>`
        )
        .join("");
      list.querySelectorAll("[data-del-uid]").forEach((btn) => {
        btn.onclick = (e) => {
          e.stopPropagation();
          window.FsmpCompose?.deleteMessage(Number(btn.dataset.delUid), false);
        };
      });
      list.querySelectorAll(".msg-row").forEach((row) => {
        row.onclick = async () => {
          const uid = Number(row.dataset.uid);
          const msg = data.messages.find((x) => x.imap_uid === uid);
          if (!msg) return;
          currentMessage = msg;
          $("rdSubject").textContent = msg.subject || "(no subject)";
          $("rdFrom").textContent = msg.from;
          $("rdTo").textContent = msg.to.join(", ") + (msg.cc.length ? " | CC: " + msg.cc.join(", ") : "");
          $("rdTrustWrap").innerHTML = trustBadge(msg.trust_header) + ` <span class="muted">${esc(msg.trust_header)}</span>`;
          $("rdBody").textContent = msg.body_text;
          window.FsmpCompose?.renderReaderAttachments(msg);
          $("msgList").classList.add("hidden");
          $("msgReader").classList.remove("hidden");
          if (!msg.read && activeFolder === "INBOX") {
            await api("/api/messages/read", "POST", { account: activeAccount, uid, read: true }).catch(() => {});
            refreshStatus();
          }
        };
      });
    } catch (e) {
      toast("Message error: " + e.message, true);
    }
  }

  function renderAccounts() {
    const box = $("accountsList");
    if (!state.accounts.length) {
      box.innerHTML = `<p class="muted">No accounts created yet.</p>`;
      return;
    }
    box.innerHTML = state.accounts
      .map((a) => {
        const exp = a.attestation_expires_at_s
          ? ` • Attestation valid until ${new Date(a.attestation_expires_at_s * 1000).toLocaleString()}`
          : "";
        const qr = a.self_card_qr_svg
          ? `<div style="margin-top:8px">${a.self_card_qr_svg}<div class="code-box">${esc(a.self_card_uri)}</div></div>`
          : "";
        const linkBtn =
          shell === "android"
            ? `<button class="btn btn-ghost btn-sm" data-link-desktop="${esc(a.address)}">🖥️ Link Desktop (Scan QR)</button>`
            : `<button class="btn btn-ghost btn-sm" data-link-export="${esc(a.address)}">📱 Link Phone</button>`;
        return `<div class="kv-row" style="flex-direction:column;align-items:stretch">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
            <div><strong>${esc(a.address)}</strong><div class="muted">${esc(a.policy)} • Dropbox: ${esc(a.dropbox_url)} • OHTTP: ${esc(a.ohttp_relay_url)}${esc(exp)}</div></div>
            <div class="row-gap">${linkBtn}<button class="btn btn-ghost btn-sm" data-backup="${esc(a.address)}">💾 Backup</button><button class="btn btn-danger" data-del="${esc(a.address)}">Remove</button></div>
          </div>${qr}
        </div>`;
      })
      .join("");
    box.querySelectorAll("[data-link-export]").forEach((btn) => {
      btn.onclick = () => window.FsmpPairing?.openExportPairing(btn.dataset.linkExport);
    });
    box.querySelectorAll("[data-link-desktop]").forEach((btn) => {
      btn.onclick = () => window.FsmpPairing?.openFulfillDesktop(btn.dataset.linkDesktop);
    });
    box.querySelectorAll("[data-backup]").forEach((btn) => {
      btn.onclick = () => {
        window.FsmpPairing?.selectBackupAccount(btn.dataset.backup);
        switchView("backup");
      };
    });
    box.querySelectorAll("[data-del]").forEach((btn) => {
      btn.onclick = async () => {
        await api("/api/accounts/delete", "POST", { address: btn.dataset.del });
        toast("Account removed");
        refreshStatus();
      };
    });
  }

  function renderBridgeInfo() {
    const p = state.accounts[0];
    const box = $("bridgeInfo");
    if (!p) {
      box.innerHTML = `<p class="muted">Create an account first to view your loopback Thunderbird / K-9 credentials.</p>`;
      return;
    }
    box.innerHTML = `
      <div class="kv-row"><span>Username / Email</span><code>${esc(p.address)}</code></div>
      <div class="kv-row"><span>Local password</span><code>${esc(p.local_password)}</code></div>
      <div class="kv-row"><span>IMAP (Security: None)</span><code>${esc(state.imap_addr)}</code></div>
      <div class="kv-row"><span>SMTP (Security: None)</span><code>${esc(state.smtp_addr)}</code></div>`;
  }

  async function loadContacts() {
    if (!activeAccount) return;
    const data = await api(`/api/contacts?account=${encodeURIComponent(activeAccount)}`);
    $("contactsList").innerHTML = data.contacts.length
      ? data.contacts.map((c) => `<div class="kv-row"><code>${esc(c.address)}</code><span class="muted">expires ${new Date(c.expires_at_s * 1000).toLocaleDateString()}</span></div>`).join("")
      : `<p class="muted">No QR contacts imported yet.</p>`;
    $("pinsList").innerHTML = data.pinned_domains.length
      ? data.pinned_domains.map((p) => `<div class="kv-row"><code>${esc(p.fqdn)}</code>${p.dnssec_verified ? `<span class="trust-pill trust-gold">DNSSEC AD=1</span>` : `<span class="trust-pill trust-tofu">Multi-DoH TOFU</span>`}</div>`).join("")
      : `<p class="muted">No anchored domains yet (pinned automatically on first send/receive).</p>`;
  }

  async function loadAdminOrgs() {
    const data = await api("/api/admin/orgs");
    const sel = $("admOrgSelect");
    sel.innerHTML = "";
    if (!data.orgs.length) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "(no domain connected yet)";
      sel.appendChild(opt);
      return;
    }
    data.orgs.forEach((o) => {
      const opt = document.createElement("option");
      opt.value = o.fqdn;
      opt.textContent = `${o.fqdn} (${o.dir_url})`;
      sel.appendChild(opt);
    });
    loadAdminUsers();
  }

  async function loadAdminUsers() {
    const fqdn = $("admOrgSelect").value;
    if (!fqdn) return;
    try {
      const data = await api("/api/admin/invites/list", "POST", { fqdn });
      $("admUsersList").innerHTML = data.users.length
        ? data.users
            .map(
              (u) => `<div class="kv-row">
                <div><code>${esc(u.address)}</code> <span class="muted">(${u.active_devices} device)</span></div>
                ${u.revoked ? `<span class="trust-pill trust-bad">Revoked</span>` : `<button class="btn btn-danger" data-rev="${esc(u.address)}">Revoke</button>`}
              </div>`
            )
            .join("")
        : `<p class="muted">No users registered on ${esc(fqdn)}.</p>`;
      $("admUsersList").querySelectorAll("[data-rev]").forEach((b) => {
        b.onclick = async () => {
          await api("/api/admin/users/revoke", "POST", { fqdn, address: b.dataset.rev });
          toast("User revoked (attestation blocked)");
          loadAdminUsers();
        };
      });
      $("admInvitesList").innerHTML = data.invites.length
        ? data.invites
            .map(
              (i) => `<div class="kv-row"><code>${esc(i.address)}</code><span class="muted">${i.used_at_s ? "Used" : "Active until " + new Date(i.expires_at_s * 1000).toLocaleString()}</span></div>`
            )
            .join("")
        : `<p class="muted">No invites issued yet.</p>`;
    } catch (e) {
      toast("Admin error: " + e.message, true);
    }
  }

  bindCombo("openDomainSel", "openDomainCustom");
  bindCombo("openOhttpSel", "openOhttpCustom");
  bindCombo("scDbxSel", "scDbxCustom");
  bindCombo("scOhttpSel", "scOhttpCustom");

  document.querySelectorAll(".nav-item").forEach((b) => (b.onclick = () => switchView(b.dataset.view)));
  $("accountSelect").onchange = (e) => { activeAccount = e.target.value; refreshStatus(); };
  $("btnCompose").onclick = () => { window.FsmpCompose?.resetComposeState(); switchView("compose"); };
  $("btnReplyMsg").onclick = () => window.FsmpCompose?.replyToMessage(currentMessage, false);
  $("btnReplyAllMsg").onclick = () => window.FsmpCompose?.replyToMessage(currentMessage, true);
  $("btnForwardMsg").onclick = () => window.FsmpCompose?.forwardMessage(currentMessage);
  $("btnDeleteMsg").onclick = () => {
    if (currentMessage) window.FsmpCompose?.deleteMessage(currentMessage.imap_uid, true);
  };
  $("btnCloseReader").onclick = () => { $("msgReader").classList.add("hidden"); $("msgList").classList.remove("hidden"); };
  $("btnRefresh").onclick = async () => { await api("/api/messages/poll", "POST").catch(() => {}); toast("Sync started..."); setTimeout(refreshStatus, 1800); };

  $("btnSendMail").onclick = () => window.FsmpCompose?.sendCurrentMessage();

  $("btnCreateOpen").onclick = async () => {
    try {
      const r = await api("/api/accounts/open", "POST", {
        local: $("openLocal").value,
        domain: readCombo("openDomainSel", "openDomainCustom"),
        ohttp_url: readCombo("openOhttpSel", "openOhttpCustom"),
      });
      activeAccount = r.address; toast("Account created: " + r.address); await refreshStatus(); switchView("inbox");
    } catch (e) { toast("Error: " + e.message, true); }
  };

  $("btnActivateInvite").onclick = async () => {
    try {
      const r = await api("/api/accounts/invite", "POST", { invite_uri: $("inviteUri").value });
      activeAccount = r.address; $("inviteUri").value = ""; toast("Organization mailbox activated: " + r.address); await refreshStatus(); switchView("inbox");
    } catch (e) { toast("Invite error: " + e.message, true); }
  };

  $("btnCreateSelfCert").onclick = async () => {
    try {
      const r = await api("/api/accounts/self-cert", "POST", {
        local: $("scLocal").value,
        hint: $("scHint").value,
        dropbox_url: readCombo("scDbxSel", "scDbxCustom"),
        ohttp_url: readCombo("scOhttpSel", "scOhttpCustom"),
      });
      activeAccount = r.address; toast("QR identity generated: " + r.address); await refreshStatus();
    } catch (e) { toast("Error: " + e.message, true); }
  };

  $("btnImportCard").onclick = async () => {
    try {
      const r = await api("/api/contacts/import", "POST", { account: activeAccount, uri: $("impCardUri").value });
      $("impCardUri").value = ""; toast("Contact verified: " + r.address); loadContacts();
    } catch (e) { toast("Import error: " + e.message, true); }
  };

  $("btnConnectOrg").onclick = async () => {
    try {
      await api("/api/admin/orgs/connect", "POST", { fqdn: $("admConnFqdn").value, admin_token: $("admConnTok").value });
      $("admConnTok").value = ""; toast("Domain connected"); loadAdminOrgs();
    } catch (e) { toast("Error: " + e.message, true); }
  };

  $("admOrgSelect").onchange = loadAdminUsers;
  $("btnAdmList").onclick = loadAdminUsers;
  $("btnAdmHealth").onclick = async () => {
    try {
      const fqdn = $("admOrgSelect").value;
      const h = await api("/api/admin/health", "POST", { fqdn });
      $("admHealthOut").classList.remove("hidden");
      $("admHealthOut").textContent = JSON.stringify(h, null, 2);
    } catch (e) { toast("Health check error: " + e.message, true); }
  };

  $("btnCreateInvite").onclick = async () => {
    try {
      const r = await api("/api/admin/invites/create", "POST", {
        fqdn: $("admOrgSelect").value, address: $("admInvAddr").value, ttl_hours: Number($("admInvTtl").value || 24),
      });
      $("admInviteOut").classList.remove("hidden");
      $("admInviteQr").innerHTML = r.qr_svg || "";
      $("admInviteUri").value = r.invite_uri;
      toast("One-time invite created for " + r.address); loadAdminUsers();
    } catch (e) { toast("Invite error: " + e.message, true); }
  };

  $("btnCopyInvite").onclick = () => {
    navigator.clipboard?.writeText($("admInviteUri").value);
    toast("Invite URI copied");
  };

  $("btnInitDomain").onclick = async () => {
    try {
      const r = await api("/api/admin/init-domain", "POST", {
        fqdn: $("admNewFqdn").value, policy: $("admNewPolicy").value,
        passphrase: $("admNewPass").value, witness_pks_csv: $("admNewWitnesses").value,
      });
      $("admInitOut").classList.remove("hidden");
      $("admInitOut").textContent = [
        "Vault saved to: " + r.vault_path,
        r.witness_env_path ? "Witness env: " + r.witness_env_path : "",
        "",
        "DNS A records to create:",
        ...r.dns_a_hosts.map((h) => "  " + h + " -> <YOUR_VPS_IP>"),
        "",
        "DNS TXT record (" + r.txt_name + "):",
        r.txt_value,
        "",
        "Split <= 255-byte version:",
        r.txt_split_255,
        "",
        "Admin Token: " + r.admin_token,
        "",
        "directory.env snippet:",
        r.directory_env_snippet,
      ].filter(Boolean).join("\n");
      toast("Offline vault generated!");
    } catch (e) { toast("Domain setup error: " + e.message, true); }
  };

  window.FsmpApp = {
    api,
    toast,
    esc,
    shell,
    bindCombo,
    readCombo,
    getState: () => state,
    getToken: () => token,
    getActiveAccount: () => activeAccount,
    setActiveAccount: (a) => { activeAccount = a; },
    refreshStatus,
    switchView,
  };

  refreshStatus();
})();
