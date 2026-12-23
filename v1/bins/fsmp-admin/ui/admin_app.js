// FSMP Domain Admin 0.11.1 — 2-tab console for org_only & blind open_provider nodes.
// ZERO cryptography in JavaScript.
(function () {
  let token = "";
  if (window.location.hash) {
    const m = window.location.hash.match(/[#&]token=([^&]+)/);
    if (m) {
      token = decodeURIComponent(m[1]);
      try { window.history.replaceState(null, "", window.location.pathname); } catch (_) {}
    }
  }

  let orgs = [];
  let activeTab = "setup";
  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]
    );

  function toast(msg, isErr = false) {
    const el = $("toast");
    el.textContent = msg;
    el.className = "banner" + (isErr ? " err" : "");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.className = "banner"; el.textContent = "Ready."; }, isErr ? 14000 : 7000);
  }

  async function withBusy(btn, busyLabel, fn) {
    const orig = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span> ${esc(busyLabel)}`;
    try { return await fn(); } finally {
      btn.disabled = false;
      btn.innerHTML = orig;
    }
  }

  async function api(path, method = "GET", body = null) {
    const opts = { method, headers: { Authorization: "Bearer " + token } };
    if (body !== null) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.error || "HTTP " + res.status);
      err.data = data;
      throw err;
    }
    return data;
  }

  function totp() {
    return ($("totpCode").value || "").replace(/\s+/g, "");
  }

  function selectedOrg() {
    const fqdn = $("orgSelect").value;
    return orgs.find((x) => x.fqdn === fqdn) || null;
  }

  function switchTab(tab) {
    activeTab = tab;
    const hasOrgs = orgs.length > 0;
    $("tabBar").classList.toggle("hidden", !hasOrgs);
    document.querySelectorAll(".tab-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.tab === tab);
    });
    $("panelManaged").classList.toggle("hidden", !hasOrgs || tab !== "managed");
    $("panelSetup").classList.toggle("hidden", hasOrgs && tab !== "setup");
  }

  function clearDomainView(o) {
    $("healthOut").classList.add("hidden");
    $("inviteOut").classList.add("hidden");
    $("opsGcOut").classList.add("hidden");
    $("opsTuneOut").classList.add("hidden");
    const pill = $("opsStatusPill");
    if (o && o.totp_required) {
      pill.textContent = "2FA REQUIRED";
      pill.className = "pill accent";
      $("opsGrid").innerHTML = `<p class="muted">2FA TOTP is active on <strong>${esc(o.fqdn)}</strong>. Enter a fresh 6-digit code above and click <strong>Refresh Telemetry &amp; Logs</strong>.</p>`;
    } else {
      pill.textContent = "IDLE";
      pill.className = "pill";
      $("opsGrid").innerHTML = `<p class="muted">Click <strong>Refresh Telemetry &amp; Logs</strong> to load zero-PII metrics from your VPS services.</p>`;
    }
    $("opsLogs").innerHTML = "";
    $("usersList").innerHTML = "";
    $("invitesList").innerHTML = "";
  }

  function applyPolicyLayout() {
    const o = selectedOrg();
    if (!o) {
      $("hdrPolicyPill").textContent = "SETUP";
      $("hdrPolicyPill").className = "pill accent";
      clearDomainView(null);
      return;
    }
    clearDomainView(o);
    const isOpen = o.policy === "open_provider";
    $("hdrPolicyPill").textContent = isOpen ? "PUBLIC NODE • OPS ONLY" : "ORG ONLY";
    $("hdrPolicyPill").className = "pill " + (isOpen ? "ok" : "accent");
    $("openNodeNotice").classList.toggle("hidden", !isOpen);
    $("orgUsersCard").classList.toggle("hidden", isOpen);
    $("totpFqdn").value = o.fqdn;

    const nextCard = $("totpNextStep");
    const rotateWrap = $("totpRotateWrap");
    if (o.totp_required) {
      rotateWrap.classList.remove("hidden");
      $("totpRotateSlot").appendChild(nextCard);
      nextCard.classList.remove("next-step-card");
      $("totpNotice").textContent = "2FA TOTP is REQUIRED on this server. Enter a fresh 6-digit code (single-use).";
    } else {
      rotateWrap.classList.add("hidden");
      $("panelManaged").insertBefore(nextCard, $("openNodeNotice"));
      nextCard.classList.add("next-step-card");
      $("totpNotice").textContent = "2FA TOTP is not yet enabled — see the Next Step card below to harden this node.";
    }
  }

  async function loadOps(silent = false) {
    const o = selectedOrg();
    if (!o) return;
    const btn = $("btnOpsRefresh");
    const run = async () => {
      const data = await api("/api/ops/metrics", "POST", { fqdn: o.fqdn, totp_code: totp() });
      window.FsmpOps.renderOps(data);
      if (!silent) toast("Telemetry refreshed for " + o.fqdn);
    };
    try {
      if (silent) await run();
      else await withBusy(btn, "Refreshing...", run);
    } catch (e) {
      if (!silent) toast("Ops refresh error: " + e.message, true);
    }
  }

  async function loadUsers(silent = false) {
    const o = selectedOrg();
    if (!o || o.policy === "open_provider") return;
    try {
      const data = await api("/api/invites/list", "POST", { fqdn: o.fqdn, totp_code: totp() });
      $("usersList").innerHTML = data.users.length
        ? data.users.map((u) => `<div class="kv-row">
            <div><code>${esc(u.address)}</code> <span class="muted">(${u.active_devices} device)</span></div>
            ${u.revoked ? `<span class="pill bad">Revoked</span>` : `<button class="btn btn-danger btn-sm" data-rev="${esc(u.address)}" type="button">Revoke</button>`}
          </div>`).join("")
        : `<p class="muted">No members registered on ${esc(o.fqdn)}.</p>`;
      $("usersList").querySelectorAll("[data-rev]").forEach((b) => {
        b.onclick = () => withBusy(b, "Revoking...", async () => {
          try {
            await api("/api/users/revoke", "POST", { fqdn: o.fqdn, address: b.dataset.rev, totp_code: totp() });
            toast("Member revoked: " + b.dataset.rev);
            await loadUsers(true);
          } catch (e) { toast("Revoke failed: " + e.message, true); }
        });
      });
      $("invitesList").innerHTML = data.invites.length
        ? data.invites.map((i) => `<div class="kv-row"><code>${esc(i.address)}</code><span class="muted">${i.used_at_s ? "Used" : "Active until " + new Date(i.expires_at_s * 1000).toLocaleString()}</span></div>`).join("")
        : `<p class="muted">No invites issued yet.</p>`;
      if (!silent) toast("Loaded users & invites for " + o.fqdn);
    } catch (e) {
      if (!silent) toast("Admin error: " + e.message, true);
    }
  }

  async function loadOrgs(selectFqdn = null, forceTab = null) {
    try {
      const data = await api("/api/orgs");
      orgs = data.orgs || [];
      const sel = $("orgSelect");
      sel.innerHTML = "";
      if (!orgs.length) {
        applyPolicyLayout();
        switchTab("setup");
        return;
      }
      orgs.forEach((o) => {
        const opt = document.createElement("option");
        opt.value = o.fqdn;
        const kind = o.policy === "open_provider" ? "PUBLIC NODE" : "ORG";
        opt.textContent = `${o.fqdn} [${kind} · ${o.totp_required ? "2FA ON" : "no 2FA"}]`;
        sel.appendChild(opt);
      });
      if (selectFqdn && orgs.some((o) => o.fqdn === selectFqdn)) sel.value = selectFqdn;
      applyPolicyLayout();
      switchTab(forceTab || (orgs.length > 0 ? "managed" : "setup"));
      const cur = selectedOrg();
      if (cur && !cur.totp_required) {
        loadOps(true);
        if (cur.policy !== "open_provider") loadUsers(true);
      }
    } catch (e) { toast("Load error: " + e.message, true); }
  }

  document.querySelectorAll(".tab-btn").forEach((b) => {
    b.onclick = () => switchTab(b.dataset.tab);
  });

  $("btnConnect").onclick = () => withBusy($("btnConnect"), "Connecting...", async () => {
    const fqdn = $("connFqdn").value.replace(/\s+/g, "").toLowerCase();
    const admin_token = $("connTok").value.trim();
    const body = {
      fqdn,
      admin_token,
      dir_url: $("connDirUrl").value.trim() || undefined,
      dbx_url: $("connDbxUrl").value.trim() || undefined,
      ohttp_url: $("connOhttpUrl").value.trim() || undefined,
      witness_url: $("connWitUrl").value.trim() || undefined,
      dropbox_admin_token: $("connDbxTok").value.trim() || undefined,
      totp_code: $("connTotp").value.replace(/\s+/g, "") || undefined,
    };
    try {
      const r = await api("/api/orgs/connect", "POST", body);
      $("connTok").value = "";
      $("connDbxTok").value = "";
      $("connTotp").value = "";
      const msg = r.policy === "open_provider"
        ? `Connected blind public node ${r.fqdn} (Ops Telemetry mode).`
        : `Connected organization ${r.fqdn}${r.totp_required ? " (TOTP 2FA active)" : " — Next Step: enable 2FA TOTP"}.`;
      window.FsmpOps.setStatus("connectStatus", msg, false);
      toast(msg);
      await loadOrgs(r.fqdn, "managed");
      if (r.initial_ops) window.FsmpOps.renderOps(r.initial_ops);
      window.scrollTo({ top: 0, behavior: "smooth" });
    } catch (e) {
      window.FsmpOps.setStatus("connectStatus", "Connection failed: " + e.message, true);
      toast("Connect rejected: " + e.message, true);
      if (e.data && e.data.totp_required) $("connTotp").focus();
    }
  });

  $("orgSelect").onchange = () => {
    applyPolicyLayout();
    const o = selectedOrg();
    if (o && !o.totp_required) {
      loadOps(true);
      if (o.policy !== "open_provider") loadUsers(true);
    }
  };
  $("btnOpsRefresh").onclick = () => loadOps(false);
  $("btnRefresh").onclick = () => withBusy($("btnRefresh"), "Loading...", () => loadUsers(false));
  $("btnHealth").onclick = () => withBusy($("btnHealth"), "Checking...", async () => {
    try {
      const h = await api("/api/health", "POST", { fqdn: $("orgSelect").value });
      $("healthOut").classList.remove("hidden");
      $("healthOut").textContent = JSON.stringify(h, null, 2);
      toast("Health check complete for " + h.fqdn);
    } catch (e) { toast("Health error: " + e.message, true); }
  });
  $("btnRemoveOrg").onclick = async () => {
    const fqdn = $("orgSelect").value;
    if (!fqdn) return;
    await api("/api/orgs/remove", "POST", { fqdn }).catch(() => {});
    toast("Disconnected " + fqdn);
    loadOrgs();
  };
  $("btnOpsGc").onclick = () => withBusy($("btnOpsGc"), "Running GC...", async () => {
    try {
      const r = await api("/api/ops/gc", "POST", { fqdn: $("orgSelect").value, totp_code: totp() });
      window.FsmpOps.setStatus("opsGcOut", `Purged ${r.purged_frames} frames, ${r.purged_blobs} blobs, ${r.purged_passes} passes. DB: ${window.FsmpOps.fmtBytes(r.db_bytes_after)}`, false);
      toast("Dropbox GC & VACUUM complete");
      loadOps(true);
    } catch (e) {
      window.FsmpOps.setStatus("opsGcOut", "GC failed: " + e.message, true);
      toast("GC failed: " + e.message, true);
    }
  });
  $("btnOpsTune").onclick = () => withBusy($("btnOpsTune"), "Applying...", async () => {
    const num = (id) => { const v = $(id).value.trim(); return v ? Number(v) : undefined; };
    try {
      const r = await api("/api/ops/tune", "POST", {
        fqdn: $("orgSelect").value,
        totp_code: totp(),
        min_pow_m_kib: num("tunePowM"),
        min_pow_t_cost: num("tunePowT"),
        min_pow_bits: num("tunePowB"),
        dropbox_rate_limit_per_min: num("tuneDbxRl"),
        ohttp_rate_limit_per_min: num("tuneOhttpRl"),
      });
      window.FsmpOps.setStatus("opsTuneOut", "Applied live: " + JSON.stringify(r.updated), false);
      toast("Live tuning applied");
      loadOps(true);
    } catch (e) {
      window.FsmpOps.setStatus("opsTuneOut", "Tune failed: " + e.message, true);
      toast("Tune failed: " + e.message, true);
    }
  });
  $("btnCreateInvite").onclick = () => withBusy($("btnCreateInvite"), "Generating...", async () => {
    try {
      const r = await api("/api/invites/create", "POST", {
        fqdn: $("orgSelect").value,
        address: $("invAddr").value.replace(/\s+/g, "").toLowerCase(),
        ttl_hours: Number($("invTtl").value || 24),
        totp_code: totp(),
      });
      $("inviteOut").classList.remove("hidden");
      $("inviteQr").innerHTML = r.qr_svg || "";
      $("inviteUri").value = r.invite_uri;
      toast("One-time invite created for " + r.address);
      loadUsers(true);
    } catch (e) { toast("Invite error: " + e.message, true); }
  });
  $("btnCopyInvite").onclick = () => {
    navigator.clipboard?.writeText($("inviteUri").value);
    toast("Invite URI copied");
  };
  $("btnGenTotp").onclick = () => withBusy($("btnGenTotp"), "Generating...", async () => {
    try {
      const r = await api("/api/totp/generate", "POST", {
        fqdn: $("totpFqdn").value.replace(/\s+/g, "").toLowerCase(),
      });
      $("totpGenOut").classList.remove("hidden");
      $("totpGenQr").innerHTML = r.totp_qr_svg || "";
      $("totpGenEnv").textContent = r.env_line;
      toast("TOTP secret generated — scan QR and add line to your VPS .env files");
    } catch (e) { toast("TOTP error: " + e.message, true); }
  });
  $("btnCopyTotpEnv").onclick = () => {
    navigator.clipboard?.writeText($("totpGenEnv").textContent);
    toast("Env line copied");
  };
  $("btnInitDomain").onclick = () => withBusy($("btnInitDomain"), "Generating Vault...", async () => {
    try {
      const r = await api("/api/init-domain", "POST", {
        fqdn: $("newFqdn").value.replace(/\s+/g, "").toLowerCase(),
        policy: $("newPolicy").value,
        passphrase: $("newPass").value,
        witness_pks_csv: $("newWitnesses").value.trim(),
      });
      $("initTotpWrap").classList.toggle("hidden", !r.totp_qr_svg);
      $("initTotpQr").innerHTML = r.totp_qr_svg || "";
      $("initOut").classList.remove("hidden");
      $("initOut").textContent = [
        `Domain: ${r.fqdn} (${r.policy})`,
        "Vault saved to: " + r.vault_path,
        r.env_dir ? "Ready-to-edit .env files saved to: " + r.env_dir : "",
        "NOTE: Replace /home/USER with your VPS home directory and <your-vault-passphrase> in directory.env before uploading.",
        "", "DNS A records:", ...r.dns_a_hosts.map((h) => "  " + h + " -> <YOUR_VPS_IP>"),
        "", "DNS TXT (" + r.txt_name + "):", r.txt_value,
        "", "Split <= 255-byte version:", r.txt_split_255,
        "", "Admin Token: " + r.admin_token,
        "", "=== directory.env ===", r.directory_env_snippet,
        "=== dropbox.env ===", r.dropbox_env_snippet,
        "=== ohttp.env ===", r.ohttp_env_snippet,
        "=== witness.env ===", r.witness_env_snippet,
      ].filter(Boolean).join("\n");
      toast("Offline vault & service env snippets generated for " + r.fqdn);
    } catch (e) { toast("Setup error: " + e.message, true); }
  });

  loadOrgs();
})();
