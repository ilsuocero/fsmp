// FSMP Domain Admin 0.10.0 — isolated org_only loopback UI.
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
    toast._t = setTimeout(() => { el.className = "banner"; el.textContent = "Ready."; }, isErr ? 14000 : 6000);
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

  function totp() {
    return ($("totpCode").value || "").replace(/\s+/g, "");
  }

  function updateTotpNotice() {
    const fqdn = $("orgSelect").value;
    const o = orgs.find((x) => x.fqdn === fqdn);
    if (!o) { $("totpNotice").textContent = ""; return; }
    $("totpNotice").textContent = o.totp_required
      ? "2FA TOTP is REQUIRED by this server. Enter the 6-digit code from your authenticator app (each code is single-use)."
      : "2FA TOTP is not yet enabled on this server. Generate a secret in Section 3 to enforce it.";
    $("totpFqdn").value = o.fqdn;
  }

  async function loadOrgs() {
    try {
      const data = await api("/api/orgs");
      orgs = data.orgs || [];
      const sel = $("orgSelect");
      sel.innerHTML = "";
      if (!orgs.length) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "(no organization connected yet)";
        sel.appendChild(opt);
        $("usersList").innerHTML = `<p class="muted">Connect an org_only domain above.</p>`;
        $("invitesList").innerHTML = "";
        updateTotpNotice();
        return;
      }
      orgs.forEach((o) => {
        const opt = document.createElement("option");
        opt.value = o.fqdn;
        opt.textContent = `${o.fqdn}${o.totp_required ? " [2FA]" : " [no 2FA]"}`;
        sel.appendChild(opt);
      });
      updateTotpNotice();
    } catch (e) { toast("Load error: " + e.message, true); }
  }

  async function loadUsers() {
    const fqdn = $("orgSelect").value;
    if (!fqdn) return;
    try {
      const data = await api("/api/invites/list", "POST", { fqdn, totp_code: totp() });
      $("usersList").innerHTML = data.users.length
        ? data.users.map((u) => `<div class="kv-row">
            <div><code>${esc(u.address)}</code> <span class="muted">(${u.active_devices} device)</span></div>
            ${u.revoked ? `<span class="pill bad">Revoked</span>` : `<button class="btn btn-danger btn-sm" data-rev="${esc(u.address)}" type="button">Revoke</button>`}
          </div>`).join("")
        : `<p class="muted">No members registered on ${esc(fqdn)}.</p>`;
      $("usersList").querySelectorAll("[data-rev]").forEach((b) => {
        b.onclick = async () => {
          try {
            await api("/api/users/revoke", "POST", { fqdn, address: b.dataset.rev, totp_code: totp() });
            toast("Member revoked: " + b.dataset.rev);
            loadUsers();
          } catch (e) { toast("Revoke failed: " + e.message, true); }
        };
      });
      $("invitesList").innerHTML = data.invites.length
        ? data.invites.map((i) => `<div class="kv-row"><code>${esc(i.address)}</code><span class="muted">${i.used_at_s ? "Used" : "Active until " + new Date(i.expires_at_s * 1000).toLocaleString()}</span></div>`).join("")
        : `<p class="muted">No invites issued yet.</p>`;
      toast("Loaded users & invites for " + fqdn);
    } catch (e) { toast("Admin error: " + e.message, true); }
  }

  $("btnConnect").onclick = async () => {
    try {
      const r = await api("/api/orgs/connect", "POST", {
        fqdn: $("connFqdn").value.replace(/\s+/g, "").toLowerCase(),
        admin_token: $("connTok").value.trim(),
      });
      $("connTok").value = "";
      toast(`Connected ${r.fqdn}${r.totp_required ? " (TOTP 2FA required)" : " (consider enabling TOTP 2FA below)"}`);
      loadOrgs();
    } catch (e) { toast("Connect rejected: " + e.message, true); }
  };
  $("orgSelect").onchange = updateTotpNotice;
  $("btnRefresh").onclick = loadUsers;
  $("btnHealth").onclick = async () => {
    try {
      const h = await api("/api/health", "POST", { fqdn: $("orgSelect").value });
      $("healthOut").classList.remove("hidden");
      $("healthOut").textContent = JSON.stringify(h, null, 2);
    } catch (e) { toast("Health error: " + e.message, true); }
  };
  $("btnRemoveOrg").onclick = async () => {
    const fqdn = $("orgSelect").value;
    if (!fqdn) return;
    await api("/api/orgs/remove", "POST", { fqdn }).catch(() => {});
    toast("Disconnected " + fqdn);
    loadOrgs();
  };
  $("btnCreateInvite").onclick = async () => {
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
    } catch (e) { toast("Invite error: " + e.message, true); }
  };
  $("btnCopyInvite").onclick = () => {
    navigator.clipboard?.writeText($("inviteUri").value);
    toast("Invite URI copied");
  };
  $("btnGenTotp").onclick = async () => {
    try {
      const r = await api("/api/totp/generate", "POST", {
        fqdn: $("totpFqdn").value.replace(/\s+/g, "").toLowerCase(),
      });
      $("totpGenOut").classList.remove("hidden");
      $("totpGenQr").innerHTML = r.totp_qr_svg || "";
      $("totpGenEnv").textContent = r.env_line;
      toast("TOTP secret generated — scan QR and add line to directory.env");
    } catch (e) { toast("TOTP error: " + e.message, true); }
  };
  $("btnCopyTotpEnv").onclick = () => {
    navigator.clipboard?.writeText($("totpGenEnv").textContent);
    toast("Env line copied");
  };
  $("btnInitDomain").onclick = async () => {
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
        "Vault saved to: " + r.vault_path,
        r.witness_env_path ? "Witness env: " + r.witness_env_path : "",
        "", "DNS A records:", ...r.dns_a_hosts.map((h) => "  " + h + " -> <YOUR_VPS_IP>"),
        "", "DNS TXT (" + r.txt_name + "):", r.txt_value,
        "", "Split <= 255-byte version:", r.txt_split_255,
        "", "Admin Token: " + r.admin_token,
        "", "directory.env snippet:", r.directory_env_snippet,
      ].filter(Boolean).join("\n");
      toast("Offline vault generated!");
    } catch (e) { toast("Setup error: " + e.message, true); }
  };

  loadOrgs();
})();
