// FSMP Mail 0.10.0 — Desktop-only Org Admin Console handlers.
(function () {
  const App = window.FsmpApp;
  if (!App) return;

  const $ = (id) => document.getElementById(id);
  const { api, toast, copyText, esc } = App;

  async function loadAdminOrgs() {
    try {
      const data = await api("/api/admin/orgs");
      const sel = $("admOrgSelect");
      if (!sel) return;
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
    } catch (e) { toast("Admin error: " + e.message, true); }
  }

  async function loadAdminUsers() {
    const fqdn = $("admOrgSelect")?.value;
    if (!fqdn) return;
    try {
      const data = await api("/api/admin/invites/list", "POST", { fqdn });
      $("admUsersList").innerHTML = data.users.length
        ? data.users.map((u) => `<div class="kv-row">
            <div><code>${esc(u.address)}</code> <span class="muted">(${u.active_devices} device)</span></div>
            ${u.revoked ? `<span class="trust-pill trust-bad">Revoked</span>` : `<button class="btn btn-danger btn-sm" data-rev="${esc(u.address)}" type="button">Revoke</button>`}
          </div>`).join("")
        : `<p class="muted">No users registered on ${esc(fqdn)}.</p>`;
      $("admUsersList").querySelectorAll("[data-rev]").forEach((b) => {
        b.onclick = async () => {
          await api("/api/admin/users/revoke", "POST", { fqdn, address: b.dataset.rev });
          toast("User revoked (attestation blocked)");
          loadAdminUsers();
        };
      });
      $("admInvitesList").innerHTML = data.invites.length
        ? data.invites.map((i) => `<div class="kv-row"><code>${esc(i.address)}</code><span class="muted">${i.used_at_s ? "Used" : "Active until " + new Date(i.expires_at_s * 1000).toLocaleString()}</span></div>`).join("")
        : `<p class="muted">No invites issued yet.</p>`;
    } catch (e) { toast("Admin error: " + e.message, true); }
  }

  if ($("btnConnectOrg")) {
    $("btnConnectOrg").onclick = async () => {
      try {
        await api("/api/admin/orgs/connect", "POST", {
          fqdn: $("admConnFqdn").value.replace(/\s+/g, "").toLowerCase(),
          admin_token: $("admConnTok").value.trim(),
        });
        $("admConnTok").value = "";
        toast("Domain connected");
        loadAdminOrgs();
      } catch (e) { toast("Error: " + e.message, true); }
    };
  }
  if ($("admOrgSelect")) $("admOrgSelect").onchange = loadAdminUsers;
  if ($("btnAdmList")) $("btnAdmList").onclick = loadAdminUsers;
  if ($("btnAdmHealth")) {
    $("btnAdmHealth").onclick = async () => {
      try {
        const h = await api("/api/admin/health", "POST", { fqdn: $("admOrgSelect").value });
        $("admHealthOut").classList.remove("hidden");
        $("admHealthOut").textContent = JSON.stringify(h, null, 2);
      } catch (e) { toast("Health check error: " + e.message, true); }
    };
  }
  if ($("btnCreateInvite")) {
    $("btnCreateInvite").onclick = async () => {
      try {
        const r = await api("/api/admin/invites/create", "POST", {
          fqdn: $("admOrgSelect").value,
          address: $("admInvAddr").value.replace(/\s+/g, "").toLowerCase(),
          ttl_hours: Number($("admInvTtl").value || 24),
        });
        $("admInviteOut").classList.remove("hidden");
        $("admInviteQr").innerHTML = r.qr_svg || "";
        $("admInviteUri").value = r.invite_uri;
        toast("One-time invite created for " + r.address);
        loadAdminUsers();
      } catch (e) { toast("Invite error: " + e.message, true); }
    };
  }
  if ($("btnCopyInvite")) $("btnCopyInvite").onclick = () => copyText("Invite URI", $("admInviteUri").value);
  if ($("btnInitDomain")) {
    $("btnInitDomain").onclick = async () => {
      try {
        const r = await api("/api/admin/init-domain", "POST", {
          fqdn: $("admNewFqdn").value.replace(/\s+/g, "").toLowerCase(),
          policy: $("admNewPolicy").value,
          passphrase: $("admNewPass").value,
          witness_pks_csv: $("admNewWitnesses").value.trim(),
        });
        $("admInitOut").classList.remove("hidden");
        $("admInitOut").textContent = [
          "Vault saved to: " + r.vault_path,
          r.witness_env_path ? "Witness env: " + r.witness_env_path : "",
          "", "DNS A records to create:", ...r.dns_a_hosts.map((h) => "  " + h + " -> <YOUR_VPS_IP>"),
          "", "DNS TXT record (" + r.txt_name + "):", r.txt_value,
          "", "Split <= 255-byte version:", r.txt_split_255,
          "", "Admin Token: " + r.admin_token,
          "", "directory.env snippet:", r.directory_env_snippet,
        ].filter(Boolean).join("\n");
        toast("Offline vault generated!");
      } catch (e) { toast("Domain setup error: " + e.message, true); }
    };
  }

  window.FsmpAdmin = { loadAdminOrgs };
})();
