export const SETUP_PORTAL_CSP =
  "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'";

export const SETUP_PORTAL_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>FSMP First-Install CDS-Relay Setup</title>
<style>
  :root { color-scheme: dark; --bg:#080d1a; --card:#11192e; --border:#233154; --accent:#38bdf8; --ok:#34d399; --warn:#fbbf24; --danger:#f87171; --text:#e2e8f0; --muted:#94a3b8; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
  header { padding:16px 24px; background:#0d1426; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; }
  .title { font-size:18px; font-weight:700; color:var(--accent); }
  .pill { font-size:11px; padding:4px 10px; border-radius:999px; border:1px solid var(--border); color:var(--muted); }
  .pill.warn { border-color:var(--warn); color:var(--warn); }
  .pill.ok { border-color:var(--ok); color:var(--ok); }
  main { max-width:860px; margin:24px auto; padding:0 16px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px; margin-bottom:16px; }
  h2 { margin:0 0 8px; font-size:15px; color:var(--accent); }
  .sub { font-size:13px; color:var(--muted); line-height:1.5; margin-bottom:12px; }
  .choices { display:grid; grid-template-columns:1fr 1fr; gap:14px; margin-top:12px; }
  @media (max-width:700px) { .choices { grid-template-columns:1fr; } }
  .choice { background:#0a1020; border:2px solid var(--border); border-radius:12px; padding:16px; cursor:pointer; text-align:left; color:var(--text); transition:border-color 0.15s; }
  .choice:hover, .choice.active { border-color:var(--accent); }
  .choice h3 { margin:0 0 6px; font-size:15px; }
  .choice p { margin:0; font-size:12px; color:var(--muted); line-height:1.45; }
  label { display:block; font-size:12px; color:var(--muted); margin:12px 0 4px; }
  input, select { width:100%; padding:10px 12px; border-radius:8px; border:1px solid var(--border); background:#070c19; color:var(--text); font-size:14px; }
  button { margin-top:12px; padding:11px 16px; border:0; border-radius:8px; background:var(--accent); color:#04101f; font-weight:700; font-size:13px; cursor:pointer; width:100%; }
  button.secondary { background:#1c2744; color:var(--text); border:1px solid var(--border); }
  button.ok-btn { background:var(--ok); color:#042416; }
  pre { background:#060a14; padding:12px; border-radius:8px; overflow:auto; font-size:12px; color:#93c5fd; white-space:pre-wrap; word-break:break-word; }
  code { background:#060a14; padding:2px 6px; border-radius:4px; color:#93c5fd; }
  #status { padding:10px 16px; border-radius:8px; margin-bottom:16px; font-size:13px; background:#0b1222; border:1px solid var(--border); color:var(--ok); }
  #status.err { color:var(--danger); border-color:rgba(248,113,113,0.5); }
  .tag-section { margin-top:14px; padding:12px; border:1px solid var(--border); border-radius:10px; background:#0a1020; }
  .tag-section-title { font-size:12px; font-weight:700; color:var(--text); margin-bottom:4px; }
  .tag-row { display:flex; gap:8px; align-items:center; margin-top:8px; flex-wrap:wrap; }
  .tag-row input { flex:1; min-width:140px; }
  .tag-row button { margin-top:0; width:auto; white-space:nowrap; }
  .proposal-grid { display:grid; grid-template-columns:repeat(auto-fill, minmax(180px, 1fr)); gap:8px; margin-top:10px; }
  .tag-chip { margin-top:0; padding:8px 10px; border-radius:8px; background:#121b33; border:1px solid var(--border); color:var(--text); font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; font-weight:600; cursor:pointer; width:100%; }
  .tag-chip:hover { border-color:var(--accent); }
  .tag-chip.selected { border-color:var(--ok); background:rgba(52,211,153,0.14); color:var(--ok); }
  .selected-banner { margin-top:12px; padding:10px 12px; border-radius:8px; border:1px solid rgba(52,211,153,0.5); background:rgba(52,211,153,0.1); font-size:12px; color:var(--ok); display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap; }
  .selected-banner button { margin-top:0; width:auto; padding:6px 10px; font-size:11px; }
  .vanity-progress { margin-top:10px; padding:10px 12px; border-radius:8px; border:1px solid var(--border); background:#070c19; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; color:#93c5fd; line-height:1.45; }
</style>
</head>
<body>
<header>
  <div>
    <div class="title">FSMP First-Install CDS-Relay Setup</div>
    <div class="sub" style="margin:2px 0 0">One-time configuration. Permanently disabled (HTTP 404) once completed.</div>
  </div>
  <span id="stateBadge" class="pill warn">SETUP REQUIRED</span>
</header>
<main>
  <div id="status">Enter the single-use setup token printed in your server startup logs (or stored in <code>data/setup_token</code>).</div>

  <section class="card" id="preflightCard">
    <h2>Server Environment Pre-Flight</h2>
    <div id="preflightWarn" style="display:none;padding:10px 12px;border-radius:8px;margin-bottom:10px;font-size:12px;background:rgba(245,158,11,0.14);border:1px solid rgba(245,158,11,0.5);color:var(--warn);line-height:1.45"></div>
    <pre id="preflightInfo" style="margin:0">Checking server environment...</pre>
  </section>

  <section class="card">
    <h2>Step 1 — Authorization Token</h2>
    <label for="setupToken">Single-Use Setup Token (64 hex chars)</label>
    <input id="setupToken" type="password" placeholder="Paste setup_token from server startup logs" autocomplete="off" />
  </section>

  <section class="card">
    <h2>Step 2 — Is this server dedicated to an organization?</h2>
    <div class="sub">
      Choose whether this server represents an official company, public institution, professional firm, or association with a real DNS domain — <strong>or</strong> serves as an open public community CDS-Relay node for private citizens.
    </div>
    <div class="choices">
      <button type="button" class="choice" id="btnPickNo">
        <h3>NO — Public Community CDS-Relay</h3>
        <p>Anyone can create private non-custodial addresses under your new sovereign domain <code>&lt;name&gt;-&lt;tag4&gt;.fsmp</code> (e.g. <code>postalibera-z3w5.fsmp</code>). Emails show the <strong>Personal / Public Node</strong> badge.</p>
      </button>
      <button type="button" class="choice" id="btnPickYes">
        <h3>YES — Organizational CDS-Relay</h3>
        <p>Serves CDS <strong>exclusively</strong> for your verified official DNS domain <code>&lt;fqdn&gt;.fsmp</code> (e.g. <code>casadelcuscinetto.it.fsmp</code>). Requires publishing a signed DNS <code>TXT</code> record. Emails show the green <strong>Verified Org</strong> badge.</p>
      </button>
    </div>
  </section>

  <section class="card" id="openPanel" style="display:none">
    <h2>Public Community Domain (&lt;base&gt;-&lt;tag4&gt;.fsmp)</h2>
    <div class="sub">
      Pick a creative fantasy name (<strong>4–24 characters</strong>, starting with a lowercase letter <code>a-z</code>, digits and single hyphens allowed). Brand names and institutional/civic words (bank, gov, police, ministry, municipality, post, tax, etc. across 35+ languages) are automatically blocked.
    </div>
    <label for="openBase">Domain Base Name</label>
    <input id="openBase" placeholder="e.g. postalibera, stellanova, lince" maxlength="24" />

    <div class="tag-section">
      <div class="tag-section-title">Option A — Readable Tag Proposals (Instant)</div>
      <div class="sub" style="margin-bottom:6px">Generate 8 pronounceable 4-letter tags backed by genuine 256-bit random Ed25519 keys. Click one to select it.</div>
      <button type="button" id="btnProposeTags" class="secondary" style="margin-top:4px">🎲 Shuffle Readable Proposals</button>
      <div id="proposalGrid" class="proposal-grid" style="display:none"></div>
    </div>

    <div class="tag-section">
      <div class="tag-section-title">Option B — Custom 4-Character Vanity Tag</div>
      <div class="sub" style="margin-bottom:4px">
        Allowed characters: <code>a-z</code> and digits <code>2-7</code> (RFC 4648 base32; <code>0, 1, 8, 9</code> are not allowed).
        Tags are <strong>not globally exclusive</strong>: e.g. <code>milano-city.fsmp</code> and <code>london-city.fsmp</code> can coexist with completely independent 256-bit keys.
      </div>
      <div class="tag-row">
        <input id="openVanityTag" placeholder="e.g. alfa, city, lina" maxlength="4" autocapitalize="off" spellcheck="false" />
        <button type="button" id="btnMineVanity" class="secondary">✨ Mine Custom Tag</button>
        <button type="button" id="btnCancelVanity" class="secondary" style="display:none;border-color:var(--danger);color:var(--danger)">Cancel</button>
      </div>
      <div id="vanityProgress" class="vanity-progress" style="display:none"></div>
    </div>

    <div id="selectedTagBanner" class="selected-banner" style="display:none">
      <span id="selectedTagText"></span>
      <button type="button" id="btnClearSelectedTag" class="secondary">Clear (use random)</button>
    </div>

    <button type="button" id="btnInitOpen">Create Public CDS Domain &amp; Lock Setup</button>
    <pre id="openOut" style="display:none;margin-top:12px"></pre>
    <button type="button" id="btnDownloadBackup" class="secondary" style="display:none">Download Emergency Domain Backup (.json)</button>
  </section>

  <section class="card" id="orgPanel" style="display:none">
    <h2>Organizational Domain (&lt;fqdn&gt;.fsmp) — Client-Side Key Generation</h2>
    <div class="sub">
      Your organizational root key (<code>K_domain</code>) is generated <strong>100% inside your browser RAM</strong> and never leaves your device. Only the public <code>DomainRootClaim</code> and signed DNS proof are sent to the server.
    </div>
    <label for="orgFqdn">Official DNS Domain (FQDN, without .fsmp)</label>
    <input id="orgFqdn" placeholder="e.g. casadelcuscinetto.it or company.org" />
    <label for="orgPolicy">Default Mailbox Policy</label>
    <select id="orgPolicy">
      <option value="model-a">Model A — Pure Zero-Knowledge (Default)</option>
      <option value="model-b">Model B — Transparent Legal Escrow (3-of-5)</option>
    </select>
    <label for="orgPass">Vault Passphrase (encrypts .fsmp-org — min 16 chars)</label>
    <input id="orgPass" type="password" minlength="16" placeholder="Strong passphrase (min 16 characters)" />
    <label for="orgPass2">Confirm Vault Passphrase</label>
    <input id="orgPass2" type="password" minlength="16" placeholder="Re-enter passphrase" />
    <button type="button" id="btnStageOrg">Generate Offline Vault &amp; Prepare DNS TXT Record</button>

    <div id="orgDnsBox" style="display:none;margin-top:14px">
      <div class="sub"><strong>Publish this DNS TXT record at your registrar:</strong></div>
      <pre id="orgDnsRecord"></pre>
      <button type="button" id="btnVerifyOrgDns" class="ok-btn">Verify DNS TXT Ownership &amp; Lock Setup</button>
      <button type="button" id="btnFinalizePending" class="secondary">Finalize Setup Now (Keep pending-dns until TXT propagates)</button>
    </div>
  </section>

  <section class="card" id="doneCard" style="display:none">
    <h2 style="color:var(--ok)">Setup Complete — /setup Permanently Disabled</h2>
    <pre id="doneSummary"></pre>
    <div class="sub" style="margin-top:12px">
      <strong>Post-Setup Operational Checklist:</strong>
      <ol style="margin:6px 0 0;padding-left:18px;line-height:1.6">
        <li>Move downloaded backup/vault files (<code>.cds-backup.json</code> or <code>.fsmp-org</code> + 5 <code>.fsmp-share</code>) <strong>off the server</strong> to offline storage.</li>
        <li>Persist process manager across reboots: run <code>pm2 save</code> (and one-time <code>pm2 startup</code>), or confirm Docker <code>restart: unless-stopped</code>.</li>
        <li>Verify health and lock: <code>curl -fsS &lt;origin&gt;/health</code> and confirm <code>GET &lt;origin&gt;/setup</code> returns <code>HTTP 404</code>.</li>
      </ol>
    </div>
    <a id="orgAdminLink" href="/org" style="display:none"><button type="button">Open Zero-Knowledge Organization Portal (/org)</button></a>
  </section>
</main>
<script src="/setup/fsmp-cert.js"></script>
<script>
(() => {
  let relayMeta = { domainPowBits: 16, claimPowBits: 14 };
  let openBackupData = null;
  let stagedOrgDomain = '';
  let selectedCandidateId = '';
  let selectedCandidateFqdn = '';
  let activeVanityJobId = '';
  let vanityPollTimer = null;

  const setStatus = (msg, isErr = false) => {
    const el = document.getElementById('status');
    el.textContent = msg;
    el.className = isErr ? 'err' : '';
  };

  const token = () => document.getElementById('setupToken').value.trim();

  function downloadJson(name, obj) {
    const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = name;
    a.click();
  }

  fetch('/api/v1/setup/status')
    .then((r) => r.json())
    .then((s) => {
      relayMeta = s;
      const peerText = Array.isArray(s.peers) && s.peers.length ? s.peers.join(', ') : '(none — standalone / LAN)';
      document.getElementById('preflightInfo').textContent =
        'Browser Origin:           ' + location.origin + '\\n' +
        'Configured FSMP_SELF_URL: ' + (s.selfUrl || '(not set)') + '\\n' +
        'Configured FSMP_PEERS:    ' + peerText + '\\n' +
        'FSMP_TRUST_PROXY:         ' + (s.trustProxy ? 'enabled (1)' : 'disabled (0)');
      const isLocal = location.hostname === '127.0.0.1' || location.hostname === 'localhost';
      if (!isLocal && s.selfUrl !== location.origin) {
        const warn = document.getElementById('preflightWarn');
        warn.style.display = 'block';
        warn.textContent =
          'Warning: FSMP_SELF_URL is "' + (s.selfUrl || '(empty)') + '" instead of "' + location.origin +
          '". Update FSMP_SELF_URL in deploy/ecosystem.config.cjs (or compose.yml) and run: pm2 restart fsmp-relay --update-env && pm2 save';
      }
      if (s.setupCompleted) {
        setStatus('Setup is already completed. This endpoint is permanently disabled.', true);
      }
    })
    .catch(() => {});

  document.getElementById('btnPickNo').onclick = () => {
    document.getElementById('btnPickNo').classList.add('active');
    document.getElementById('btnPickYes').classList.remove('active');
    document.getElementById('openPanel').style.display = 'block';
    document.getElementById('orgPanel').style.display = 'none';
  };

  document.getElementById('btnPickYes').onclick = () => {
    document.getElementById('btnPickYes').classList.add('active');
    document.getElementById('btnPickNo').classList.remove('active');
    document.getElementById('orgPanel').style.display = 'block';
    document.getElementById('openPanel').style.display = 'none';
  };

  function updateSelectedBanner() {
    const banner = document.getElementById('selectedTagBanner');
    const txt = document.getElementById('selectedTagText');
    if (selectedCandidateId && selectedCandidateFqdn) {
      banner.style.display = 'flex';
      txt.textContent = 'Selected domain: ' + selectedCandidateFqdn;
    } else {
      banner.style.display = 'none';
      txt.textContent = '';
    }
    const chips = document.querySelectorAll('#proposalGrid .tag-chip');
    chips.forEach((chip) => {
      chip.classList.toggle('selected', chip.dataset.candidateId === selectedCandidateId);
    });
  }

  function clearVanityPolling() {
    if (vanityPollTimer) {
      clearTimeout(vanityPollTimer);
      vanityPollTimer = null;
    }
  }

  async function cancelVanityJobOnServer() {
    clearVanityPolling();
    if (!activeVanityJobId) return;
    const jid = activeVanityJobId;
    activeVanityJobId = '';
    document.getElementById('btnCancelVanity').style.display = 'none';
    document.getElementById('btnMineVanity').disabled = false;
    try {
      await fetch('/api/v1/setup/mine-vanity-tag/' + encodeURIComponent(jid), {
        method: 'DELETE',
        headers: { 'X-FSMP-Setup-Token': token() },
      });
    } catch {}
  }

  document.getElementById('openBase').addEventListener('input', () => {
    selectedCandidateId = '';
    selectedCandidateFqdn = '';
    document.getElementById('proposalGrid').innerHTML = '';
    document.getElementById('proposalGrid').style.display = 'none';
    document.getElementById('vanityProgress').style.display = 'none';
    updateSelectedBanner();
    if (activeVanityJobId) {
      cancelVanityJobOnServer();
    }
  });

  document.getElementById('btnClearSelectedTag').onclick = () => {
    selectedCandidateId = '';
    selectedCandidateFqdn = '';
    updateSelectedBanner();
  };

  document.getElementById('btnProposeTags').onclick = async () => {
    try {
      const base = document.getElementById('openBase').value.trim().toLowerCase();
      if (!token()) throw new Error('Enter the setup token first');
      if (!base) throw new Error('Enter a sovereign domain base name first');
      setStatus('Generating 8 readable tag proposals...');
      const btn = document.getElementById('btnProposeTags');
      btn.disabled = true;
      try {
        const res = await fetch('/api/v1/setup/propose-open-tags', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-FSMP-Setup-Token': token() },
          body: JSON.stringify({ base }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
        const grid = document.getElementById('proposalGrid');
        grid.innerHTML = '';
        (data.proposals || []).forEach((p) => {
          const chip = document.createElement('button');
          chip.type = 'button';
          chip.className = 'tag-chip';
          chip.dataset.candidateId = p.candidateId;
          chip.textContent = p.fqdnFsmp;
          chip.onclick = () => {
            selectedCandidateId = p.candidateId;
            selectedCandidateFqdn = p.fqdnFsmp;
            updateSelectedBanner();
            setStatus('Selected ' + p.fqdnFsmp + '. Click "Create Public CDS Domain & Lock Setup" to activate.');
          };
          grid.appendChild(chip);
        });
        grid.style.display = data.proposals && data.proposals.length ? 'grid' : 'none';
        selectedCandidateId = '';
        selectedCandidateFqdn = '';
        updateSelectedBanner();
        setStatus('Generated ' + (data.proposals || []).length + ' readable proposals (scanned ' + data.attempts + ' keys). Click one to select.');
      } finally {
        btn.disabled = false;
      }
    } catch (e) {
      setStatus(e.message, true);
    }
  };

  async function pollVanityJob(jobId) {
    if (activeVanityJobId !== jobId) return;
    try {
      const res = await fetch('/api/v1/setup/mine-vanity-tag/' + encodeURIComponent(jobId), {
        headers: { 'X-FSMP-Setup-Token': token() },
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
      const box = document.getElementById('vanityProgress');
      box.style.display = 'block';
      const elapsedSec = (data.elapsedMs / 1000).toFixed(1);
      const eta = data.estimatedAvgSeconds ? ('~' + data.estimatedAvgSeconds + 's avg') : 'calculating...';
      if (data.status === 'running') {
        box.textContent =
          'Mining ' + data.base + '-' + data.targetTag4 + '.fsmp (' + data.workers + ' workers)\\n' +
          'Attempts: ' + Number(data.attempts).toLocaleString() +
          '  |  Speed: ' + Number(data.keysPerSec).toLocaleString() + ' keys/s' +
          '  |  Elapsed: ' + elapsedSec + 's  |  ETA: ' + eta;
        vanityPollTimer = setTimeout(() => pollVanityJob(jobId), 800);
        return;
      }
      activeVanityJobId = '';
      document.getElementById('btnCancelVanity').style.display = 'none';
      document.getElementById('btnMineVanity').disabled = false;
      if (data.status === 'found' && data.result) {
        selectedCandidateId = data.result.candidateId;
        selectedCandidateFqdn = data.result.fqdnFsmp;
        updateSelectedBanner();
        box.textContent =
          'FOUND ' + data.result.fqdnFsmp + ' in ' + elapsedSec + 's (' +
          Number(data.attempts).toLocaleString() + ' attempts). Auto-selected!';
        setStatus('Found custom vanity tag! ' + data.result.fqdnFsmp + ' is selected and ready to activate.');
      } else if (data.status === 'cancelled') {
        box.textContent = 'Mining cancelled.';
      } else {
        box.textContent = 'Mining stopped (' + data.status + '): ' + (data.error || 'No match found');
        setStatus(data.error || ('Mining stopped: ' + data.status), true);
      }
    } catch (e) {
      activeVanityJobId = '';
      document.getElementById('btnCancelVanity').style.display = 'none';
      document.getElementById('btnMineVanity').disabled = false;
      setStatus(e.message, true);
    }
  }

  document.getElementById('btnMineVanity').onclick = async () => {
    try {
      const base = document.getElementById('openBase').value.trim().toLowerCase();
      const tag4 = document.getElementById('openVanityTag').value.trim().toLowerCase();
      if (!token()) throw new Error('Enter the setup token first');
      if (!base) throw new Error('Enter a sovereign domain base name first');
      if (!/^[a-z2-7]{4}$/.test(tag4)) {
        throw new Error('Vanity tag must be exactly 4 characters using a-z and 2-7 (0, 1, 8, 9 are not allowed)');
      }
      await cancelVanityJobOnServer();
      const btnMine = document.getElementById('btnMineVanity');
      btnMine.disabled = true;
      setStatus('Starting background vanity miner for ' + base + '-' + tag4 + '.fsmp...');
      const res = await fetch('/api/v1/setup/mine-vanity-tag', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-FSMP-Setup-Token': token() },
        body: JSON.stringify({ base, tag4 }),
      });
      const data = await res.json();
      if (!res.ok) {
        btnMine.disabled = false;
        throw new Error(data.error || ('HTTP ' + res.status));
      }
      activeVanityJobId = data.jobId;
      document.getElementById('btnCancelVanity').style.display = 'inline-block';
      const box = document.getElementById('vanityProgress');
      box.style.display = 'block';
      box.textContent = 'Mining ' + data.fqdnFsmp + ' (' + data.workers + ' workers)...';
      vanityPollTimer = setTimeout(() => pollVanityJob(data.jobId), 800);
    } catch (e) {
      document.getElementById('btnMineVanity').disabled = false;
      setStatus(e.message, true);
    }
  };

  document.getElementById('btnCancelVanity').onclick = async () => {
    await cancelVanityJobOnServer();
    setStatus('Vanity tag mining cancelled.');
  };

  document.getElementById('btnInitOpen').onclick = async () => {
    try {
      const base = document.getElementById('openBase').value.trim().toLowerCase();
      if (!token()) throw new Error('Enter the setup token first');
      if (!base) throw new Error('Enter a sovereign domain base name');
      clearVanityPolling();
      activeVanityJobId = '';
      setStatus('Creating public CDS domain and locking setup...');
      const payload = { base };
      if (selectedCandidateId) payload.candidateId = selectedCandidateId;
      const res = await fetch('/api/v1/setup/init-open', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-FSMP-Setup-Token': token() },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
      openBackupData = data.emergencyBackup;
      document.getElementById('btnDownloadBackup').style.display = 'block';
      const out = document.getElementById('openOut');
      out.style.display = 'block';
      out.textContent = JSON.stringify({ domain: data.fqdnFsmp, mode: data.mode, domainPkHex: data.domainPkHex }, null, 2);
      document.getElementById('stateBadge').textContent = 'COMPLETE';
      document.getElementById('stateBadge').className = 'pill ok';
      document.getElementById('doneCard').style.display = 'block';
      document.getElementById('doneSummary').textContent = 'Public CDS-Relay active for ' + data.fqdnFsmp + '\\nDownload and store your emergency backup offline.';
      setStatus('Public CDS domain ' + data.fqdnFsmp + ' activated! /setup is now permanently disabled.');
    } catch (e) {
      setStatus(e.message, true);
    }
  };

  document.getElementById('btnDownloadBackup').onclick = () => {
    if (openBackupData) downloadJson(openBackupData.domain + '.cds-backup.json', openBackupData);
  };

  document.getElementById('btnStageOrg').onclick = async () => {
    try {
      if (!token()) throw new Error('Enter the setup token first');
      const fqdn = document.getElementById('orgFqdn').value.trim().toLowerCase().replace(/\\.fsmp$/, '');
      if (!fqdn.includes('.')) throw new Error('Enter an official DNS domain FQDN (e.g. casadelcuscinetto.it)');
      const pass = document.getElementById('orgPass').value;
      const pass2 = document.getElementById('orgPass2').value;
      if ([...pass].length < 16) throw new Error('Vault passphrase must be at least 16 characters');
      if (pass !== pass2) throw new Error('Vault passphrases do not match');

      setStatus('Generating K_domain vault and mining PoW in browser RAM...');
      await new Promise((r) => setTimeout(r, 25));

      const seedHex = FsmpCert.bytesToHex(FsmpCert.randomBytes(32));
      const pol = document.getElementById('orgPolicy').value;
      const mined = FsmpCert.mineOrgRootClaim(fqdn, seedHex, relayMeta.domainPowBits || 16, pol, {
        originRelayPkHex: relayMeta.relayKtPkHex || '',
        mode: 'org',
      });
      const vault = FsmpCert.buildOrgRootVaultPayload(
        mined.domain,
        location.origin,
        seedHex,
        mined.domainClaim,
        mined.domainClaim.defaultPolicyTag,
      );
      const encVault = FsmpCert.encryptSovereignCert('org-root', mined.domain, pass, vault);
      downloadJson(mined.domain + '.fsmp-org', encVault);

      const txt = FsmpCert.formatDomainDnsTxtRecord(mined.domain, seedHex, 'org');
      const res = await fetch('/api/v1/setup/stage-org', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-FSMP-Setup-Token': token() },
        body: JSON.stringify({ domainClaim: mined.domainClaim }),
      });
      const body = await res.json();
      if (!res.ok) throw new Error(body.error || ('HTTP ' + res.status));

      stagedOrgDomain = mined.domain;
      document.getElementById('orgDnsRecord').textContent =
        'Host / Name: ' + txt.host + '\\nType:        TXT\\nValue:       ' + txt.value + '\\n\\n(Optional reinforcement: https://' + mined.domain + '/.well-known/fsmp-domain.json)';
      document.getElementById('orgDnsBox').style.display = 'block';
      setStatus('Staged ' + mined.domain + '.fsmp (status=' + body.status + '). Publish the DNS TXT record below and click Verify.');
    } catch (e) {
      setStatus(e.message, true);
    }
  };

  async function finalizeOrg(allowPendingDns) {
    try {
      if (!stagedOrgDomain) throw new Error('Stage an organizational domain first');
      setStatus(allowPendingDns ? 'Locking setup in pending-dns mode...' : 'Checking DNS TXT record on _fsmp.' + stagedOrgDomain + '...');
      const res = await fetch('/api/v1/setup/verify-org-dns', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-FSMP-Setup-Token': token() },
        body: JSON.stringify({ domain: stagedOrgDomain, allowPendingDns }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
      document.getElementById('stateBadge').textContent = 'COMPLETE';
      document.getElementById('stateBadge').className = 'pill ok';
      document.getElementById('doneCard').style.display = 'block';
      document.getElementById('orgAdminLink').style.display = 'block';
      document.getElementById('doneSummary').textContent =
        'Organizational CDS-Relay configured exclusively for ' + data.domain + '.fsmp\\nStatus: ' + data.status + ' (' + data.anchorTier + ')\\nMethod: ' + (data.method || 'pending-dns');
      setStatus('Organizational setup complete! /setup is now permanently disabled.');
    } catch (e) {
      setStatus(e.message, true);
    }
  }

  document.getElementById('btnVerifyOrgDns').onclick = () => finalizeOrg(false);
  document.getElementById('btnFinalizePending').onclick = () => finalizeOrg(true);
})();
</script>
</body>
</html>
`;
