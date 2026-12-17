import fs from 'node:fs';

export const ORG_PORTAL_BUNDLE_JS = fs.readFileSync(
  new URL('./org-portal-bundle.js', import.meta.url),
  'utf8',
);

export const ORG_PORTAL_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>FSMP Organization Admin Portal (Zero-Knowledge Browser Authority)</title>
<style>
  :root { color-scheme: dark; --bg:#080d1a; --card:#11192e; --border:#233154; --accent:#38bdf8; --ok:#34d399; --warn:#fbbf24; --danger:#f87171; --text:#e2e8f0; --muted:#94a3b8; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
  header { padding:16px 24px; background:#0d1426; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px; }
  .title { font-size:18px; font-weight:700; color:var(--accent); }
  .pill { font-size:11px; padding:4px 10px; border-radius:999px; border:1px solid var(--border); color:var(--muted); }
  .pill.ok { border-color:var(--ok); color:var(--ok); }
  #banner { padding:10px 24px; font-size:13px; background:#0b1222; border-bottom:1px solid var(--border); color:var(--ok); }
  main { max-width:1040px; margin:20px auto; padding:0 16px; display:grid; grid-template-columns:1fr 1fr; gap:16px; }
  @media (max-width:850px){ main { grid-template-columns:1fr; } }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:16px; margin-bottom:16px; }
  .full { grid-column:1 / -1; }
  h2 { margin:0 0 8px; font-size:14px; color:var(--accent); text-transform:uppercase; letter-spacing:0.05em; }
  .sub { font-size:12px; color:var(--muted); line-height:1.5; margin-bottom:8px; }
  label { display:block; font-size:12px; color:var(--muted); margin:10px 0 4px; }
  input, select, textarea { width:100%; padding:9px 10px; border-radius:8px; border:1px solid var(--border); background:#070c19; color:var(--text); font-size:14px; }
  button { margin-top:10px; padding:10px 14px; border:0; border-radius:8px; background:var(--accent); color:#04101f; font-weight:700; font-size:13px; cursor:pointer; width:100%; }
  button.secondary { background:#1c2744; color:var(--text); border:1px solid var(--border); }
  .row { display:flex; gap:10px; flex-wrap:wrap; }
  .row > div { flex:1; min-width:160px; }
  pre { background:#060a14; padding:10px; border-radius:8px; overflow:auto; font-size:11px; color:#93c5fd; white-space:pre-wrap; word-break:break-word; max-height:280px; }
  code { background:#060a14; padding:2px 6px; border-radius:5px; color:#93c5fd; font-size:12px; }
</style>
</head>
<body>
<header>
  <div>
    <div class="title">FSMP Zero-Knowledge Organization Portal</div>
    <div class="sub" style="margin:2px 0 0">100% Client-Side Cryptography in Your Browser — K_org_root never leaves your device.</div>
  </div>
  <div style="display:flex;gap:8px;flex-wrap:wrap">
    <span class="pill ok">BLAKE3 + Ed25519 + XChaCha20</span>
    <span id="sessionPill" class="pill">LOCKED</span>
  </div>
</header>
<div id="banner">Checking relay status...</div>

<main>
  <section class="card">
    <h2>1. Found New Organization (#org)</h2>
    <div class="sub">Claims your <code>#org</code> namespace on the PoW Merkle Ledger, generates an offline Shamir <code>3-of-5</code> backup, and downloads an encrypted <code>.fsmp-org</code> root vault.</div>
    <label>Organization Name (e.g. acme-corp)</label>
    <input id="fOrg" placeholder="acme-corp" />
    <label>Default Policy</label>
    <select id="fPolicy">
      <option value="model-a">Model A — Pure Zero-Knowledge (Default)</option>
      <option value="model-b">Model B — Transparent Legal Escrow</option>
    </select>
    <label>Master Passphrase (encrypts .fsmp-org — min 16 chars)</label>
    <input id="fPass" type="password" minlength="16" placeholder="Strong passphrase (min 16 chars, e.g. 4 words)" />
    <button id="btnFound" type="button" onclick="foundOrg()">Mine PoW &amp; Found Organization</button>
    <pre id="foundOut" style="display:none;margin-top:10px"></pre>
  </section>

  <section class="card">
    <h2>2. Unlock Existing .fsmp-org (or Recover Shamir)</h2>
    <div class="sub">Load your <code>.fsmp-org</code> file and passphrase into browser memory, or paste <code>3</code> of <code>5</code> Shamir recovery shares after device loss.</div>
    <label>Load .fsmp-org File</label>
    <input id="uFile" type="file" accept=".fsmp-org,.json" />
    <label>Master Passphrase</label>
    <input id="uPass" type="password" placeholder="Passphrase" />
    <button type="button" onclick="unlockVault()">Unlock .fsmp-org Session</button>
    <hr style="border:0;border-top:1px solid var(--border);margin:14px 0" />
    <label>House-Fire Recovery: Paste JSON array of 3 Shamir shares + Org Name</label>
    <div class="row">
      <div><input id="rOrg" placeholder="Organization (e.g. acme-corp)" /></div>
      <div><input id="rPass" type="password" minlength="16" placeholder="New .fsmp-org passphrase (min 16 chars)" /></div>
    </div>
    <textarea id="rShares" rows="3" placeholder='[ {"index":1, ...}, {"index":3, ...}, {"index":5, ...} ]'></textarea>
    <button class="secondary" type="button" onclick="recoverOrg()">Reconstruct Root Authority from 3 Shares</button>
  </section>

  <section id="provisionCard" class="card full" style="display:none">
    <h2>3. Create &amp; Issue Organizational Mailboxes (<span id="activeOrgLabel">-</span>)</h2>
    <div class="sub" id="activeOrgMeta">-</div>
    <div class="row">
      <div>
        <label>Mailbox Handle (e.g. alice.smith, info, support)</label>
        <input id="pHandle" placeholder="alice.smith" />
      </div>
      <div>
        <label>Mailbox Policy</label>
        <select id="pPolicy">
          <option value="model-a">model-a (Pure Zero-Knowledge)</option>
          <option value="model-b">model-b (Legal Audit Escrow)</option>
        </select>
      </div>
      <div>
        <label>Claim Epoch (keep 1; increment to rotate/revoke)</label>
        <input id="pEpoch" type="number" value="1" min="1" />
      </div>
    </div>
    <div class="row" style="margin-top:8px">
      <div style="border:1px solid var(--border);border-radius:10px;padding:12px">
        <strong style="color:var(--ok);font-size:13px">Mode A — Collaborator Invite (.fsmp-invite)</strong>
        <div class="sub" style="margin-top:4px">Two-actor Zero-Knowledge onboarding: collaborator generates their own private keys on their device. Expires in 72h.</div>
        <button type="button" onclick="createInvite()">Issue &amp; Download .fsmp-invite</button>
      </div>
      <div style="border:1px solid var(--border);border-radius:10px;padding:12px">
        <strong style="color:var(--accent);font-size:13px">Mode B — Pre-Configured Role Mailbox (.fsmpid)</strong>
        <div class="sub" style="margin-top:4px">Ready-to-run encrypted certificate (ideal for <code>info@</code>, <code>support@</code>, or dedicated Desktop/Docker bridges).</div>
        <label>Department Certificate Passphrase (min 16 chars)</label>
        <input id="pCertPass" type="password" minlength="16" placeholder="Strong passphrase for .fsmpid (min 16 chars)" />
        <label>IMAP/SMTP Loopback Port Offset (optional: 0=1143/1025, 1=2143/2025, 2=3143/3025)</label>
        <input id="pPortOffset" type="number" value="2" min="0" max="50" />
        <button class="secondary" type="button" onclick="createPreconfigured()">Issue &amp; Download .fsmpid + Docker Config</button>
      </div>
    </div>
    <div class="row" style="margin-top:10px">
      <div><button class="secondary" type="button" onclick="checkLedgerStatus()">Verify Handle Status on Ledger</button></div>
    </div>
    <pre id="provisionOut" style="margin-top:12px">Waiting for action...</pre>
  </section>
</main>

<script src="/org/portal.js"></script>
<script>
let unlockedVault = null;
let relayPowBits = 14;

function setBanner(msg, err = false) {
  const b = document.getElementById('banner');
  b.textContent = msg;
  b.style.color = err ? '#f87171' : '#34d399';
}

function downloadJson(fileName, obj) {
  const blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = fileName;
  a.click();
}

async function initHealth() {
  try {
    const h = await (await fetch('/health')).json();
    relayPowBits = h.claimPowBits ?? 14;
    setBanner(\`Relay online (\${location.origin}) • Claim PoW=\${relayPowBits} bits • Org PoW=\${relayPowBits + 2} bits • Capacity=\${h.blobCapacityMiB || 0} MiB\`);
  } catch (e) {
    setBanner('Relay unreachable: ' + e.message, true);
  }
}

async function foundOrg() {
  try {
    const org = FsmpCert.normalizeOrgLabel(document.getElementById('fOrg').value);
    const pol = document.getElementById('fPolicy').value;
    const pass = document.getElementById('fPass').value;
    if ([...pass].length < 16) throw new Error('Master passphrase must be at least 16 characters');

    setBanner(\`Mining \${relayPowBits + 2}-bit PoW for #\${org} in browser...\`);
    await new Promise((r) => setTimeout(r, 30));

    const seedHex = FsmpCert.bytesToHex(FsmpCert.randomBytes(32));
    const mined = FsmpCert.mineOrgRootClaim(org, seedHex, relayPowBits + 2, pol);

    const res = await fetch('/api/v1/ledger/org-claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(mined.orgClaim),
    });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || ('HTTP ' + res.status));

    const vault = FsmpCert.buildOrgRootVaultPayload(org, location.origin, seedHex, mined.orgClaim, pol);
    const encVault = FsmpCert.encryptSovereignCert('org-root', org, pass, vault);
    downloadJson(\`\${org}.fsmp-org\`, encVault);
    downloadJson(\`\${org}.shamir-shares.json\`, vault.shamirShares);

    unlockedVault = vault;
    showUnlocked();
    const out = document.getElementById('foundOut');
    out.style.display = 'block';
    out.textContent = \`Founded #\${org}!\\norgRootPkHex: \${vault.orgRootPkHex}\\nDownloaded \${org}.fsmp-org AND \${org}.shamir-shares.json (store safely offline!).\`;
    setBanner(\`Organization #\${org} founded & anchored on PoW Ledger!\`);
  } catch (e) {
    setBanner('Found org error: ' + e.message, true);
  }
}

async function unlockVault() {
  try {
    const file = document.getElementById('uFile').files[0];
    if (!file) throw new Error('Select a .fsmp-org file');
    const pass = document.getElementById('uPass').value;
    const env = JSON.parse(await file.text());
    const vault = FsmpCert.decryptSovereignCert(env, pass);
    if (!vault.orgRootSeedHex) throw new Error('Not a valid .fsmp-org root vault');
    unlockedVault = vault;
    showUnlocked();
    setBanner(\`Unlocked #\${vault.org} in browser RAM (private key never sent to server).\`);
  } catch (e) {
    setBanner('Unlock failed: ' + e.message, true);
  }
}

async function recoverOrg() {
  try {
    const org = FsmpCert.normalizeOrgLabel(document.getElementById('rOrg').value);
    const pass = document.getElementById('rPass').value;
    if ([...pass].length < 16) throw new Error('New passphrase must be at least 16 characters');
    const shares = JSON.parse(document.getElementById('rShares').value);
    const seedHex = FsmpCert.recoverShamirSeedHex(shares);
    const res = await fetch('/api/v1/ledger/org/' + encodeURIComponent(org));
    if (!res.ok) throw new Error('Organization not found on ledger');
    const { orgClaim } = await res.json();
    const mined = FsmpCert.mineOrgRootClaim(org, seedHex, relayPowBits + 2, orgClaim.defaultPolicyTag || 'model-a');
    if (mined.orgRootPkHex !== orgClaim.orgRootPkHex) {
      throw new Error('Recovered Shamir shares do not match ledger orgRootPkHex for #' + org);
    }
    const vault = FsmpCert.buildOrgRootVaultPayload(org, location.origin, seedHex, orgClaim, orgClaim.defaultPolicyTag);
    const encVault = FsmpCert.encryptSovereignCert('org-root', org, pass, vault);
    downloadJson(\`\${org}.fsmp-org\`, encVault);
    unlockedVault = vault;
    showUnlocked();
    setBanner(\`Recovered #\${org} from 3 Shamir shares and exported new \${org}.fsmp-org!\`);
  } catch (e) {
    setBanner('Recovery failed: ' + e.message, true);
  }
}

function showUnlocked() {
  const pill = document.getElementById('sessionPill');
  pill.textContent = 'UNLOCKED: #' + unlockedVault.org;
  pill.className = 'pill ok';
  document.getElementById('provisionCard').style.display = 'block';
  document.getElementById('activeOrgLabel').textContent = '#' + unlockedVault.org;
  document.getElementById('activeOrgMeta').textContent =
    \`Root PK: \${unlockedVault.orgRootPkHex} • Relay: \${unlockedVault.relayUrl}\`;
}

function createInvite() {
  try {
    if (!unlockedVault) throw new Error('Unlock .fsmp-org first');
    const handle = FsmpCert.normalizeOrgLabel(document.getElementById('pHandle').value);
    const policyTag = document.getElementById('pPolicy').value;
    const inv = FsmpCert.issueCollaboratorInvite(unlockedVault, handle, { policyTag, validHours: 72 });
    const fileName = \`\${handle}_\${unlockedVault.org}.fsmp-invite\`;
    downloadJson(fileName, inv);
    document.getElementById('provisionOut').textContent =
      \`Issued 72h Two-Actor Invite for \${inv.address}\\n\` +
      \`Downloaded: \${fileName}\\n\\n\` +
      \`Collaborator activates it on Android (FSMP Bridge -> Activate Corporate Invite)\\n\` +
      \`OR via Docker: FSMP_INVITE_FILE=/certs/\${fileName}\`;
    setBanner(\`Issued \${fileName} for \${inv.address}\`);
  } catch (e) {
    setBanner('Invite error: ' + e.message, true);
  }
}

function createPreconfigured() {
  try {
    if (!unlockedVault) throw new Error('Unlock .fsmp-org first');
    const handle = FsmpCert.normalizeOrgLabel(document.getElementById('pHandle').value);
    const policyMode = document.getElementById('pPolicy').value;
    const claimEpoch = Number(document.getElementById('pEpoch').value) || 1;
    const pass = document.getElementById('pCertPass').value;
    if ([...pass].length < 16) throw new Error('Department passphrase must be at least 16 characters');

    const offset = Number(document.getElementById('pPortOffset').value) || 0;
    const imapPort = 1143 + offset * 1000;
    const smtpPort = 1025 + offset * 1000;
    const webPort = 7790 + offset;
    const localPass = 'fsmp-' + FsmpCert.bytesToHex(FsmpCert.randomBytes(6));

    const payload = FsmpCert.issuePreconfiguredMailbox(unlockedVault, handle, { claimEpoch, policyMode });
    const certEnv = FsmpCert.encryptSovereignCert('personal-or-mailbox', payload.address, pass, payload);
    const fileName = \`\${handle}_\${unlockedVault.org}.fsmpid\`;
    downloadJson(fileName, certEnv);

    const safeSvc = \`\${unlockedVault.org}-\${handle.replace(/[^a-z0-9]/g, '-')}\`;
    document.getElementById('provisionOut').textContent =
      \`Issued Pre-Configured Mailbox \${payload.address} (Bridge email: \${payload.bridgeEmail})\\n\` +
      \`Downloaded: \${fileName} (encrypted with your passphrase)\\n\\n\` +
      \`--- Thunderbird / Gmail Loopback Settings ---\\n\` +
      \`Email / Username: \${payload.bridgeEmail}\\n\` +
      \`IMAP: 127.0.0.1:\${imapPort} (Security: None) | SMTP: 127.0.0.1:\${smtpPort} (Security: None)\\n\` +
      \`Password: \${localPass}\\n\\n\` +
      \`--- Optional Docker Compose Service ---\\n\` +
      \`  \${safeSvc}:\\n\` +
      \`    image: newemail-bob-acme:latest\\n\` +
      \`    environment:\\n\` +
      \`      FSMP_CERT_FILE: "/certs/\${fileName}"\\n\` +
      \`      FSMP_CERT_PASSPHRASE: "<your passphrase>"\\n\` +
      \`      FSMP_LOCAL_PASSWORD: "\${localPass}"\\n\` +
      \`    ports:\\n\` +
      \`      - "127.0.0.1:\${webPort}:7780"\\n\` +
      \`      - "127.0.0.1:\${imapPort}:1143"\\n\` +
      \`      - "127.0.0.1:\${smtpPort}:1025"\\n\` +
      \`    volumes:\\n\` +
      \`      - ./certs:/certs:ro\\n\`;
    setBanner(\`Issued \${fileName} for \${payload.address}!\`);
  } catch (e) {
    setBanner('Issue error: ' + e.message, true);
  }
}

async function checkLedgerStatus() {
  try {
    if (!unlockedVault) throw new Error('Unlock .fsmp-org first');
    const handle = FsmpCert.normalizeOrgLabel(document.getElementById('pHandle').value);
    const addr = \`o:\${handle}@\${unlockedVault.org}\`;
    const res = await fetch('/api/v1/ledger/resolve/' + encodeURIComponent(addr));
    const txt = await res.text();
    document.getElementById('provisionOut').textContent = \`GET /api/v1/ledger/resolve/\${addr} -> \${res.status}\\n\${txt}\`;
  } catch (e) {
    setBanner('Lookup error: ' + e.message, true);
  }
}

initHealth();
</script>
</body>
</html>`;
