import fs from 'node:fs';

const ORG_PORTAL_CRYPTO_JS = fs.readFileSync(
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
  .pw-wrap { position:relative; display:flex; align-items:center; }
  .pw-wrap input { padding-right:42px; }
  .pw-eye { position:absolute; right:6px; top:50%; transform:translateY(-50%); width:30px; height:30px; margin:0; padding:0; display:flex; align-items:center; justify-content:center; background:transparent; border:1px solid transparent; border-radius:6px; color:var(--muted); cursor:pointer; }
  .pw-eye:hover { color:var(--accent); background:#11192e; }
  .pw-hint { font-size:12px; margin-top:6px; min-height:18px; color:var(--muted); }
  .pw-hint.ok { color:var(--ok); }
  .pw-hint.warn { color:var(--warn); }
  .pw-hint.err { color:var(--danger); }
  .share-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(150px, 1fr)); gap:8px; margin-top:8px; }
  .usb-slot { border:1px solid var(--border); border-radius:8px; padding:8px 10px; background:#070c19; margin-top:8px; }
  .usb-slot-status { font-size:11px; margin-top:4px; color:var(--muted); }
  .usb-slot-status.ok { color:var(--ok); }
  .usb-slot-status.err { color:var(--danger); }
  button { margin-top:10px; padding:10px 14px; border:0; border-radius:8px; background:var(--accent); color:#04101f; font-weight:700; font-size:13px; cursor:pointer; width:100%; }
  button.secondary { background:#1c2744; color:var(--text); border:1px solid var(--border); }
  button.done-btn { background:#10382d; color:var(--ok); border:1px solid var(--ok); }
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
  <section id="currentOrgCard" class="card" style="display:none">
    <h2>1. Current Organizational Domain (.fsmp)</h2>
    <div id="currentOrgSummary" class="sub">Loading configured domain...</div>
    <pre id="currentOrgDetails" style="margin-top:10px">Loading...</pre>
  </section>

  <section id="foundCard" class="card" style="display:none">
    <h2>1. Found New Organizational Domain (.fsmp)</h2>
    <div class="sub">Organizational domains (<code>mode=org</code>) <strong>must</strong> use an official DNS domain FQDN (<code>&lt;fqdn&gt;.fsmp</code>, e.g. <code>casadelcuscinetto.it.fsmp</code>) verified via a signed <code>_fsmp.&lt;fqdn&gt;</code> DNS <code>TXT</code> record (<code>/.well-known/fsmp-domain.json</code> is optional). Prepares your <code>3-of-5</code> Multi-USB Shamir Recovery Kit and downloads your encrypted <code>.fsmp-org</code> root vault.</div>
    <label>Official DNS Domain FQDN (without .fsmp, e.g. casadelcuscinetto.it or acme.example)</label>
    <input id="fOrg" placeholder="casadelcuscinetto.it or acme.example" />
    <label>Default Policy</label>
    <select id="fPolicy">
      <option value="model-a">Model A — Pure Zero-Knowledge (Default)</option>
      <option value="model-b">Model B — Transparent Legal Escrow</option>
    </select>
    <label>Master Passphrase (encrypts .fsmp-org — min 16 chars)</label>
    <div class="pw-wrap">
      <input id="fPass" type="password" minlength="16" placeholder="Strong passphrase (min 16 chars, e.g. 4 words)" />
      <button class="pw-eye" type="button" title="Show/Hide passphrase" data-pw-target="fPass" aria-label="Show passphrase"></button>
    </div>
    <label>Confirm Master Passphrase</label>
    <div class="pw-wrap">
      <input id="fPass2" type="password" minlength="16" placeholder="Re-enter Master Passphrase" />
      <button class="pw-eye" type="button" title="Show/Hide passphrase" data-pw-target="fPass2" aria-label="Show passphrase"></button>
    </div>
    <div id="fPassHint" class="pw-hint">Minimum 16 characters required for Post-Quantum offline backup safety.</div>
    <button id="btnFound" type="button">Mine PoW &amp; Found Organization</button>
    <pre id="foundOut" style="display:none;margin-top:10px"></pre>
  </section>

  <section id="unlockCard" class="card">
    <h2>2. Unlock .fsmp-org Vault</h2>
    <div class="sub">Load your <code>.fsmp-org</code> file and Master Passphrase into browser memory to export your 5-file Shamir USB recovery kit or manage organizational mailboxes.</div>
    <label>Load .fsmp-org File</label>
    <input id="uFile" type="file" accept=".fsmp-org,.json" />
    <label>Master Passphrase</label>
    <div class="pw-wrap">
      <input id="uPass" type="password" placeholder="Passphrase" />
      <button class="pw-eye" type="button" title="Show/Hide passphrase" data-pw-target="uPass" aria-label="Show passphrase"></button>
    </div>
    <button id="btnUnlock" type="button">Unlock .fsmp-org Session</button>
    <details style="margin-top:14px;border-top:1px solid var(--border);padding-top:12px">
      <summary style="cursor:pointer;color:var(--warn);font-size:13px;font-weight:700">Forgot Master Passphrase? Recover via 3-of-5 Multi-USB Kit</summary>
      <div class="sub" style="margin-top:8px">Load 3 separate <code>.fsmp-share</code> files from 3 USB drives (even one USB stick at a time — each file stays in browser RAM once loaded).</div>
      <div class="usb-slot">
        <label style="margin:0 0 4px">USB Drive / Share Slot #1</label>
        <input id="uShareSlot1" type="file" accept=".fsmp-share,.json" />
        <div id="uShareStatus1" class="usb-slot-status">No USB share loaded yet.</div>
      </div>
      <div class="usb-slot">
        <label style="margin:0 0 4px">USB Drive / Share Slot #2</label>
        <input id="uShareSlot2" type="file" accept=".fsmp-share,.json" />
        <div id="uShareStatus2" class="usb-slot-status">No USB share loaded yet.</div>
      </div>
      <div class="usb-slot">
        <label style="margin:0 0 4px">USB Drive / Share Slot #3</label>
        <input id="uShareSlot3" type="file" accept=".fsmp-share,.json" />
        <div id="uShareStatus3" class="usb-slot-status">No USB share loaded yet.</div>
      </div>
      <label>Domain Name (auto-filled from .fsmp-share)</label>
      <input id="rOrg" placeholder="casadelcuscinetto.it or acme.example" />
      <label>New Master Passphrase (min 16 chars)</label>
      <div class="pw-wrap">
        <input id="rPass" type="password" minlength="16" placeholder="New .fsmp-org passphrase (min 16 chars)" />
        <button class="pw-eye" type="button" title="Show/Hide passphrase" data-pw-target="rPass" aria-label="Show passphrase"></button>
      </div>
      <label>Confirm New Master Passphrase</label>
      <div class="pw-wrap">
        <input id="rPass2" type="password" minlength="16" placeholder="Re-enter new Master Passphrase" />
        <button class="pw-eye" type="button" title="Show/Hide passphrase" data-pw-target="rPass2" aria-label="Show passphrase"></button>
      </div>
      <div id="rPassHint" class="pw-hint">Enter and confirm your new 16+ char Master Passphrase.</div>
      <button id="btnRecover" class="secondary" type="button">Reconstruct Root Authority &amp; Export New .fsmp-org</button>
    </details>
  </section>

  <section id="usbKitCard" class="card full" style="display:none">
    <h2>3-of-5 Multi-USB Shamir Recovery Kit (<span id="kitOrgLabel">-</span>)</h2>
    <div class="sub"><strong>Recommended Organization Standard:</strong> Export all 5 independent <code>.fsmp-share</code> files onto 5 separate USB drives or trustees (e.g. Vault USB #1, Office USB #2, Partner/Legal USB #3-#5). Any <strong>3 of 5</strong> shares reconstruct full authority without needing any password.</div>
    <div id="shareButtonsGrid" class="share-grid"></div>
    <button id="btnDownloadAllShares" class="secondary" type="button">Download All 5 USB Share Files (Staggered)</button>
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
        <button id="btnCreateInvite" type="button">Issue &amp; Download .fsmp-invite</button>
      </div>
      <div style="border:1px solid var(--border);border-radius:10px;padding:12px">
        <strong style="color:var(--accent);font-size:13px">Mode B — Pre-Configured Role Mailbox (.fsmpid)</strong>
        <div class="sub" style="margin-top:4px">Ready-to-run encrypted certificate (ideal for <code>info@</code>, <code>support@</code>, or dedicated Desktop/Docker bridges).</div>
        <label>Department Certificate Passphrase (min 16 chars)</label>
        <div class="pw-wrap">
          <input id="pCertPass" type="password" minlength="16" placeholder="Strong passphrase for .fsmpid (min 16 chars)" />
          <button class="pw-eye" type="button" title="Show/Hide passphrase" data-pw-target="pCertPass" aria-label="Show passphrase"></button>
        </div>
        <label>Confirm Department Certificate Passphrase</label>
        <div class="pw-wrap">
          <input id="pCertPass2" type="password" minlength="16" placeholder="Re-enter Department Passphrase" />
          <button class="pw-eye" type="button" title="Show/Hide passphrase" data-pw-target="pCertPass2" aria-label="Show passphrase"></button>
        </div>
        <div id="pCertPassHint" class="pw-hint">Minimum 16 characters required.</div>
        <label>IMAP/SMTP Loopback Port Offset (optional: 0=1143/1025, 1=2143/2025, 2=3143/3025)</label>
        <input id="pPortOffset" type="number" value="2" min="0" max="50" />
        <button id="btnCreatePreconfigured" class="secondary" type="button">Issue &amp; Download .fsmpid + Docker Config</button>
      </div>
    </div>
    <div class="row" style="margin-top:10px">
      <div><button id="btnCheckLedger" class="secondary" type="button">Verify Handle Status on Ledger</button></div>
      <div><button id="btnVerifyDns" class="secondary" type="button">Verify DNS / .well-known Domain Anchor</button></div>
      <div><button id="btnRevokeMailbox" class="secondary" style="border-color:var(--danger);color:var(--danger)" type="button">Revoke / Rotate Mailbox on Ledger</button></div>
    </div>
    <pre id="provisionOut" style="margin-top:12px">Waiting for action...</pre>
  </section>
</main>

<script src="/org/portal.js"></script>
</body>
</html>`;

const ORG_PORTAL_UI_JS = `(function () {
let unlockedVault = null;
let relayPowBits = 14;
let domainPowBits = 16;
let relayKtPkHex = '';
const loadedRecoveryShares = [null, null, null];
let downloadedShareFlags = [false, false, false, false, false];

const EYE_OPEN_SVG = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
const EYE_OFF_SVG = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';

function togglePw(inputId, btn) {
  const inp = document.getElementById(inputId);
  if (!inp) return;
  const showing = inp.type === 'text';
  inp.type = showing ? 'password' : 'text';
  btn.innerHTML = showing ? EYE_OPEN_SVG : EYE_OFF_SVG;
  btn.setAttribute('aria-label', showing ? 'Show passphrase' : 'Hide passphrase');
}

function checkPwPair(id1, id2, hintId) {
  const p1 = document.getElementById(id1).value;
  const p2 = document.getElementById(id2).value;
  const hint = document.getElementById(hintId);
  const len1 = [...p1].length;
  if (len1 === 0 && p2.length === 0) {
    hint.className = 'pw-hint';
    hint.textContent = 'Minimum 16 characters required for Post-Quantum offline safety.';
    return false;
  }
  if (len1 < 16) {
    hint.className = 'pw-hint warn';
    hint.textContent = \`Length: \${len1}/16 chars minimum (add \${16 - len1} more).\`;
    return false;
  }
  if (p2.length === 0) {
    hint.className = 'pw-hint warn';
    hint.textContent = \`\${len1} chars OK — re-enter passphrase in confirmation field.\`;
    return false;
  }
  if (p1 !== p2) {
    hint.className = 'pw-hint err';
    hint.textContent = 'Passphrases do not match yet.';
    return false;
  }
  hint.className = 'pw-hint ok';
  hint.textContent = \`Passphrases match (\${len1} chars — ready).\`;
  return true;
}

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
    domainPowBits = h.domainPowBits ?? relayPowBits + 2;
    relayKtPkHex = String(h.relayKtPkHex || '').trim().toLowerCase();
    const currentCard = document.getElementById('currentOrgCard');
    const foundCard = document.getElementById('foundCard');
    const unlockCard = document.getElementById('unlockCard');
    const summaryEl = document.getElementById('currentOrgSummary');
    const detailsEl = document.getElementById('currentOrgDetails');
    if (h.cdsMode === 'org' && h.dedicatedOrgDomain) {
      if (foundCard) foundCard.style.display = 'none';
      if (currentCard) currentCard.style.display = 'block';
      const rOrgEl = document.getElementById('rOrg');
      if (rOrgEl && !rOrgEl.value) rOrgEl.value = h.dedicatedOrgDomain;
      if (summaryEl) {
        summaryEl.textContent = \`This relay is dedicated exclusively to \${h.dedicatedOrgDomain}.fsmp. Unlock your .fsmp-org vault on the right to manage mailboxes or export your 5-file Shamir USB recovery kit.\`;
      }
      try {
        const dRes = await fetch('/api/v1/cds/domain/' + encodeURIComponent(h.dedicatedOrgDomain));
        if (dRes.ok) {
          const d = await dRes.json();
          if (detailsEl) {
            detailsEl.textContent = [
              \`Domain:         \${d.domain}.fsmp\`,
              \`Status:         \${d.status || '-'}\`,
              \`Anchor Tier:    \${d.anchorTier || '-'}\`,
              \`Anchor Method:  \${d.anchorMethod || '-'}\`,
              \`Default Policy: \${d.domainClaim?.defaultPolicyTag || '-'}\`,
              \`Mailboxes:      \${h.claimCount ?? 0}\`,
              \`Domain PK:      \${d.domainClaim?.domainPkHex || '-'}\`,
            ].join('\\n');
          }
        } else if (detailsEl) {
          detailsEl.textContent = \`Domain: \${h.dedicatedOrgDomain}.fsmp\\nMailboxes: \${h.claimCount ?? 0}\`;
        }
      } catch {
        if (detailsEl) detailsEl.textContent = \`Domain: \${h.dedicatedOrgDomain}.fsmp\\nMailboxes: \${h.claimCount ?? 0}\`;
      }
    } else if (h.cdsMode === 'open') {
      if (foundCard) foundCard.style.display = 'none';
      if (unlockCard) unlockCard.style.display = 'none';
      if (currentCard) currentCard.style.display = 'block';
      if (summaryEl) {
        summaryEl.textContent = \`This server operates as a public open CDS-Relay for \${h.localCdsDomain || '-'}.fsmp. Organizational administration (/org) is disabled here.\`;
      }
      if (detailsEl) {
        detailsEl.textContent = \`Mode:   open\\nDomain: \${h.localCdsDomain || '-'}.fsmp\`;
      }
    } else {
      if (currentCard) currentCard.style.display = 'none';
      if (foundCard) foundCard.style.display = 'block';
    }
    setBanner(\`Relay online (\${location.origin}) • Claim PoW=\${relayPowBits} bits • Domain PoW=\${domainPowBits} bits • Capacity=\${h.blobCapacityMiB || 0} MiB\`);
  } catch (e) {
    setBanner('Relay unreachable: ' + e.message, true);
  }
}

async function foundOrg() {
  try {
    const rawDomainInput = document
      .getElementById('fOrg')
      .value.trim()
      .toLowerCase()
      .replace(/\.fsmp$/, '');
    if (!rawDomainInput || !rawDomainInput.includes('.')) {
      throw new Error('Enter an official DNS domain FQDN (e.g. casadelcuscinetto.it or acme.example)');
    }
    if (!relayKtPkHex) await initHealth();
    const pol = document.getElementById('fPolicy').value;
    const pass = document.getElementById('fPass').value;
    const pass2 = document.getElementById('fPass2').value;
    if ([...pass].length < 16) throw new Error('Master passphrase must be at least 16 characters');
    if (pass !== pass2) throw new Error('Master passphrases do not match — please verify both fields');

    setBanner(\`Mining \${domainPowBits}-bit PoW for \${rawDomainInput} (.fsmp) in browser...\`);
    await new Promise((r) => setTimeout(r, 30));

    const seedHex = FsmpCert.bytesToHex(FsmpCert.randomBytes(32));
    const mined = FsmpCert.mineOrgRootClaim(rawDomainInput, seedHex, domainPowBits, pol, {
      originRelayPkHex: '',
      mode: 'org',
    });

    const res = await fetch('/api/v1/cds/domain-claim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(mined.domainClaim),
    });
    const body = await res.json();
    if (!res.ok) throw new Error(body.error || ('HTTP ' + res.status));

    const dom = mined.domain;
    const vault = FsmpCert.buildOrgRootVaultPayload(
      dom,
      location.origin,
      seedHex,
      mined.domainClaim,
      mined.domainClaim.defaultPolicyTag,
    );
    const encVault = FsmpCert.encryptSovereignCert('org-root', dom, pass, vault);
    downloadJson(\`\${dom}.fsmp-org\`, encVault);

    unlockedVault = vault;
    downloadedShareFlags = [false, false, false, false, false];
    showUnlocked();
    const txtRec = FsmpCert.formatDomainDnsTxtRecord(dom, seedHex, 'org');
    const out = document.getElementById('foundOut');
    out.style.display = 'block';
    out.textContent = \`Staged \${dom}.fsmp (status=\${body.status})!\\ndomainPkHex: \${vault.domainPkHex}\\nDownloaded \${dom}.fsmp-org.\\n\\nPublish this DNS TXT record at your registrar:\\nHost:  \${txtRec.host}\\nType:  TXT\\nValue: \${txtRec.value}\\n\\nThen click "Verify DNS / .well-known" in panel 3 below. Also save all 5 USB .fsmp-share files!\`;
    setBanner(\`Domain \${dom}.fsmp staged! Publish the _fsmp.\${dom} DNS TXT record and save the 5 USB shares.\`);
  } catch (e) {
    setBanner('Found domain error: ' + e.message, true);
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
    vault.domain = vault.domain || vault.org;
    vault.org = vault.domain;
    unlockedVault = vault;
    downloadedShareFlags = [false, false, false, false, false];
    showUnlocked();
    setBanner(\`Unlocked \${vault.domain}.fsmp in browser RAM (private key never sent to server).\`);
  } catch (e) {
    setBanner('Unlock failed: ' + e.message, true);
  }
}

async function onRecoveryShareFile(slotIdx, inputEl) {
  const statusEl = document.getElementById(\`uShareStatus\${slotIdx + 1}\`);
  try {
    const file = inputEl.files && inputEl.files[0];
    if (!file) {
      loadedRecoveryShares[slotIdx] = null;
      statusEl.className = 'usb-slot-status';
      statusEl.textContent = 'No USB share loaded yet.';
      return;
    }
    const parsed = JSON.parse(await file.text());
    const info = FsmpCert.extractOrgShamirShare(parsed);
    loadedRecoveryShares[slotIdx] = info.share;
    if (info.org && !document.getElementById('rOrg').value.trim()) {
      document.getElementById('rOrg').value = info.org;
    }
    statusEl.className = 'usb-slot-status ok';
    statusEl.textContent = \`Loaded Share #\${info.share.index} of 5\${info.org ? ' (#' + info.org + ')' : ''} — safe to remove/swap USB.\`;
  } catch (e) {
    loadedRecoveryShares[slotIdx] = null;
    statusEl.className = 'usb-slot-status err';
    statusEl.textContent = 'Invalid share file: ' + e.message;
  }
}

async function recoverOrg() {
  try {
    const shares = loadedRecoveryShares.filter(Boolean);
    if (shares.length < 3) throw new Error('Load 3 separate .fsmp-share files into the 3 USB slots above');
    const uniqueIdx = new Set(shares.map((s) => s.index));
    if (uniqueIdx.size < 3) throw new Error('You must load 3 DIFFERENT share indices (duplicate USB file detected)');

    const org = FsmpCert.normalizeOrgLabel(document.getElementById('rOrg').value);
    const pass = document.getElementById('rPass').value;
    const pass2 = document.getElementById('rPass2').value;
    if ([...pass].length < 16) throw new Error('New Master passphrase must be at least 16 characters');
    if (pass !== pass2) throw new Error('New Master passphrases do not match');

    const seedHex = FsmpCert.recoverShamirSeedHex(shares);
    const res = await fetch('/api/v1/cds/domain/' + encodeURIComponent(org));
    if (!res.ok) throw new Error('Domain not found on CDS');
    const { domainClaim } = await res.json();
    const derived = FsmpCert.deriveDomainRootInfo(org, seedHex);
    if (derived.domainPkHex !== domainClaim.domainPkHex) {
      throw new Error('Recovered Shamir shares do not match CDS domainPkHex for ' + org + '.fsmp');
    }
    const vault = FsmpCert.buildOrgRootVaultPayload(
      org,
      location.origin,
      seedHex,
      domainClaim,
      domainClaim.defaultPolicyTag,
    );
    const encVault = FsmpCert.encryptSovereignCert('org-root', org, pass, vault);
    downloadJson(\`\${org}.fsmp-org\`, encVault);
    unlockedVault = vault;
    downloadedShareFlags = [false, false, false, false, false];
    showUnlocked();
    setBanner(\`Recovered \${org}.fsmp from 3 USB Shamir shares and exported new \${org}.fsmp-org!\`);
  } catch (e) {
    setBanner('Recovery failed: ' + e.message, true);
  }
}

function renderShareKitButtons() {
  if (!unlockedVault) return;
  document.getElementById('usbKitCard').style.display = 'block';
  document.getElementById('kitOrgLabel').textContent = '#' + unlockedVault.org;
  const grid = document.getElementById('shareButtonsGrid');
  grid.innerHTML = '';
  for (let i = 0; i < 5; i++) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = downloadedShareFlags[i] ? 'done-btn' : 'secondary';
    btn.textContent = downloadedShareFlags[i] ? \`Share #\${i + 1}/5 Downloaded\` : \`Download USB Share #\${i + 1} of 5\`;
    btn.addEventListener('click', () => downloadSingleShare(i));
    grid.appendChild(btn);
  }
}

function downloadSingleShare(zeroIdx) {
  if (!unlockedVault) return;
  const files = FsmpCert.buildOrgShamirShareFiles(unlockedVault.org, unlockedVault.relayUrl, unlockedVault.shamirShares);
  const f = files[zeroIdx];
  if (!f) return;
  downloadJson(f.fileName, f.content);
  downloadedShareFlags[zeroIdx] = true;
  renderShareKitButtons();
  setBanner(\`Downloaded \${f.fileName} — copy it onto USB drive #\${zeroIdx + 1}.\`);
}

function downloadAllShares() {
  if (!unlockedVault) return;
  for (let i = 0; i < 5; i++) {
    setTimeout(() => downloadSingleShare(i), i * 260);
  }
}

function showUnlocked() {
  const dom = unlockedVault.domain || unlockedVault.org;
  const pill = document.getElementById('sessionPill');
  pill.textContent = 'UNLOCKED: ' + dom + '.fsmp';
  pill.className = 'pill ok';
  renderShareKitButtons();
  document.getElementById('provisionCard').style.display = 'block';
  document.getElementById('activeOrgLabel').textContent = dom + '.fsmp';
  document.getElementById('activeOrgMeta').textContent =
    \`Domain PK: \${unlockedVault.domainPkHex || unlockedVault.orgRootPkHex} • Relay: \${unlockedVault.relayUrl}\`;
}

function createInvite() {
  try {
    if (!unlockedVault) throw new Error('Unlock .fsmp-org first');
    const dom = unlockedVault.domain || unlockedVault.org;
    const handle = String(document.getElementById('pHandle').value || '').trim().toLowerCase();
    const policyTag = document.getElementById('pPolicy').value;
    const inv = FsmpCert.issueCollaboratorInvite(unlockedVault, handle, { policyTag, validHours: 72 });
    const fileName = \`\${handle}_\${dom}.fsmp-invite\`;
    downloadJson(fileName, inv);
    document.getElementById('provisionOut').textContent =
      \`Issued 72h Two-Actor Invite for \${inv.address}\\n\` +
      \`Downloaded: \${fileName}\\n\\n\` +
      \`Collaborator activates it on Android / Desktop (FSMP Bridge -> Activate Corporate Invite)\\n\` +
      \`OR via Docker: FSMP_INVITE_FILE=/certs/\${fileName}\`;
    setBanner(\`Issued \${fileName} for \${inv.address}\`);
  } catch (e) {
    setBanner('Invite error: ' + e.message, true);
  }
}

function createPreconfigured() {
  try {
    if (!unlockedVault) throw new Error('Unlock .fsmp-org first');
    const dom = unlockedVault.domain || unlockedVault.org;
    const handle = String(document.getElementById('pHandle').value || '').trim().toLowerCase();
    const policyMode = document.getElementById('pPolicy').value;
    const claimEpoch = Number(document.getElementById('pEpoch').value) || 1;
    const pass = document.getElementById('pCertPass').value;
    const pass2 = document.getElementById('pCertPass2').value;
    if ([...pass].length < 16) throw new Error('Department passphrase must be at least 16 characters');
    if (pass !== pass2) throw new Error('Department passphrases do not match');

    const offset = Number(document.getElementById('pPortOffset').value) || 0;
    const imapPort = 1143 + offset * 1000;
    const smtpPort = 1025 + offset * 1000;
    const webPort = 7790 + offset;
    const localPass = 'fsmp-' + FsmpCert.bytesToHex(FsmpCert.randomBytes(6));

    const payload = FsmpCert.issuePreconfiguredMailbox(unlockedVault, handle, { claimEpoch, policyMode });
    const certEnv = FsmpCert.encryptSovereignCert('personal-or-mailbox', payload.address, pass, payload);
    const fileName = \`\${handle}_\${dom}.fsmpid\`;
    downloadJson(fileName, certEnv);

    const safeSvc = \`\${dom.replace(/[^a-z0-9]/g, '-')}-\${handle.replace(/[^a-z0-9]/g, '-')}\`;
    document.getElementById('provisionOut').textContent =
      \`Issued Pre-Configured Mailbox \${payload.address} (Bridge email: \${payload.bridgeEmail})\\n\` +
      \`Downloaded: \${fileName} (encrypted with your passphrase)\\n\\n\` +
      \`--- Thunderbird / K-9 Loopback Settings ---\\n\` +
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
    const dom = unlockedVault.domain || unlockedVault.org;
    const handle = String(document.getElementById('pHandle').value || '').trim().toLowerCase();
    const addr = \`\${handle}@\${dom}.fsmp\`;
    const res = await fetch('/api/v1/cds/resolve/' + encodeURIComponent(addr));
    const txt = await res.text();
    document.getElementById('provisionOut').textContent = \`GET /api/v1/cds/resolve/\${addr} -> \${res.status}\\n\${txt}\`;
  } catch (e) {
    setBanner('Lookup error: ' + e.message, true);
  }
}

async function verifyDomainDns() {
  try {
    if (!unlockedVault) throw new Error('Unlock .fsmp-org first');
    const dom = unlockedVault.domain || unlockedVault.org;
    const res = await fetch('/api/v1/cds/domain-verify-dns', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: dom }),
    });
    const txt = await res.text();
    document.getElementById('provisionOut').textContent = \`POST /api/v1/cds/domain-verify-dns -> \${res.status}\\n\${txt}\`;
    if (res.ok) setBanner(\`Verified DNS / .well-known domain anchor for \${dom}.fsmp!\`);
    else setBanner('DNS anchor check returned ' + res.status, true);
  } catch (e) {
    setBanner('DNS verify error: ' + e.message, true);
  }
}

async function revokeMailbox() {
  try {
    if (!unlockedVault) throw new Error('Unlock .fsmp-org first');
    const handle = String(document.getElementById('pHandle').value || '').trim().toLowerCase();
    const curEpoch = Math.max(1, Number(document.getElementById('pEpoch').value) || 1);
    const minValidEpoch = Math.max(2, curEpoch + 1);
    const rev = FsmpCert.signOrgMailboxRevocation(unlockedVault, handle, { minValidEpoch });
    const res = await fetch('/api/v1/cds/org-revoke', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rev),
    });
    const txt = await res.text();
    document.getElementById('provisionOut').textContent = \`POST /api/v1/cds/org-revoke -> \${res.status}\\n\${txt}\`;
    if (res.ok) {
      document.getElementById('pEpoch').value = String(minValidEpoch);
      setBanner(\`Revoked \${rev.address} below epoch \${minValidEpoch}.\`);
    } else {
      setBanner('Revocation failed: ' + txt, true);
    }
  } catch (e) {
    setBanner('Revocation error: ' + e.message, true);
  }
}

document.querySelectorAll('.pw-eye').forEach((btn) => {
  btn.innerHTML = EYE_OPEN_SVG;
  btn.addEventListener('click', () => togglePw(btn.dataset.pwTarget, btn));
});

[
  ['fPass', 'fPass2', 'fPassHint'],
  ['rPass', 'rPass2', 'rPassHint'],
  ['pCertPass', 'pCertPass2', 'pCertPassHint'],
].forEach(([id1, id2, hintId]) => {
  const handler = () => checkPwPair(id1, id2, hintId);
  document.getElementById(id1)?.addEventListener('input', handler);
  document.getElementById(id2)?.addEventListener('input', handler);
});

['uShareSlot1', 'uShareSlot2', 'uShareSlot3'].forEach((id, idx) => {
  const el = document.getElementById(id);
  el?.addEventListener('change', () => onRecoveryShareFile(idx, el));
});

[
  ['btnFound', foundOrg],
  ['btnUnlock', unlockVault],
  ['btnRecover', recoverOrg],
  ['btnDownloadAllShares', downloadAllShares],
  ['btnCreateInvite', createInvite],
  ['btnCreatePreconfigured', createPreconfigured],
  ['btnCheckLedger', checkLedgerStatus],
  ['btnVerifyDns', verifyDomainDns],
  ['btnRevokeMailbox', revokeMailbox],
].forEach(([id, fn]) => {
  document.getElementById(id)?.addEventListener('click', fn);
});

initHealth();
})();`;

export const ORG_PORTAL_BUNDLE_JS = `${ORG_PORTAL_CRYPTO_JS}\n;\n${ORG_PORTAL_UI_JS}`;
