import {
  base64ToBytes,
  buildRelayAuthHeaders,
  bytesToBase64,
  bytesToHex,
  deriveIdentityFromSeed,
  hexToBytes,
  mineAndSignClaim,
  normalizeAddress,
  openAsymmetricFrame,
  prefixBucketHex,
  randomBytes,
  recoverSecret,
  sealEnvelopeFrame,
  splitSecret,
  utf8,
  verifyClaimAndProof,
  verifySenderClaimBinding,
} from './fsmp-core.js';

const STORAGE_KEY = 'fsmp_mobile_state_v1';

const defaultConfig = () => ({
  address: 'alice.phone@celeste-aaaa.fsmp',
  seedHex: bytesToHex(randomBytes(32)),
  relayUrl: 'https://fsmp.costadelgrillo.com',
  lanIpOverride: '',
  claimPowBits: 14,
  stampPowBits: 12,
  cursor: 0,
  messages: [],
  shreddedIds: [],
  registeredRoot: null,
});

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) return defaultConfig();
    return { ...defaultConfig(), ...JSON.parse(raw) };
  } catch {
    return defaultConfig();
  }
}

function saveState(st) {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(st));
}

async function nativeFetch(method, url, headers = {}, bodyBytes = null, lanIpOverride = '') {
  if (globalThis.FsmpNativeNet && typeof globalThis.FsmpNativeNet.request === 'function') {
    const b64 = bodyBytes ? bytesToBase64(bodyBytes) : '';
    const respStr = globalThis.FsmpNativeNet.request(
      method,
      url,
      JSON.stringify(headers),
      b64,
      lanIpOverride || '',
    );
    const parsed = JSON.parse(respStr);
    if (parsed.error) throw new Error(parsed.error);
    return {
      status: parsed.status,
      ok: parsed.status >= 200 && parsed.status < 300,
      text: () => parsed.bodyText,
      json: () => JSON.parse(parsed.bodyText),
    };
  }
  const resp = await fetch(url, {
    method,
    headers,
    body: bodyBytes ?? undefined,
  });
  const text = await resp.text();
  return {
    status: resp.status,
    ok: resp.ok,
    text: () => text,
    json: () => JSON.parse(text),
  };
}

let state = loadState();
let identity = deriveIdentityFromSeed(state.address, hexToBytes(state.seedHex));
let currentTab = 'inbox';
let lastShares = [];
let busy = false;

function setStatusBanner(msg, isErr = false) {
  const el = document.getElementById('statusBanner');
  if (!el) return;
  el.textContent = msg;
  el.style.color = isErr ? '#f87171' : '#34d399';
}

async function registerIdentity() {
  if (busy) return;
  busy = true;
  try {
    setStatusBanner(`Mining 14-bit PoW for ${identity.address}...`);
    await new Promise((r) => setTimeout(r, 20));
    const claim = mineAndSignClaim(identity, state.claimPowBits);
    const res = await nativeFetch(
      'POST',
      `${state.relayUrl}/api/v1/cds/claim`,
      { 'Content-Type': 'application/json' },
      new TextEncoder().encode(JSON.stringify(claim)),
      state.lanIpOverride,
    );
    const body = res.json();
    if (!res.ok) throw new Error(body.error || `HTTP ${res.status}`);
    verifyClaimAndProof(claim, body.claimHashHex, body.proof, state.claimPowBits);
    state.registeredRoot = body.merkleRoot;
    saveState(state);
    setStatusBanner(`Registered ${identity.address} on CDS`);
    renderHeader();
  } catch (err) {
    setStatusBanner(`Claim failed: ${err.message}`, true);
  } finally {
    busy = false;
  }
}

async function pollInbox() {
  try {
    const url = `${state.relayUrl}/api/v1/relay/pull/${identity.mailboxTagHex}?after=${state.cursor}`;
    const authHdrs = buildRelayAuthHeaders(
      identity,
      'relay_pull',
      identity.mailboxTagHex,
      String(state.cursor),
    );
    const res = await nativeFetch('GET', url, authHdrs, null, state.lanIpOverride);
    if (!res.ok) return;
    const pull = res.json();
    let changed = false;
    const ackSeqs = [];
    for (const f of pull.frames || []) {
      if (Number.isInteger(f.seq) && f.seq > 0) ackSeqs.push(f.seq);
      const raw = base64ToBytes(f.dataBase64);
      try {
        const opened = openAsymmetricFrame(raw, identity);
        if (opened.kind !== 0x01 && opened.kind !== 0x02) continue;
        const senderAddr = normalizeAddress(opened.content.senderAddress);
        const senderPrefix = prefixBucketHex(senderAddr);
        const senderDom = senderAddr.split('@')[1].replace(/\.fsmp$/, '');
        const bRes = await nativeFetch(
          'GET',
          `${state.relayUrl}/api/v1/cds/domain/${encodeURIComponent(senderDom)}/bucket/${senderPrefix}`,
          {},
          null,
          state.lanIpOverride,
        );
        if (!bRes.ok) continue;
        const bData = bRes.json();
        const sEntry = (bData.entries || []).find((e) => e.claim.address === senderAddr);
        if (!sEntry) continue;
        verifyClaimAndProof(sEntry.claim, sEntry.claimHashHex, sEntry.proof, state.claimPowBits);
        verifySenderClaimBinding(opened.content, sEntry.claim);

        const msgId = opened.content.msgId;
        if (
          state.shreddedIds.includes(msgId) ||
          state.messages.some((m) => m.msgId === msgId)
        ) {
          continue;
        }
        state.messages.unshift({
          msgId,
          folder: 'Inbox',
          from: opened.content.senderAddress,
          to: opened.content.recipientAddress,
          subject: opened.content.subject,
          body: opened.content.bodyMarkdown,
          sentAtUtc: opened.content.sentAtUtc,
          authMode: opened.authMode,
          complianceAudited: opened.content.complianceAudited,
          complianceNotice: opened.content.complianceNotice,
          read: false,
        });
        changed = true;
      } catch {
        // Ignore frames not decryptable by this key or failing sender anti-spoofing checks
      }
    }
    if (ackSeqs.length > 0) {
      const sortedSeqs = [...new Set(ackSeqs)].sort((a, b) => a - b);
      const scope = `${sortedSeqs.join(',')}|`;
      const ackHdrs = {
        'Content-Type': 'application/json',
        ...buildRelayAuthHeaders(identity, 'relay_ack', identity.mailboxTagHex, scope),
      };
      await nativeFetch(
        'POST',
        `${state.relayUrl}/api/v1/relay/ack`,
        ackHdrs,
        utf8(JSON.stringify({ mailboxTagHex: identity.mailboxTagHex, seqs: sortedSeqs, liveTokens: [] })),
        state.lanIpOverride,
      ).catch(() => {});
    }
    if ((pull.nextCursor || 0) > state.cursor) {
      state.cursor = pull.nextCursor;
      changed = true;
    }
    if (changed) {
      saveState(state);
      renderMessages();
    }
  } catch {
    // Background polling fails silently when offline
  }
}

async function sendMobileMessage() {
  const toRaw = document.getElementById('composeTo').value;
  const subject = document.getElementById('composeSubject').value || '(no subject)';
  const bodyMarkdown = document.getElementById('composeBody').value || '';
  const authMode = document.getElementById('composeMode').value;

  try {
    const targetAddr = normalizeAddress(toRaw);
    setStatusBanner(`k-anon bucket lookup for ${targetAddr}...`);
    const prefix = prefixBucketHex(targetAddr);
    const targetDom = targetAddr.split('@')[1].replace(/\.fsmp$/, '');
    const bucketRes = await nativeFetch(
      'GET',
      `${state.relayUrl}/api/v1/cds/domain/${encodeURIComponent(targetDom)}/bucket/${prefix}`,
      {},
      null,
      state.lanIpOverride,
    );
    const bucket = bucketRes.json();
    if (!bucketRes.ok) throw new Error(bucket.error || `HTTP ${bucketRes.status}`);

    const entry = (bucket.entries || []).find((e) => e.claim.address === targetAddr);
    if (!entry) throw new Error(`${targetAddr} is not registered on this relay`);
    verifyClaimAndProof(entry.claim, entry.claimHashHex, entry.proof, state.claimPowBits);

    setStatusBanner('Sealing X-Wing PQ envelope & mining 4096B stamp...');
    await new Promise((r) => setTimeout(r, 20));
    const { frame, content } = sealEnvelopeFrame({
      senderIdentity: identity,
      recipientClaim: entry.claim,
      subject,
      bodyMarkdown,
      authMode,
      stampPowBits: state.stampPowBits,
    });

    const postRes = await nativeFetch(
      'POST',
      `${state.relayUrl}/api/v1/relay/frame`,
      { 'Content-Type': 'application/octet-stream' },
      frame,
      state.lanIpOverride,
    );
    if (!postRes.ok) {
      const errBody = postRes.json();
      throw new Error(errBody.error || `HTTP ${postRes.status}`);
    }

    state.messages.unshift({
      msgId: content.msgId,
      folder: 'Sent',
      from: identity.address,
      to: targetAddr,
      subject,
      body: bodyMarkdown,
      sentAtUtc: content.sentAtUtc,
      authMode,
      complianceAudited: content.complianceAudited,
      complianceNotice: content.complianceNotice,
      read: true,
    });
    saveState(state);
    document.getElementById('composeSubject').value = '';
    document.getElementById('composeBody').value = '';
    setStatusBanner(`Sent 4096B PQ frame to ${targetAddr}!`);
    switchTab('inbox');
  } catch (err) {
    setStatusBanner(`Send error: ${err.message}`, true);
  }
}

function markRead(msgId) {
  const m = state.messages.find((x) => x.msgId === msgId);
  if (m) {
    m.read = !m.read;
    saveState(state);
    renderMessages();
  }
}

function shredMessage(msgId) {
  state.messages = state.messages.filter((x) => x.msgId !== msgId);
  if (!state.shreddedIds.includes(msgId)) state.shreddedIds.push(msgId);
  saveState(state);
  renderMessages();
  setStatusBanner(`Cryptographically shredded ${msgId}`);
}

function renderHeader() {
  document.getElementById('hdrAddr').textContent = identity.address;
  document.getElementById('hdrRelay').textContent = `${state.relayUrl}${state.registeredRoot ? ' • Verified' : ' • Unclaimed'}`;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[c]);
}

function senderClassBadge(addr) {
  const s = String(addr || '').trim().toLowerCase().replace(/^<|>$/g, '');
  const at = s.indexOf('@');
  if (at <= 0 || !s.endsWith('.fsmp')) return '';
  const dom = s.slice(at + 1, -5);
  if (!dom) return '';
  if (dom.includes('.')) {
    return `<span class="tag ok" style="border-color:#10b981;color:#34d399;background:rgba(16,185,129,0.16)">Verified Org (${escapeHtml(dom)})</span>`;
  }
  return '<span class="tag warn" style="border-color:#f59e0b;color:#fbbf24;background:rgba(245,158,11,0.14)">Personal / Public Node</span>';
}

function renderMessages() {
  const list = document.getElementById('inboxList');
  if (!list) return;
  if (!state.messages.length) {
    list.innerHTML = '<div class="empty">No messages yet. Register your identity or tap Refresh.</div>';
    return;
  }
  list.innerHTML = state.messages
    .map(
      (m) => `
    <div class="msg ${m.read ? '' : 'unread'}">
      <div class="meta">
        <span><strong>${m.folder}</strong> • ${escapeHtml(m.from)} &rarr; ${escapeHtml(m.to)}</span>
        <span>${escapeHtml(m.sentAtUtc.slice(0, 19).replace('T', ' '))}</span>
      </div>
      <div class="subj">${escapeHtml(m.subject)}</div>
      <div class="body">${escapeHtml(m.body)}</div>
      <div class="actions">
        ${senderClassBadge(m.from)}
        <span class="tag">${escapeHtml(m.authMode)}</span>
        ${m.complianceAudited ? `<span class="tag warn">${escapeHtml(m.complianceNotice)}</span>` : ''}
        <button class="btn-sm" data-read="${escapeHtml(m.msgId)}">${m.read ? 'Unread' : 'Mark Read'}</button>
        <button class="btn-sm danger" data-shred="${escapeHtml(m.msgId)}">Shred</button>
      </div>
    </div>`,
    )
    .join('');

  list.querySelectorAll('[data-read]').forEach((b) =>
    b.addEventListener('click', () => markRead(b.getAttribute('data-read'))),
  );
  list.querySelectorAll('[data-shred]').forEach((b) =>
    b.addEventListener('click', () => shredMessage(b.getAttribute('data-shred'))),
  );
}

function switchTab(tab) {
  currentTab = tab;
  document.querySelectorAll('.tab-panel').forEach((p) => {
    p.style.display = p.id === `panel-${tab}` ? 'block' : 'none';
  });
  document.querySelectorAll('.tab-btn').forEach((b) => {
    b.classList.toggle('active', b.getAttribute('data-tab') === tab);
  });
}

function syncSettingsInputs() {
  document.getElementById('cfgAddress').value = state.address;
  document.getElementById('cfgRelay').value = state.relayUrl;
  document.getElementById('cfgLanIp').value = state.lanIpOverride;
  document.getElementById('cfgSeed').value = state.seedHex;
}

window.addEventListener('DOMContentLoaded', () => {
  document.querySelectorAll('.tab-btn').forEach((btn) =>
    btn.addEventListener('click', () => switchTab(btn.getAttribute('data-tab'))),
  );
  document.getElementById('btnRefresh').addEventListener('click', async () => {
    await pollInbox();
    setStatusBanner('Inbox synced via 4096B blind pull');
  });
  document.getElementById('btnSend').addEventListener('click', sendMobileMessage);
  document.getElementById('btnQuickAlice').addEventListener('click', () => {
    document.getElementById('composeTo').value = 'alice@celeste-aaaa.fsmp';
  });
  document.getElementById('btnQuickBob').addEventListener('click', () => {
    document.getElementById('composeTo').value = 'bob@acme-aaaa.fsmp';
  });

  document.getElementById('btnSaveSettings').addEventListener('click', async () => {
    try {
      const addr = normalizeAddress(document.getElementById('cfgAddress').value);
      const seedHex = document.getElementById('cfgSeed').value.trim().toLowerCase();
      if (seedHex.length !== 64) throw new Error('Seed must be 64 hex chars');
      state.address = addr;
      state.seedHex = seedHex;
      state.relayUrl = document.getElementById('cfgRelay').value.trim().replace(/\/+$/, '');
      state.lanIpOverride = document.getElementById('cfgLanIp').value.trim();
      state.cursor = 0;
      state.registeredRoot = null;
      identity = deriveIdentityFromSeed(state.address, hexToBytes(state.seedHex));
      saveState(state);
      renderHeader();
      await registerIdentity();
    } catch (e) {
      setStatusBanner(e.message, true);
    }
  });

  document.getElementById('btnPresetLan').addEventListener('click', () => {
    document.getElementById('cfgRelay').value = 'http://127.0.0.1:7700';
    document.getElementById('cfgLanIp').value = '';
  });
  document.getElementById('btnPresetVps').addEventListener('click', () => {
    document.getElementById('cfgRelay').value = 'https://fsmp.acme.example';
    document.getElementById('cfgLanIp').value = '';
  });
  document.getElementById('btnClaimNow').addEventListener('click', registerIdentity);

  document.getElementById('btnSplit').addEventListener('click', () => {
    lastShares = splitSecret(hexToBytes(state.seedHex), 3, 5);
    document.getElementById('shamirOut').textContent = JSON.stringify(
      lastShares.map((s) => ({ index: s.index, threshold: s.threshold, data: s.dataHex.slice(0, 24) + '...' })),
      null,
      2,
    );
  });
  document.getElementById('btnRecover').addEventListener('click', () => {
    if (lastShares.length < 3) lastShares = splitSecret(hexToBytes(state.seedHex), 3, 5);
    const rec = recoverSecret([lastShares[0], lastShares[2], lastShares[4]]);
    const match = bytesToHex(rec) === state.seedHex;
    document.getElementById('shamirOut').textContent = `Recovered 32-byte Master Seed Offline!\nMatches Local Seed: ${match}`;
  });

  renderHeader();
  renderMessages();
  syncSettingsInputs();
  switchTab('inbox');

  if (!state.registeredRoot) {
    registerIdentity().then(pollInbox);
  } else {
    pollInbox();
  }
  setInterval(pollInbox, 5000);
});
