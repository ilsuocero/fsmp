import http from 'node:http';
import { WebSocketServer } from 'ws';
import {
  BLOB_CHUNK_SIZE,
  CLAIM_EXPIRY_DAYS,
  FRAME_SIZE,
  blake3,
  buildMerkleTree,
  bytesToHex,
  computeBlobStampHash,
  computeFrameStampHash,
  hasLeadingZeroBits,
  hexToBytes,
  normalizeAddress,
  normalizeOrgName,
  parseFrameHeader,
  verifyClaimSignatureAndPow,
  verifyHeartbeatSignature,
  verifyOrgRootClaim,
} from './crypto.js';
import { ORG_PORTAL_BUNDLE_JS, ORG_PORTAL_HTML } from './org-portal.js';
import { RelayStorage } from './storage.js';

const COVER_FRAME_KIND = 0xff;
const MS_PER_DAY = 86_400_000;
const MAX_KNOWN_PEERS = 64;

function normalizePeerUrl(rawUrl) {
  if (typeof rawUrl !== 'string') return null;
  const trimmed = rawUrl.trim().replace(/\/+$/, '');
  if (!/^https?:\/\/[a-zA-Z0-9._-]+(:\d+)?$/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

export function createFsmpRelayServer(options = {}) {
  const dataDir = options.dataDir ?? process.env.FSMP_DATA_DIR ?? './data';
  const claimPowBits = Number(options.claimPowBits ?? process.env.FSMP_POW_BITS ?? 14);
  const orgPowBits = claimPowBits + 2;
  const stampPowBits = Number(options.stampPowBits ?? process.env.FSMP_STAMP_BITS ?? 12);
  const selfUrl = normalizePeerUrl(options.selfUrl ?? process.env.FSMP_SELF_URL ?? '') ?? '';
  const rawPeers =
    options.peers ??
    (process.env.FSMP_PEERS ? process.env.FSMP_PEERS.split(',') : []);
  const rateLimitPer10s = Number(
    options.rateLimitPer10s ?? process.env.FSMP_RATE_LIMIT_10S ?? 240,
  );
  const trustProxy = Boolean(options.trustProxy ?? process.env.FSMP_TRUST_PROXY === '1');

  const storage = new RelayStorage(dataDir, options);
  storage.pruneExpired();
  let merkleState = buildMerkleTree(storage.getClaims());

  const knownPeers = new Set();
  for (const p of rawPeers) {
    const norm = normalizePeerUrl(p);
    if (norm && norm !== selfUrl && knownPeers.size < MAX_KNOWN_PEERS) {
      knownPeers.add(norm);
    }
  }

  // Per-IP 10-second sliding bucket rate limiter
  const ipWindowMap = new Map();
  // WebSocket subscribers: mailboxTagHex -> Set<WebSocket>
  const subscribers = new Map();

  function refreshMerkle() {
    merkleState = buildMerkleTree(storage.getClaims());
  }

  function getClientIp(req) {
    if (trustProxy) {
      const fwd = req.headers['x-forwarded-for'];
      if (typeof fwd === 'string' && fwd.trim()) {
        return fwd.split(',')[0].trim();
      }
    }
    return req.socket?.remoteAddress ?? 'unknown';
  }

  function isRateLimited(req) {
    if (!Number.isFinite(rateLimitPer10s) || rateLimitPer10s <= 0) return false;
    const ip = getClientIp(req);
    const now = Date.now();
    let bucket = ipWindowMap.get(ip);
    if (!bucket || now - bucket.windowStart >= 10_000) {
      bucket = { windowStart: now, count: 1 };
      ipWindowMap.set(ip, bucket);
      return false;
    }
    bucket.count++;
    return bucket.count > rateLimitPer10s;
  }

  function importExternalOrgClaim(rawOrgClaim) {
    const { normalizedOrgClaim, claimHashHex } = verifyOrgRootClaim(rawOrgClaim, orgPowBits);
    const now = Date.now();
    const existing = storage.getOrg(normalizedOrgClaim.org);
    if (existing) {
      if (existing.claimHashHex === claimHashHex) {
        return { changed: false, normalizedOrgClaim, claimHashHex };
      }
      const isExpired = now > existing.expiresAtMs;
      const sameOwner = existing.orgClaim.orgRootPkHex === normalizedOrgClaim.orgRootPkHex;
      if (!isExpired && !sameOwner) {
        const err = new Error('Organization already claimed by another root key');
        err.statusCode = 409;
        throw err;
      }
      if (sameOwner && normalizedOrgClaim.epoch < existing.orgClaim.epoch) {
        const err = new Error('Organization epoch rollback rejected');
        err.statusCode = 409;
        throw err;
      }
    }

    storage.putOrg({
      orgClaim: normalizedOrgClaim,
      claimHashHex,
      updatedAtMs: now,
      expiresAtMs: now + CLAIM_EXPIRY_DAYS * MS_PER_DAY,
    });
    return { changed: true, normalizedOrgClaim, claimHashHex };
  }

  function gossipOrgClaimToPeers(orgClaim) {
    for (const peer of knownPeers) {
      fetch(`${peer}/api/v1/ledger/org-claim?gossip=1`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(orgClaim),
        signal: AbortSignal.timeout(4000),
      }).catch(() => {});
    }
  }

  function importExternalClaim(rawClaim) {
    const { normalizedClaim, claimHashHex, addressHashHex, certExpiresAtMs } =
      verifyClaimSignatureAndPow(rawClaim, claimPowBits);

    if (normalizedClaim.address.startsWith('o:')) {
      const atIdx = normalizedClaim.address.indexOf('@');
      const org = atIdx >= 0 ? normalizedClaim.address.slice(atIdx + 1) : '';
      const orgRecord = storage.getOrg(org);
      if (!orgRecord) {
        const err = new Error(
          `Organization '${org}' root authority is not registered on the ledger`,
        );
        err.statusCode = 403;
        throw err;
      }
      if (
        !normalizedClaim.orgRootPkHex ||
        !normalizedClaim.orgCertSigHex ||
        normalizedClaim.orgRootPkHex !== orgRecord.orgClaim.orgRootPkHex
      ) {
        const err = new Error(
          `Organizational mailbox ${normalizedClaim.address} lacks a valid delegation certificate from ${org} root key`,
        );
        err.statusCode = 403;
        throw err;
      }
    }

    const now = Date.now();
    const existing = storage.getClaim(normalizedClaim.address);
    if (!existing && certExpiresAtMs !== null && now > certExpiresAtMs) {
      const err = new Error('Organization invite voucher has expired');
      err.statusCode = 403;
      throw err;
    }
    if (existing) {
      if (
        existing.claimHashHex === claimHashHex &&
        existing.claim.orgCertSigHex === normalizedClaim.orgCertSigHex
      ) {
        return { changed: false, normalizedClaim, claimHashHex };
      }
      const isExpired = now > existing.expiresAtMs;
      const sameOwner = existing.claim.ed25519PkHex === normalizedClaim.ed25519PkHex;
      const orgAuthorizedRotation =
        normalizedClaim.address.startsWith('o:') &&
        normalizedClaim.epoch > existing.claim.epoch;
      if (!isExpired && !sameOwner && !orgAuthorizedRotation) {
        const err = new Error('Address already claimed by another key');
        err.statusCode = 409;
        throw err;
      }
      if (normalizedClaim.epoch < existing.claim.epoch && !isExpired) {
        const err = new Error('Epoch rollback rejected');
        err.statusCode = 409;
        throw err;
      }
    }

    storage.putClaim({
      claim: normalizedClaim,
      claimHashHex,
      addressHashHex,
      updatedAtMs: now,
      expiresAtMs: now + CLAIM_EXPIRY_DAYS * MS_PER_DAY,
    });
    refreshMerkle();
    return { changed: true, normalizedClaim, claimHashHex };
  }

  function gossipClaimToPeers(claim) {
    for (const peer of knownPeers) {
      fetch(`${peer}/api/v1/ledger/claim?gossip=1`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(claim),
        signal: AbortSignal.timeout(4000),
      }).catch(() => {});
    }
  }

  async function syncWithPeer(peerUrl) {
    try {
      const hRes = await fetch(`${peerUrl}/health`, { signal: AbortSignal.timeout(4000) });
      if (!hRes.ok) return;
      const hJson = await hRes.json();
      if (hJson.protocol !== 'FSMP') return;

      if (hJson.merkleRoot && hJson.merkleRoot !== merkleState.rootHex) {
        const exRes = await fetch(`${peerUrl}/api/v1/ledger/export`, {
          signal: AbortSignal.timeout(6000),
        });
        if (exRes.ok) {
          const exJson = await exRes.json();
          if (Array.isArray(exJson.orgs)) {
            for (const o of exJson.orgs) {
              try {
                importExternalOrgClaim(o);
              } catch {
                // Ignore invalid or conflicting external org claims
              }
            }
          }
          if (Array.isArray(exJson.claims)) {
            for (const c of exJson.claims) {
              try {
                importExternalClaim(c);
              } catch {
                // Ignore invalid or conflicting external claims
              }
            }
          }
        }
      }

      const pRes = await fetch(`${peerUrl}/api/v1/peers`, {
        signal: AbortSignal.timeout(4000),
      });
      if (pRes.ok) {
        const pJson = await pRes.json();
        if (Array.isArray(pJson.peers)) {
          for (const candidate of pJson.peers) {
            const norm = normalizePeerUrl(candidate);
            if (norm && norm !== selfUrl && knownPeers.size < MAX_KNOWN_PEERS) {
              knownPeers.add(norm);
            }
          }
        }
      }
    } catch {
      // Peer temporarily unreachable
    }
  }

  async function syncWithPeersOnce() {
    const snapshot = [...knownPeers];
    for (const peer of snapshot) {
      await syncWithPeer(peer);
    }
  }

  function subscribeSocket(ws, mailboxTags) {
    if (!ws._fsmpTags) ws._fsmpTags = new Set();
    for (const tag of mailboxTags) {
      if (typeof tag !== 'string' || !/^[0-9a-fA-F]{64}$/.test(tag)) continue;
      const norm = tag.toLowerCase();
      ws._fsmpTags.add(norm);
      if (!subscribers.has(norm)) subscribers.set(norm, new Set());
      subscribers.get(norm).add(ws);
    }
  }

  function unsubscribeSocket(ws) {
    if (!ws._fsmpTags) return;
    for (const tag of ws._fsmpTags) {
      const set = subscribers.get(tag);
      if (set) {
        set.delete(ws);
        if (set.size === 0) subscribers.delete(tag);
      }
    }
  }

  function admitAndStoreFrame(frameBytes) {
    const header = parseFrameHeader(frameBytes);
    const stampHash = computeFrameStampHash(frameBytes);

    let admitted = hasLeadingZeroBits(stampHash, stampPowBits);
    if (!admitted && !header.isZeroPass) {
      const passCommitment = bytesToHex(blake3(header.blindPass));
      admitted = storage.consumePass(header.mailboxTagHex, passCommitment);
    }

    if (!admitted) {
      const err = new Error(
        `Anti-spam check failed: invalid micro-PoW (<${stampPowBits} bits) and no valid blind pass`,
      );
      err.statusCode = 402;
      throw err;
    }

    // Cover traffic passes identical verification and is silently dropped without queuing
    if (header.kind === COVER_FRAME_KIND) {
      return { accepted: true, coverTraffic: true, seq: null };
    }

    const stored = storage.appendFrame(
      header.mailboxTagHex,
      frameBytes,
      header.kind,
      header.coarseTtlDay,
    );

    const payload = JSON.stringify({
      type: 'frame',
      mailboxTagHex: header.mailboxTagHex,
      seq: stored.seq,
      frameKind: stored.frameKind,
      coarseTtlDay: stored.coarseTtlDay,
      dataBase64: Buffer.from(frameBytes).toString('base64'),
    });

    const subs = subscribers.get(header.mailboxTagHex);
    if (subs) {
      for (const client of subs) {
        if (client.readyState === 1) {
          client.send(payload);
        }
      }
    }

    return { accepted: true, coverTraffic: false, seq: stored.seq };
  }

  const server = http.createServer(async (req, res) => {
    try {
      if (isRateLimited(req)) {
        return sendJson(res, 429, { error: 'Rate limit exceeded' });
      }

      const url = new URL(req.url ?? '/', 'http://localhost');
      const pathname = url.pathname;

      if (req.method === 'GET' && (pathname === '/org' || pathname === '/org/')) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(ORG_PORTAL_HTML);
        return;
      }

      if (req.method === 'GET' && pathname === '/org/portal.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end(ORG_PORTAL_BUNDLE_JS);
        return;
      }

      if (req.method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          protocol: 'FSMP',
          version: '0.4',
          role: 'seed-ledger-zk-relay',
          zeroKnowledge: true,
          claimPowBits,
          stampPowBits,
          frameSizeBytes: FRAME_SIZE,
          blobChunkBytes: BLOB_CHUNK_SIZE,
          merkleRoot: merkleState.rootHex,
          peerCount: knownPeers.size,
          ...storage.stats(),
        });
      }

      if (req.method === 'GET' && pathname === '/api/v1/peers') {
        return sendJson(res, 200, {
          selfUrl: selfUrl || null,
          peers: [...knownPeers],
          merkleRoot: merkleState.rootHex,
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/peers/announce') {
        const body = await readJson(req, 8 * 1024);
        const cleanUrl = normalizePeerUrl(body.url);
        if (!cleanUrl || cleanUrl === selfUrl) {
          return sendJson(res, 400, { error: 'Invalid or self peer URL' });
        }
        if (knownPeers.size >= MAX_KNOWN_PEERS && !knownPeers.has(cleanUrl)) {
          return sendJson(res, 429, { error: 'Peer capacity reached' });
        }
        const probe = await fetch(`${cleanUrl}/health`, {
          signal: AbortSignal.timeout(4000),
        });
        if (!probe.ok) {
          return sendJson(res, 400, { error: 'Peer health probe failed' });
        }
        const h = await probe.json();
        if (h.protocol !== 'FSMP') {
          return sendJson(res, 400, { error: 'Target is not an FSMP relay' });
        }
        knownPeers.add(cleanUrl);
        syncWithPeer(cleanUrl).catch(() => {});
        return sendJson(res, 200, { peers: [...knownPeers] });
      }

      if (req.method === 'GET' && pathname === '/api/v1/ledger/export') {
        return sendJson(res, 200, {
          merkleRoot: merkleState.rootHex,
          orgs: storage.getOrgs().map((r) => r.orgClaim),
          claims: storage.getClaims().map((r) => r.claim),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/ledger/org-claim') {
        const body = await readJson(req, 16 * 1024);
        const { changed, normalizedOrgClaim, claimHashHex } = importExternalOrgClaim(body);
        if (changed && url.searchParams.get('gossip') !== '1') {
          gossipOrgClaimToPeers(normalizedOrgClaim);
        }
        return sendJson(res, 200, {
          status: 'registered',
          org: normalizedOrgClaim.org,
          orgRootPkHex: normalizedOrgClaim.orgRootPkHex,
          claimHashHex,
        });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/ledger/org/')) {
        const rawOrg = decodeURIComponent(pathname.slice('/api/v1/ledger/org/'.length));
        const org = normalizeOrgName(rawOrg);
        const record = storage.getOrg(org);
        if (!record) return sendJson(res, 404, { error: 'Organization not found' });
        return sendJson(res, 200, {
          orgClaim: record.orgClaim,
          claimHashHex: record.claimHashHex,
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/ledger/claim') {
        const body = await readJson(req, 64 * 1024);
        const { changed, normalizedClaim, claimHashHex } = importExternalClaim(body);
        if (changed && url.searchParams.get('gossip') !== '1') {
          gossipClaimToPeers(normalizedClaim);
        }

        return sendJson(res, 200, {
          status: 'registered',
          address: normalizedClaim.address,
          claimHashHex,
          merkleRoot: merkleState.rootHex,
          proof: merkleState.proofs.get(normalizedClaim.address),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/ledger/heartbeat') {
        const body = await readJson(req, 16 * 1024);
        const addr = normalizeAddress(body.address);
        const existing = storage.getClaim(addr);
        if (!existing) {
          return sendJson(res, 404, { error: 'Address not registered' });
        }
        if (
          !verifyHeartbeatSignature(
            addr,
            existing.claim.epoch,
            body.timestampMs,
            body.sigHex,
            existing.claim.ed25519PkHex,
          )
        ) {
          return sendJson(res, 401, { error: 'Invalid heartbeat signature' });
        }
        const now = Date.now();
        storage.putClaim({
          ...existing,
          updatedAtMs: now,
          expiresAtMs: now + CLAIM_EXPIRY_DAYS * MS_PER_DAY,
        });
        return sendJson(res, 200, {
          status: 'renewed',
          address: addr,
          expiresAtMs: now + CLAIM_EXPIRY_DAYS * MS_PER_DAY,
        });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/ledger/resolve/')) {
        const rawAddr = decodeURIComponent(pathname.slice('/api/v1/ledger/resolve/'.length));
        const addr = normalizeAddress(rawAddr);
        const record = storage.getClaim(addr);
        if (!record) return sendJson(res, 404, { error: 'Address not found' });
        return sendJson(res, 200, {
          claim: record.claim,
          claimHashHex: record.claimHashHex,
          merkleRoot: merkleState.rootHex,
          proof: merkleState.proofs.get(addr),
        });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/ledger/bucket/')) {
        const prefix = pathname.slice('/api/v1/ledger/bucket/'.length).toLowerCase();
        if (!/^[0-9a-f]{1,4}$/.test(prefix)) {
          return sendJson(res, 400, { error: 'Prefix must be 1..4 hex chars (up to 16-bit bucket)' });
        }
        const entries = storage
          .getClaims()
          .filter((r) => r.addressHashHex.startsWith(prefix))
          .map((r) => ({
            claim: r.claim,
            claimHashHex: r.claimHashHex,
            proof: merkleState.proofs.get(r.claim.address),
          }));
        return sendJson(res, 200, {
          prefix,
          merkleRoot: merkleState.rootHex,
          entries,
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/passes/register') {
        const body = await readJson(req, 64 * 1024);
        if (!/^[0-9a-fA-F]{64}$/.test(body.mailboxTagHex ?? '')) {
          return sendJson(res, 400, { error: 'Invalid mailboxTagHex' });
        }
        if (!Array.isArray(body.commitmentsHex) || body.commitmentsHex.length > 256) {
          return sendJson(res, 400, { error: 'commitmentsHex must be an array (<=256)' });
        }
        const valid = body.commitmentsHex.map((c) => {
          if (typeof c !== 'string' || !/^[0-9a-fA-F]{64}$/.test(c)) {
            throw new Error('Invalid pass commitment hex');
          }
          return c.toLowerCase();
        });
        storage.registerPasses(body.mailboxTagHex.toLowerCase(), valid);
        return sendJson(res, 200, { registered: valid.length });
      }

      if (req.method === 'POST' && pathname === '/api/v1/relay/frame') {
        const buf = await readBinary(req, FRAME_SIZE + 1);
        if (buf.length !== FRAME_SIZE) {
          return sendJson(res, 400, {
            error: `FSMP01 requires strictly ${FRAME_SIZE} bytes; received ${buf.length}`,
          });
        }
        const result = admitAndStoreFrame(new Uint8Array(buf));
        return sendJson(res, 202, result);
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/relay/pull/')) {
        const tag = pathname.slice('/api/v1/relay/pull/'.length).toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(tag)) {
          return sendJson(res, 400, { error: 'mailboxTagHex must be 64 hex characters' });
        }
        const after = Number(url.searchParams.get('after') ?? '0');
        const frames = storage.pullFrames(tag, Number.isFinite(after) ? after : 0);
        const nextCursor = frames.length > 0 ? frames[frames.length - 1].seq : after;
        return sendJson(res, 200, { mailboxTagHex: tag, nextCursor, frames });
      }

      if (req.method === 'POST' && pathname === '/api/v1/blobs') {
        const buf = await readBinary(req, BLOB_CHUNK_SIZE + 1);
        if (buf.length !== BLOB_CHUNK_SIZE) {
          return sendJson(res, 400, {
            error: `Blobs must be strictly ${BLOB_CHUNK_SIZE} bytes (256 KiB); received ${buf.length}`,
          });
        }
        const chunk = new Uint8Array(buf);
        const locator = blake3(chunk);
        const nonceHeader = req.headers['x-fsmp-blob-nonce'];
        if (nonceHeader === undefined) {
          return sendJson(res, 402, { error: 'Missing X-FSMP-Blob-Nonce header' });
        }
        const nonce = BigInt(String(nonceHeader));
        const stampHash = computeBlobStampHash(locator, nonce);
        if (!hasLeadingZeroBits(stampHash, stampPowBits)) {
          return sendJson(res, 402, { error: 'Blob PoW stamp insufficient' });
        }
        const locatorHex = bytesToHex(locator);
        storage.putBlob(locatorHex, chunk);
        return sendJson(res, 201, { locatorId: locatorHex, size: BLOB_CHUNK_SIZE });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/blobs/')) {
        const locatorHex = pathname.slice('/api/v1/blobs/'.length).toLowerCase();
        const data = storage.getBlob(locatorHex);
        if (!data) return sendJson(res, 404, { error: 'Blob not found' });
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(data.length),
        });
        res.end(data);
        return;
      }

      sendJson(res, 404, { error: 'Not found' });
    } catch (err) {
      const code = err.statusCode ?? 400;
      sendJson(res, code, { error: err.message });
    }
  });

  const wss = new WebSocketServer({ server, path: '/ws' });
  wss.on('connection', (ws) => {
    ws.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString('utf8'));
        if (msg.action === 'subscribe' && Array.isArray(msg.mailboxTags)) {
          subscribeSocket(ws, msg.mailboxTags);
          ws.send(JSON.stringify({ type: 'subscribed', count: msg.mailboxTags.length }));
        } else if (msg.action === 'frame' && typeof msg.dataBase64 === 'string') {
          const frameBytes = new Uint8Array(Buffer.from(msg.dataBase64, 'base64'));
          const result = admitAndStoreFrame(frameBytes);
          ws.send(JSON.stringify({ type: 'ack', ...result }));
        }
      } catch (err) {
        ws.send(JSON.stringify({ type: 'error', error: err.message }));
      }
    });
    ws.on('close', () => unsubscribeSocket(ws));
  });

  setInterval(() => {
    const res = storage.pruneExpired();
    if (res.expiredClaims > 0) refreshMerkle();
    const cutoff = Date.now() - 20_000;
    for (const [ip, b] of ipWindowMap.entries()) {
      if (b.windowStart < cutoff) ipWindowMap.delete(ip);
    }
  }, 10 * 60_000).unref();

  if (knownPeers.size > 0) {
    syncWithPeersOnce().catch(() => {});
  }
  setInterval(() => {
    if (knownPeers.size > 0) {
      syncWithPeersOnce().catch(() => {});
    }
  }, 20_000).unref();

  return { server, wss, storage, syncWithPeersOnce, knownPeers };
}

function sendJson(res, status, obj) {
  const payload = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(payload.length),
  });
  res.end(payload);
}

function readBinary(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error('Payload too large'), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJson(req, maxBytes) {
  const buf = await readBinary(req, maxBytes);
  return JSON.parse(buf.toString('utf8'));
}
