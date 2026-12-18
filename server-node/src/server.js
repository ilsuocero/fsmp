import crypto from 'node:crypto';
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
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
  confusableAddressSkeleton,
  confusableOrgSkeleton,
  countLeadingZeroBits,
  hasLeadingZeroBits,
  hexToBytes,
  isPrivateOrLoopbackIp,
  normalizeAddress,
  normalizeOrgName,
  parseFrameHeader,
  verifyClaimSignatureAndPow,
  verifyHeartbeatSignature,
  verifyOrgMailboxRevocation,
  verifyOrgRootClaim,
  verifyPrekeyRecord,
  verifyRelayAuthSignature,
} from './crypto.js';
import { ORG_PORTAL_BUNDLE_JS, ORG_PORTAL_HTML } from './org-portal.js';
import { RelayStorage } from './storage.js';

const MS_PER_DAY = 86_400_000;
const MAX_KNOWN_PEERS = 64;
const MAX_TRACKED_IPS = 16_384;
const MAX_SEEN_AUTH_SIGS = 65_536;
const MAX_LIVE_WAITERS_PER_TAG = 8;
const MAX_PAIRING_SESSIONS = 1024;
const PAIRING_TTL_MS = 180_000;
const MAX_PRESENCE_ENTRIES = 16_384;
const MAX_PREKEY_RATE_ENTRIES = 16_384;
const OTK_FETCH_WINDOW_MS = 60_000;
const DEFAULT_MAX_OTK_POPS_PER_WINDOW = 8;

const BASE_SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Resource-Policy': 'same-origin',
};

const ORG_PORTAL_CSP =
  "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

function constantTimeHexEq(aHex, bHex) {
  if (typeof aHex !== 'string' || typeof bHex !== 'string') return false;
  const aClean = aHex.trim().toLowerCase();
  const bClean = bHex.trim().toLowerCase();
  if (aClean.length !== bClean.length || aClean.length === 0 || aClean.length % 2 !== 0) {
    return false;
  }
  const aBuf = Buffer.from(aClean, 'hex');
  const bBuf = Buffer.from(bClean, 'hex');
  if (aBuf.length !== bBuf.length) return false;
  return crypto.timingSafeEqual(aBuf, bBuf);
}

function isLoopbackSocket(addr) {
  if (!addr) return false;
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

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
  const writeRateLimitPer10s = Number(
    options.writeRateLimitPer10s ??
      process.env.FSMP_WRITE_RATE_LIMIT_10S ??
      (rateLimitPer10s > 0 ? Math.max(20, Math.floor(rateLimitPer10s / 3)) : 0),
  );
  const maxStreamsPerIp = Number(
    options.maxStreamsPerIp ?? process.env.FSMP_MAX_STREAMS_PER_IP ?? 24,
  );
  const trustProxy = Boolean(options.trustProxy ?? process.env.FSMP_TRUST_PROXY === '1');
  const allowPrivatePeers = Boolean(
    options.allowPrivatePeers ?? process.env.FSMP_ALLOW_PRIVATE_PEERS === '1',
  );
  const maxOtkPopsPerWindow = Number(
    options.maxOtkPopsPerWindow ??
      process.env.FSMP_MAX_OTK_POPS_PER_WINDOW ??
      DEFAULT_MAX_OTK_POPS_PER_WINDOW,
  );
  const dnsTxtResolver =
    options.dnsTxtResolver ??
    (async (domain) => {
      try {
        const orgRecs = await dns.promises.resolveTxt(`_fsmp-org.${domain}`);
        if (Array.isArray(orgRecs) && orgRecs.length > 0) return orgRecs;
      } catch {
        // Fallback to legacy _fsmp.<domain> TXT record
      }
      return dns.promises.resolveTxt(`_fsmp.${domain}`);
    });
  const wellKnownFetcher =
    options.wellKnownFetcher ??
    (async (domain) => {
      const res = await safeFetch(`https://${domain}/.well-known/fsmp-org.json`, {
        timeoutMs: 4000,
        maxBytes: 64 * 1024,
      });
      if (!res.ok) return null;
      return res.json();
    });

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

  // Ephemeral per-boot HMAC salt so raw IPs are never stored in memory
  const ephemeralIpSalt = crypto.randomBytes(32);
  // Per-IP 10-second dual-tier sliding bucket rate limiter
  const ipWindowMap = new Map();
  // Concurrent WS / live-poll stream counters per IP key
  const activeStreamsByIp = new Map();
  // WebSocket subscribers: mailboxTagHex -> Set<WebSocket>
  const subscribers = new Map();
  // Replay cache for signed relay control operations
  const seenAuthSigs = new Map();
  // Ephemeral RAM presence hints: mailboxTagHex -> { directEndpoint, updatedAtMs, expiresAtMs }
  const presenceMap = new Map();
  // Long-poll live relay cut-through waiters: mailboxTagHex -> Set<waiter>
  const liveWaiters = new Map();
  // Pending live cut-through ACKs: liveToken -> { tag, resolve, timer }
  const pendingLiveAcks = new Map();
  // Ephemeral RAM-only PQ QR device pairing rendezvous sessions (never persisted to SQLite)
  const pairingSessions = new Map();
  // Per-(ipKey, mailboxTag) rate limiter for one-time prekey popping
  const prekeyOtkRateMap = new Map();
  let liveCutThroughCount = 0;

  function refreshMerkle() {
    merkleState = buildMerkleTree(storage.getClaims());
  }

  async function resolveSafeEndpoint(rawUrl) {
    let parsed;
    try {
      parsed = new URL(String(rawUrl));
    } catch {
      throw Object.assign(new Error('Invalid endpoint URL'), { statusCode: 400 });
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw Object.assign(new Error('Endpoint URL must use http or https'), { statusCode: 400 });
    }
    if (parsed.username || parsed.password) {
      throw Object.assign(new Error('Endpoint URL must not include credentials'), { statusCode: 400 });
    }
    const rawHost = parsed.hostname.toLowerCase();
    const host = rawHost.startsWith('[') && rawHost.endsWith(']') ? rawHost.slice(1, -1) : rawHost;
    let addresses = [];
    if (!allowPrivatePeers) {
      if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) {
        throw Object.assign(new Error('Blocked private/local host endpoint'), { statusCode: 403 });
      }
      if (/^[\da-f:.]+$/i.test(host) || host.includes(':')) {
        if (isPrivateOrLoopbackIp(host)) {
          throw Object.assign(new Error('Blocked private/loopback IP endpoint'), { statusCode: 403 });
        }
        addresses = [{ address: host, family: host.includes(':') ? 6 : 4 }];
      } else {
        let resolved;
        try {
          resolved = await dns.promises.lookup(host, { all: true });
        } catch {
          throw Object.assign(new Error('Failed resolving peer hostname'), { statusCode: 403 });
        }
        if (!resolved.length || resolved.some((r) => isPrivateOrLoopbackIp(r.address))) {
          throw Object.assign(new Error('Blocked peer resolving to private/loopback IP'), {
            statusCode: 403,
          });
        }
        addresses = resolved.map((r) => ({
          address: r.address,
          family: r.family || (r.address.includes(':') ? 6 : 4),
        }));
      }
    }
    const cleanPath = parsed.pathname === '/' ? '' : parsed.pathname.replace(/\/+$/, '');
    return { cleanUrl: `${parsed.origin}${cleanPath}`, parsed, addresses };
  }

  async function assertSafeEndpointUrl(rawUrl) {
    const { cleanUrl } = await resolveSafeEndpoint(rawUrl);
    return cleanUrl;
  }

  async function safeFetch(rawUrl, init = {}) {
    const { parsed, addresses } = await resolveSafeEndpoint(rawUrl);
    const timeoutMs = Number(init.timeoutMs ?? 6000);
    const maxBytes = Number(init.maxBytes ?? 4 * 1024 * 1024);
    const mod = parsed.protocol === 'https:' ? https : http;
    const pinnedLookup =
      !allowPrivatePeers && addresses.length > 0
        ? (hostname, opts, cb) => {
            if (typeof opts === 'function') {
              cb = opts;
              opts = {};
            }
            if (opts?.all) {
              return cb(null, addresses);
            }
            return cb(null, addresses[0].address, addresses[0].family);
          }
        : undefined;

    return new Promise((resolve, reject) => {
      let settled = false;
      const done = (err, val) => {
        if (settled) return;
        settled = true;
        if (err) reject(err);
        else resolve(val);
      };
      const req = mod.request(
        parsed,
        {
          method: init.method || 'GET',
          headers: init.headers || {},
          timeout: timeoutMs,
          lookup: pinnedLookup,
        },
        (res) => {
          const status = res.statusCode || 0;
          if (status >= 300 && status < 400) {
            res.resume();
            return done(
              Object.assign(new Error(`Blocked HTTP redirect (${status}) from remote endpoint`), {
                statusCode: 403,
              }),
            );
          }
          const chunks = [];
          let total = 0;
          res.on('data', (chunk) => {
            total += chunk.length;
            if (total > maxBytes) {
              res.destroy();
              return done(
                Object.assign(new Error('Remote endpoint response exceeded size limit'), {
                  statusCode: 502,
                }),
              );
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            const buf = Buffer.concat(chunks);
            done(null, {
              ok: status >= 200 && status < 300,
              status,
              json: async () => JSON.parse(buf.toString('utf8')),
              text: async () => buf.toString('utf8'),
            });
          });
          res.on('error', (err) => done(err));
        },
      );
      req.on('timeout', () => {
        req.destroy(Object.assign(new Error('Outbound fetch timed out'), { statusCode: 504 }));
      });
      req.on('error', (err) => done(err));
      if (init.body !== undefined && init.body !== null) {
        req.write(init.body);
      }
      req.end();
    });
  }

  function evictMailboxRuntimeState(evictedClaims = []) {
    for (const c of evictedClaims) {
      if (!c?.mailboxTagHex) continue;
      const tag = c.mailboxTagHex.toLowerCase();
      presenceMap.delete(tag);
      const subs = subscribers.get(tag);
      if (subs) {
        for (const ws of subs) {
          try {
            ws.close(1008, 'Mailbox revoked');
          } catch {}
        }
        subscribers.delete(tag);
      }
      const waiters = liveWaiters.get(tag);
      if (waiters) {
        for (const waiter of waiters) {
          try {
            waiter.cleanup?.();
            if (!waiter.res.writableEnded && !waiter.res.destroyed) {
              sendJson(waiter.res, 403, { error: 'Mailbox revoked' });
            }
          } catch {}
        }
        liveWaiters.delete(tag);
      }
      for (const [tok, entry] of pendingLiveAcks.entries()) {
        if (entry.tag === tag) {
          clearTimeout(entry.timer);
          pendingLiveAcks.delete(tok);
          entry.resolve(false);
        }
      }
    }
  }

  function extractAuthFromReq(req, body = null) {
    const pkHex = req.headers['x-fsmp-auth-pk'] ?? body?.authPkHex;
    const tsMs = req.headers['x-fsmp-auth-ts'] ?? body?.authTsMs;
    const sigHex = req.headers['x-fsmp-auth-sig'] ?? body?.authSigHex;
    return { pkHex, tsMs, sigHex };
  }

  function requireTagAuth(
    auth,
    action,
    mailboxTagHex,
    scope = '',
    preventReplay = false,
    requireRegisteredClaim = false,
  ) {
    if (typeof auth?.pkHex === 'string' && storage.isMailboxKeyRevoked(auth.pkHex)) {
      throw Object.assign(new Error('Unauthorized: mailbox key has been revoked'), {
        statusCode: 403,
      });
    }
    const claims = storage.getClaimsByMailboxTag(mailboxTagHex);
    const ok = verifyRelayAuthSignature({
      pkHex: auth?.pkHex,
      tsMs: auth?.tsMs,
      sigHex: auth?.sigHex,
      action,
      mailboxTagHex,
      scope,
      claimRecordsForTag: claims,
      requireRegisteredClaim,
    });
    if (!ok) {
      throw Object.assign(new Error('Unauthorized: invalid or expired relay auth signature'), {
        statusCode: 401,
      });
    }
    if (preventReplay) {
      const sigNorm = String(auth.sigHex).toLowerCase();
      if (seenAuthSigs.has(sigNorm)) {
        throw Object.assign(new Error('Unauthorized: auth signature replay detected'), {
          statusCode: 401,
        });
      }
      if (seenAuthSigs.size >= MAX_SEEN_AUTH_SIGS) {
        const oldestSig = seenAuthSigs.keys().next().value;
        if (oldestSig !== undefined) seenAuthSigs.delete(oldestSig);
      }
      seenAuthSigs.set(sigNorm, Date.now() + 10 * 60_000);
    }
  }

  function getClientIpKey(req) {
    let rawIp = req.socket?.remoteAddress ?? 'unknown';
    if (trustProxy && isLoopbackSocket(rawIp)) {
      const realIp = req.headers['x-real-ip'];
      if (typeof realIp === 'string' && realIp.trim()) {
        rawIp = realIp.trim();
      } else {
        const fwd = req.headers['x-forwarded-for'];
        if (typeof fwd === 'string' && fwd.trim()) {
          const parts = fwd.split(',').map((s) => s.trim()).filter(Boolean);
          if (parts.length > 0) {
            rawIp = parts[parts.length - 1];
          }
        }
      }
    }
    return crypto.createHmac('sha256', ephemeralIpSalt).update(rawIp).digest('hex').slice(0, 32);
  }

  function checkRateLimit(ipKey, isWrite = false) {
    if (!Number.isFinite(rateLimitPer10s) || rateLimitPer10s <= 0) return false;
    const now = Date.now();
    let bucket = ipWindowMap.get(ipKey);
    if (!bucket || now - bucket.windowStart >= 10_000) {
      if (!bucket && ipWindowMap.size >= MAX_TRACKED_IPS) {
        const oldestKey = ipWindowMap.keys().next().value;
        if (oldestKey !== undefined) ipWindowMap.delete(oldestKey);
      }
      bucket = { windowStart: now, totalCount: 1, writeCount: isWrite ? 1 : 0 };
      ipWindowMap.set(ipKey, bucket);
      return false;
    }
    bucket.totalCount++;
    if (isWrite) bucket.writeCount++;
    if (bucket.totalCount > rateLimitPer10s) return true;
    if (isWrite && Number.isFinite(writeRateLimitPer10s) && writeRateLimitPer10s > 0 && bucket.writeCount > writeRateLimitPer10s) {
      return true;
    }
    return false;
  }

  function acquireStream(ipKey) {
    if (!Number.isFinite(maxStreamsPerIp) || maxStreamsPerIp <= 0) return true;
    const cur = activeStreamsByIp.get(ipKey) ?? 0;
    if (cur >= maxStreamsPerIp) return false;
    activeStreamsByIp.set(ipKey, cur + 1);
    return true;
  }

  function releaseStream(ipKey) {
    const cur = activeStreamsByIp.get(ipKey) ?? 0;
    if (cur <= 1) activeStreamsByIp.delete(ipKey);
    else activeStreamsByIp.set(ipKey, cur - 1);
  }

  function winsHashTieBreak(newHashHex, existingHashHex) {
    const newBits = countLeadingZeroBits(hexToBytes(newHashHex));
    const oldBits = countLeadingZeroBits(hexToBytes(existingHashHex));
    if (newBits !== oldBits) return newBits > oldBits;
    return newHashHex.toLowerCase() < existingHashHex.toLowerCase();
  }

  async function resolveDomainOrgAnchor(org) {
    if (!org || !org.includes('.')) return null;
    try {
      const records = await dnsTxtResolver(org);
      if (Array.isArray(records)) {
        for (const chunks of records) {
          const txt = Array.isArray(chunks) ? chunks.join('') : String(chunks || '');
          const m = /fsmp-org-root=([0-9a-f]{64})/i.exec(txt);
          if (m) {
            return { orgRootPkHex: m[1].toLowerCase(), method: 'dns-txt' };
          }
        }
      }
    } catch {
      // No TXT record or resolver unavailable
    }
    try {
      const wk = await wellKnownFetcher(org);
      if (
        wk &&
        typeof wk.orgRootPkHex === 'string' &&
        /^[0-9a-f]{64}$/i.test(wk.orgRootPkHex) &&
        (!wk.org || normalizeOrgName(wk.org) === org)
      ) {
        return { orgRootPkHex: wk.orgRootPkHex.toLowerCase(), method: 'well-known' };
      }
    } catch {
      // No .well-known anchor published
    }
    return null;
  }

  function importExternalOrgClaim(rawOrgClaim, { verifiedDnsAnchor = null } = {}) {
    const { normalizedOrgClaim, claimHashHex } = verifyOrgRootClaim(rawOrgClaim, orgPowBits);
    const now = Date.now();
    const skel = confusableOrgSkeleton(normalizedOrgClaim.org);
    const confusable = storage.findConflictingOrgBySkeleton(skel, normalizedOrgClaim.org, now);
    if (
      confusable.some(
        (c) => c.orgClaim.orgRootPkHex.toLowerCase() !== normalizedOrgClaim.orgRootPkHex,
      )
    ) {
      throw Object.assign(new Error('Confusable organization name already claimed'), {
        statusCode: 409,
      });
    }

    if (
      verifiedDnsAnchor &&
      verifiedDnsAnchor.orgRootPkHex.toLowerCase() !== normalizedOrgClaim.orgRootPkHex
    ) {
      throw Object.assign(
        new Error('Domain DNS/.well-known anchor specifies a different orgRootPkHex'),
        { statusCode: 403 },
      );
    }

    const existing = storage.getOrg(normalizedOrgClaim.org);
    if (existing) {
      if (existing.claimHashHex === claimHashHex) {
        if (verifiedDnsAnchor && existing.anchorTier !== 'dns-verified') {
          storage.putOrg({ ...existing, anchorTier: 'dns-verified', anchorMethod: verifiedDnsAnchor.method });
        }
        return { changed: false, normalizedOrgClaim, claimHashHex };
      }
      const isExpired = now > existing.expiresAtMs;
      const sameOwner = existing.orgClaim.orgRootPkHex === normalizedOrgClaim.orgRootPkHex;
      const dnsReclaim =
        normalizedOrgClaim.org.includes('.') &&
        verifiedDnsAnchor?.orgRootPkHex === normalizedOrgClaim.orgRootPkHex &&
        existing.anchorTier !== 'dns-verified';

      if (!isExpired && !sameOwner && !dnsReclaim) {
        const err = new Error('Organization already claimed by another root key');
        err.statusCode = 409;
        throw err;
      }
      if (sameOwner && normalizedOrgClaim.epoch < existing.orgClaim.epoch && !isExpired) {
        const err = new Error('Organization epoch rollback rejected');
        err.statusCode = 409;
        throw err;
      }
      if (dnsReclaim) {
        const { removed, evictedClaims } = storage.deleteOrgClaimsByOrg(
          normalizedOrgClaim.org,
          existing.orgClaim.orgRootPkHex,
        );
        if (evictedClaims.length > 0) evictMailboxRuntimeState(evictedClaims);
        if (removed > 0) refreshMerkle();
      }
    }

    const anchorTier = verifiedDnsAnchor
      ? 'dns-verified'
      : existing?.anchorTier === 'dns-verified' &&
          existing.orgClaim.orgRootPkHex === normalizedOrgClaim.orgRootPkHex
        ? 'dns-verified'
        : 'sovereign-pow';

    storage.putOrg({
      orgClaim: normalizedOrgClaim,
      claimHashHex,
      anchorTier,
      anchorMethod: verifiedDnsAnchor?.method ?? existing?.anchorMethod ?? null,
      firstSeenAtMs: existing?.firstSeenAtMs ?? now,
      updatedAtMs: now,
      expiresAtMs: now + CLAIM_EXPIRY_DAYS * MS_PER_DAY,
    });
    storage.appendKtEntry({
      entryType: 'org_claim',
      subject: `org:${normalizedOrgClaim.org}`,
      pkHex: normalizedOrgClaim.orgRootPkHex,
      claimHashHex,
      epoch: normalizedOrgClaim.epoch,
      timestampMs: now,
    });
    return { changed: true, normalizedOrgClaim, claimHashHex, anchorTier };
  }

  function gossipOrgClaimToPeers(orgClaim) {
    for (const peer of knownPeers) {
      safeFetch(`${peer}/api/v1/ledger/org-claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(orgClaim),
        timeoutMs: 4000,
      }).catch(() => {});
    }
  }

  function importExternalOrgRevocation(rawRev) {
    const rev = verifyOrgMailboxRevocation(rawRev);
    const orgRecord = storage.getOrg(rev.org);
    if (!orgRecord) {
      throw Object.assign(new Error(`Organization '${rev.org}' not registered`), {
        statusCode: 404,
      });
    }
    if (orgRecord.orgClaim.orgRootPkHex.toLowerCase() !== rev.orgRootPkHex.toLowerCase()) {
      throw Object.assign(new Error('Revocation orgRootPkHex does not match registered org'), {
        statusCode: 403,
      });
    }
    const existingRev = storage.getOrgRevocation(rev.address);
    if (existingRev) {
      if (existingRev.sigHex === rev.sigHex) {
        return { changed: false, rev };
      }
      if (rev.minValidEpoch < existingRev.minValidEpoch) {
        throw Object.assign(new Error('Revocation minValidEpoch rollback rejected'), {
          statusCode: 409,
        });
      }
    }
    const { evicted, evictedClaim } = storage.putOrgRevocation(rev);
    if (evicted) {
      if (evictedClaim) evictMailboxRuntimeState([evictedClaim]);
      refreshMerkle();
    }
    const revDigestHex = bytesToHex(
      blake3(
        Buffer.from(
          `${rev.address}|${rev.minValidEpoch}|${rev.revokedEd25519PkHex || '*'}|${rev.timestampMs}`,
          'utf8',
        ),
      ),
    );
    storage.appendKtEntry({
      entryType: 'org_revoke',
      subject: rev.address,
      pkHex: rev.revokedEd25519PkHex || rev.orgRootPkHex,
      claimHashHex: revDigestHex,
      epoch: rev.minValidEpoch,
      timestampMs: Date.now(),
    });
    return { changed: true, rev, evicted };
  }

  function gossipOrgRevocationToPeers(rev) {
    for (const peer of knownPeers) {
      safeFetch(`${peer}/api/v1/ledger/org-revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(rev),
        timeoutMs: 4000,
      }).catch(() => {});
    }
  }

  function importExternalClaim(rawClaim) {
    const {
      normalizedClaim,
      claimHashHex,
      addressHashHex,
      certVersion,
      certMaxEpoch,
      certExpiresAtMs,
      certInvitePkHex,
    } = verifyClaimSignatureAndPow(rawClaim, claimPowBits);

    const now = Date.now();
    if (certExpiresAtMs !== null && certExpiresAtMs > 0 && now > certExpiresAtMs) {
      const err = new Error('Organization certificate or invite voucher has expired');
      err.statusCode = 403;
      throw err;
    }

    if (storage.isMailboxKeyRevoked(normalizedClaim.ed25519PkHex)) {
      const err = new Error('Revoked mailbox Ed25519 key rejected');
      err.statusCode = 403;
      throw err;
    }

    let orgNameForClaim = '';
    if (normalizedClaim.address.startsWith('o:')) {
      const atIdx = normalizedClaim.address.indexOf('@');
      const org = atIdx >= 0 ? normalizedClaim.address.slice(atIdx + 1) : '';
      orgNameForClaim = org;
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
      if (
        orgRecord.orgClaim.defaultPolicyTag.startsWith('model-b:') &&
        normalizedClaim.policyTag !== orgRecord.orgClaim.defaultPolicyTag
      ) {
        const err = new Error(
          `Organizational mailbox ${normalizedClaim.address} must enforce organization Model B escrow policy`,
        );
        err.statusCode = 403;
        throw err;
      }
      const rev = storage.getOrgRevocation(normalizedClaim.address);
      if (rev) {
        if (normalizedClaim.epoch < rev.minValidEpoch) {
          const err = new Error(
            `Mailbox revoked below epoch ${rev.minValidEpoch}`,
          );
          err.statusCode = 403;
          throw err;
        }
        if (
          (rev.revokedEd25519PkHex &&
            normalizedClaim.ed25519PkHex === rev.revokedEd25519PkHex.toLowerCase()) ||
          storage.isMailboxKeyRevoked(normalizedClaim.ed25519PkHex)
        ) {
          const err = new Error('Revoked mailbox Ed25519 key rejected');
          err.statusCode = 403;
          throw err;
        }
        if (certMaxEpoch === null || certVersion < 2) {
          const err = new Error(
            'Legacy unbounded certificate rejected after mailbox revocation (requires bounded cert2/invite2)',
          );
          err.statusCode = 403;
          throw err;
        }
      }
    }

    const existing = storage.getClaim(normalizedClaim.address);
    if (existing) {
      if (
        existing.claimHashHex === claimHashHex &&
        existing.claim.orgCertSigHex === normalizedClaim.orgCertSigHex
      ) {
        return { changed: false, normalizedClaim, claimHashHex };
      }
    }

    if (certInvitePkHex && storage.isInviteConsumed(certInvitePkHex)) {
      throw Object.assign(new Error('Invite voucher has already been consumed'), {
        statusCode: 403,
      });
    }

    const skel = confusableAddressSkeleton(normalizedClaim.address);
    const confusable = storage.findConflictingClaimBySkeleton(
      skel,
      normalizedClaim.address,
      now,
    );
    if (confusable.length > 0) {
      throw Object.assign(new Error('Confusable address already claimed'), { statusCode: 409 });
    }

    if (existing) {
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
      firstSeenAtMs: existing?.firstSeenAtMs ?? now,
      updatedAtMs: now,
      expiresAtMs: now + CLAIM_EXPIRY_DAYS * MS_PER_DAY,
    });
    if (certInvitePkHex) {
      storage.markInviteConsumed(certInvitePkHex, orgNameForClaim, normalizedClaim.address, now);
    }
    refreshMerkle();
    storage.appendKtEntry({
      entryType: 'claim',
      subject: normalizedClaim.address,
      pkHex: normalizedClaim.ed25519PkHex,
      claimHashHex,
      epoch: normalizedClaim.epoch,
      timestampMs: now,
    });
    return { changed: true, normalizedClaim, claimHashHex };
  }

  function gossipClaimToPeers(claim) {
    for (const peer of knownPeers) {
      safeFetch(`${peer}/api/v1/ledger/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(claim),
        timeoutMs: 4000,
      }).catch(() => {});
    }
  }

  async function syncWithPeer(peerUrl) {
    try {
      const safePeerUrl = await assertSafeEndpointUrl(peerUrl);
      const hRes = await safeFetch(`${safePeerUrl}/health`, { timeoutMs: 4000, maxBytes: 128 * 1024 });
      if (!hRes.ok) return;
      const hJson = await hRes.json();
      if (hJson.protocol !== 'FSMP') return;

      if (hJson.merkleRoot && hJson.merkleRoot !== merkleState.rootHex) {
        const exRes = await safeFetch(`${safePeerUrl}/api/v1/ledger/export`, {
          timeoutMs: 6000,
          maxBytes: 16 * 1024 * 1024,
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
          if (Array.isArray(exJson.orgRevocations)) {
            for (const r of exJson.orgRevocations) {
              try {
                importExternalOrgRevocation(r);
              } catch {
                // Ignore invalid revocations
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

      const pRes = await safeFetch(`${safePeerUrl}/api/v1/peers`, {
        timeoutMs: 4000,
        maxBytes: 256 * 1024,
      });
      if (pRes.ok) {
        const pJson = await pRes.json();
        if (Array.isArray(pJson.peers)) {
          for (const candidate of pJson.peers) {
            const norm = normalizePeerUrl(candidate);
            if (norm && norm !== selfUrl && knownPeers.size < MAX_KNOWN_PEERS) {
              try {
                await assertSafeEndpointUrl(norm);
                knownPeers.add(norm);
              } catch {
                // Skip unsafe or private peer URLs announced by remote peers
              }
            }
          }
        }
      }
    } catch {
      // Peer temporarily unreachable or blocked by SSRF guard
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

  async function admitAndDeliverFrame(frameBytes) {
    const header = parseFrameHeader(frameBytes);
    const currentUtcDay = Math.floor(Date.now() / MS_PER_DAY);
    if (header.coarseTtlDay < currentUtcDay) {
      throw Object.assign(new Error('Frame TTL already expired'), { statusCode: 400 });
    }
    const effectiveTtlDay = Math.min(header.coarseTtlDay, currentUtcDay + 30);
    const stampHash = computeFrameStampHash(frameBytes);

    let lane = null;
    if (!header.isZeroPass) {
      const passCommitment = bytesToHex(blake3(header.blindPass));
      if (storage.consumePass(header.mailboxTagHex, passCommitment)) {
        lane = 'priority';
      }
    }

    if (!lane) {
      const powCount = storage.countMailboxLane(header.mailboxTagHex, 'pow');
      const extraBits = powCount >= Math.max(8, Math.floor(storage.maxPowFramesPerMailbox / 2)) ? 4 : 0;
      if (hasLeadingZeroBits(stampHash, stampPowBits + extraBits)) {
        lane = 'pow';
      }
    }

    if (!lane) {
      throw Object.assign(
        new Error(`Anti-spam check failed: invalid micro-PoW (<${stampPowBits} bits) and no valid blind pass`),
        { statusCode: 402 },
      );
    }

    // Attempt Zero-Disk Live Cut-Through if recipient has an active authenticated /relay/live long-poll
    const waiters = liveWaiters.get(header.mailboxTagHex);
    if (waiters && waiters.size > 0) {
      for (const w of waiters) {
        waiters.delete(w);
        if (waiters.size === 0) liveWaiters.delete(header.mailboxTagHex);
        clearTimeout(w.timer);
        if (w.res.writableEnded || w.res.destroyed) continue;

        const liveToken = bytesToHex(crypto.randomBytes(16));
        const ackPromise = new Promise((resolve) => {
          const ackTimer = setTimeout(() => {
            pendingLiveAcks.delete(liveToken);
            resolve(false);
          }, 2500);
          ackTimer.unref?.();
          pendingLiveAcks.set(liveToken, { tag: header.mailboxTagHex, resolve, timer: ackTimer });
        });

        sendJson(w.res, 200, {
          mailboxTagHex: header.mailboxTagHex,
          mode: 'live',
          frames: [
            {
              seq: null,
              liveToken,
              lane,
              coarseTtlDay: effectiveTtlDay,
              dataBase64: Buffer.from(frameBytes).toString('base64'),
            },
          ],
        });

        const acked = await ackPromise;
        if (acked) {
          liveCutThroughCount++;
          return {
            statusCode: 200,
            body: {
              accepted: true,
              delivery: 'live-cut-through',
              parked: false,
              seq: null,
              lane,
            },
          };
        }
        break;
      }
    }

    // Fallback: Store offline in multi-lane SQLite queue until recipient pulls & ACKs
    const stored = storage.appendFrame(header.mailboxTagHex, frameBytes, lane, effectiveTtlDay);

    const payload = JSON.stringify({
      type: 'frame',
      mailboxTagHex: header.mailboxTagHex,
      seq: stored.seq,
      lane: stored.lane,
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

    return {
      statusCode: 202,
      body: {
        accepted: true,
        delivery: 'parked-offline',
        parked: true,
        seq: stored.seq,
        lane: stored.lane,
      },
    };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? '/', 'http://localhost');
      const pathname = url.pathname;
      const ipKey = getClientIpKey(req);
      const isWriteOp =
        req.method === 'POST' &&
        (pathname.startsWith('/api/v1/ledger/') ||
          pathname.startsWith('/api/v1/pairing/') ||
          pathname === '/api/v1/relay/frame' ||
          pathname === '/api/v1/passes/register' ||
          pathname === '/api/v1/prekeys/publish' ||
          pathname === '/api/v1/presence/heartbeat' ||
          pathname === '/api/v1/blobs' ||
          pathname === '/api/v1/peers/announce');
      if (checkRateLimit(ipKey, isWriteOp)) {
        return sendJson(res, 429, { error: 'Rate limit exceeded' });
      }

      if (req.method === 'GET' && (pathname === '/org' || pathname === '/org/')) {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': ORG_PORTAL_CSP,
          ...BASE_SECURITY_HEADERS,
        });
        res.end(ORG_PORTAL_HTML);
        return;
      }

      if (req.method === 'GET' && pathname === '/org/portal.js') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          ...BASE_SECURITY_HEADERS,
        });
        res.end(ORG_PORTAL_BUNDLE_JS);
        return;
      }

      if (req.method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          protocol: 'FSMP',
          version: '0.8.0',
          role: 'seed-ledger-zk-relay',
          zeroKnowledge: true,
          claimPowBits,
          stampPowBits,
          frameSizeBytes: FRAME_SIZE,
          blobChunkBytes: BLOB_CHUNK_SIZE,
          merkleRoot: merkleState.rootHex,
          peerCount: knownPeers.size,
          liveCutThroughCount,
          onlinePresenceCount: presenceMap.size,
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
        const safePeer = await assertSafeEndpointUrl(cleanUrl);
        if (knownPeers.size >= MAX_KNOWN_PEERS && !knownPeers.has(safePeer)) {
          return sendJson(res, 429, { error: 'Peer capacity reached' });
        }
        const probe = await safeFetch(`${safePeer}/health`, {
          timeoutMs: 4000,
          maxBytes: 128 * 1024,
        });
        if (!probe.ok) {
          return sendJson(res, 400, { error: 'Peer health probe failed' });
        }
        const h = await probe.json();
        if (h.protocol !== 'FSMP') {
          return sendJson(res, 400, { error: 'Target is not an FSMP relay' });
        }
        knownPeers.add(safePeer);
        syncWithPeer(safePeer).catch(() => {});
        return sendJson(res, 200, { peers: [...knownPeers] });
      }

      if (req.method === 'GET' && pathname === '/api/v1/ledger/export') {
        return sendJson(res, 200, {
          merkleRoot: merkleState.rootHex,
          sth: storage.getKtSth(),
          orgs: storage.getOrgs().map((r) => r.orgClaim),
          orgRevocations: storage.getOrgRevocations(),
          claims: storage.getClaims().map((r) => r.claim),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/ledger/org-claim') {
        const body = await readJson(req, 16 * 1024);
        let verifiedDnsAnchor = null;
        if (typeof body.org === 'string' && body.org.includes('.')) {
          try {
            verifiedDnsAnchor = await resolveDomainOrgAnchor(normalizeOrgName(body.org));
          } catch {}
        }
        const { changed, normalizedOrgClaim, claimHashHex, anchorTier } = importExternalOrgClaim(
          body,
          { verifiedDnsAnchor },
        );
        if (changed) {
          gossipOrgClaimToPeers(normalizedOrgClaim);
        }
        return sendJson(res, 200, {
          status: 'registered',
          org: normalizedOrgClaim.org,
          orgRootPkHex: normalizedOrgClaim.orgRootPkHex,
          claimHashHex,
          anchorTier: anchorTier || 'sovereign-pow',
          sth: storage.getKtSth(),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/ledger/org-verify-dns') {
        const body = await readJson(req, 8 * 1024);
        const org = normalizeOrgName(body.org);
        if (!org.includes('.')) {
          return sendJson(res, 400, {
            error: 'DNS/.well-known verification requires a domain-formatted org (e.g. acme.example)',
          });
        }
        const orgRecord = storage.getOrg(org);
        if (!orgRecord) {
          return sendJson(res, 404, { error: 'Organization not found' });
        }
        const anchor = await resolveDomainOrgAnchor(org);
        if (!anchor) {
          return sendJson(res, 404, {
            error: `No _fsmp-org.${org} / _fsmp.${org} TXT record or https://${org}/.well-known/fsmp-org.json anchor found`,
          });
        }
        if (anchor.orgRootPkHex !== orgRecord.orgClaim.orgRootPkHex.toLowerCase()) {
          return sendJson(res, 403, {
            error: 'DNS/.well-known anchor orgRootPkHex does not match registered org root key',
          });
        }
        storage.putOrg({
          ...orgRecord,
          anchorTier: 'dns-verified',
          anchorMethod: anchor.method,
          updatedAtMs: Date.now(),
        });
        storage.appendKtEntry({
          entryType: 'org_dns_verified',
          subject: `org:${org}`,
          pkHex: anchor.orgRootPkHex,
          claimHashHex: orgRecord.claimHashHex,
          epoch: orgRecord.orgClaim.epoch,
          timestampMs: Date.now(),
        });
        return sendJson(res, 200, {
          org,
          anchorTier: 'dns-verified',
          method: anchor.method,
          sth: storage.getKtSth(),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/ledger/org-revoke') {
        const body = await readJson(req, 16 * 1024);
        const { changed, rev, evicted } = importExternalOrgRevocation(body);
        if (changed) {
          gossipOrgRevocationToPeers(rev);
        }
        return sendJson(res, 200, {
          status: 'revoked',
          address: rev.address,
          minValidEpoch: rev.minValidEpoch,
          evicted,
          merkleRoot: merkleState.rootHex,
          sth: storage.getKtSth(),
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
          anchorTier: record.anchorTier || 'sovereign-pow',
          anchorMethod: record.anchorMethod || null,
          sth: storage.getKtSth(),
          ktProof: storage.getKtInclusionProofForSubject(`org:${org}`),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/ledger/claim') {
        const body = await readJson(req, 64 * 1024);
        const { changed, normalizedClaim, claimHashHex } = importExternalClaim(body);
        if (changed) {
          gossipClaimToPeers(normalizedClaim);
        }

        return sendJson(res, 200, {
          status: 'registered',
          address: normalizedClaim.address,
          claimHashHex,
          merkleRoot: merkleState.rootHex,
          proof: merkleState.proofs.get(normalizedClaim.address),
          sth: storage.getKtSth(),
          ktProof: storage.getKtInclusionProofForSubject(normalizedClaim.address),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/ledger/heartbeat') {
        const body = await readJson(req, 16 * 1024);
        const addr = normalizeAddress(body.address);
        if (addr.startsWith('o:')) {
          const rev = storage.getOrgRevocation(addr);
          const existingCheck = storage.getClaim(addr);
          if (
            rev &&
            (!existingCheck ||
              existingCheck.claim.epoch < rev.minValidEpoch ||
              (rev.revokedEd25519PkHex &&
                existingCheck.claim.ed25519PkHex === rev.revokedEd25519PkHex.toLowerCase()) ||
              storage.isMailboxKeyRevoked(existingCheck.claim.ed25519PkHex))
          ) {
            return sendJson(res, 403, { error: 'Mailbox has been revoked by organization authority' });
          }
        }
        const existing = storage.getClaim(addr);
        if (!existing) {
          return sendJson(res, 404, { error: 'Address not registered' });
        }
        const now = Date.now();
        const tsNum = Number(body.timestampMs);
        if (!Number.isFinite(tsNum) || Math.abs(now - tsNum) > 300_000) {
          return sendJson(res, 401, { error: 'Heartbeat timestamp outside +-5m window' });
        }
        if (
          !verifyHeartbeatSignature(
            addr,
            existing.claim.epoch,
            tsNum,
            body.sigHex,
            existing.claim.ed25519PkHex,
          )
        ) {
          return sendJson(res, 401, { error: 'Invalid heartbeat signature' });
        }
        const hbReplayKey = `hb:${String(body.sigHex).toLowerCase()}`;
        if (seenAuthSigs.has(hbReplayKey)) {
          return sendJson(res, 401, { error: 'Heartbeat signature replay detected' });
        }
        if (seenAuthSigs.size >= MAX_SEEN_AUTH_SIGS) {
          const oldestSig = seenAuthSigs.keys().next().value;
          if (oldestSig !== undefined) seenAuthSigs.delete(oldestSig);
        }
        seenAuthSigs.set(hbReplayKey, now + 10 * 60_000);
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
          sth: storage.getKtSth(),
          ktProof: storage.getKtInclusionProofForSubject(addr),
        });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/ledger/bucket/')) {
        const prefix = pathname.slice('/api/v1/ledger/bucket/'.length).toLowerCase();
        if (!/^[0-9a-f]{1,4}$/.test(prefix)) {
          return sendJson(res, 400, { error: 'Prefix must be 1..4 hex chars (up to 16-bit bucket)' });
        }
        const sth = storage.getKtSth();
        const entries = storage.getClaimsByAddressHashPrefix(prefix).map((r) => ({
          claim: r.claim,
          claimHashHex: r.claimHashHex,
          proof: merkleState.proofs.get(r.claim.address),
          ktProof: storage.getKtInclusionProofForSubject(r.claim.address),
        }));
        return sendJson(res, 200, {
          prefix,
          merkleRoot: merkleState.rootHex,
          sth,
          entries,
        });
      }

      if (req.method === 'GET' && pathname === '/api/v1/kt/sth') {
        return sendJson(res, 200, storage.getKtSth());
      }

      if (req.method === 'GET' && pathname === '/api/v1/kt/consistency') {
        const fromSize = Number(url.searchParams.get('from') ?? '0');
        const toParam = url.searchParams.get('to');
        const toSize = toParam !== null ? Number(toParam) : storage.ktLeaves.length;
        const cons = storage.getKtConsistencyProof(fromSize, toSize);
        return sendJson(res, 200, {
          ...cons,
          sth: storage.getKtSth(),
        });
      }

      if (req.method === 'GET' && pathname === '/api/v1/kt/entries') {
        const start = Number(url.searchParams.get('start') ?? '0');
        const limit = Number(url.searchParams.get('limit') ?? '100');
        return sendJson(res, 200, {
          treeSize: storage.ktLeaves.length,
          entries: storage.getKtEntries(start, limit),
          sth: storage.getKtSth(),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/prekeys/publish') {
        const body = await readJson(req, 256 * 1024);
        if (!/^[0-9a-fA-F]{64}$/.test(body.mailboxTagHex ?? '')) {
          return sendJson(res, 400, { error: 'Invalid mailboxTagHex' });
        }
        const tag = body.mailboxTagHex.toLowerCase();
        const oneTimeRaw = Array.isArray(body.oneTimePrekeys) ? body.oneTimePrekeys : [];
        if (oneTimeRaw.length > 64) {
          return sendJson(res, 400, { error: 'Too many one-time prekeys in single upload' });
        }
        const scopeParts = [
          body.signedPrekey ? `s:${body.signedPrekey.prekeyId}:${body.signedPrekey.x25519PkHex}` : 'none',
          ...oneTimeRaw.map((k) => `${k?.prekeyId}:${k?.x25519PkHex}`),
        ];
        const scope = bytesToHex(blake3(Buffer.from(scopeParts.join(','), 'utf8')));
        requireTagAuth(extractAuthFromReq(req, body), 'prekeys_publish', tag, scope, true, true);

        const claims = storage.getClaimsByMailboxTag(tag);
        const now = Date.now();
        const verifiedSigned = body.signedPrekey
          ? verifyPrekeyRecord(
              { ...body.signedPrekey, kind: 'signed' },
              tag,
              claims,
              now,
            )
          : null;
        const verifiedOtk = oneTimeRaw.map((k) =>
          verifyPrekeyRecord({ ...k, kind: 'one-time' }, tag, claims, now),
        );
        const remainingOneTimeCount = storage.publishPrekeys(
          tag,
          verifiedSigned,
          verifiedOtk,
          now,
        );
        return sendJson(res, 200, { ok: true, remainingOneTimeCount });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/prekeys/fetch/')) {
        const tag = pathname.slice('/api/v1/prekeys/fetch/'.length).toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(tag)) {
          return sendJson(res, 400, { error: 'mailboxTagHex must be 64 hex characters' });
        }
        const now = Date.now();
        const otkRateKey = `${ipKey}:${tag}`;
        let otkBucket = prekeyOtkRateMap.get(otkRateKey);
        if (!otkBucket || now - otkBucket.windowStart >= OTK_FETCH_WINDOW_MS) {
          if (!otkBucket && prekeyOtkRateMap.size >= MAX_PREKEY_RATE_ENTRIES) {
            const oldestKey = prekeyOtkRateMap.keys().next().value;
            if (oldestKey !== undefined) prekeyOtkRateMap.delete(oldestKey);
          }
          otkBucket = { windowStart: now, count: 0 };
          prekeyOtkRateMap.set(otkRateKey, otkBucket);
        }
        otkBucket.count++;
        const allowOneTimePop = otkBucket.count <= maxOtkPopsPerWindow;
        const bundle = storage.fetchPrekeyBundle(tag, now, { allowOneTimePop });
        return sendJson(res, 200, {
          mailboxTagHex: tag,
          ...bundle,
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
        const tag = body.mailboxTagHex.toLowerCase();
        const scope = bytesToHex(blake3(Buffer.from(valid.join(','), 'utf8')));
        requireTagAuth(extractAuthFromReq(req, body), 'passes_register', tag, scope, true, true);
        storage.registerPasses(tag, valid);
        return sendJson(res, 200, { registered: valid.length });
      }

      if (req.method === 'POST' && pathname === '/api/v1/presence/heartbeat') {
        const body = await readJson(req, 16 * 1024);
        if (!/^[0-9a-fA-F]{64}$/.test(body.mailboxTagHex ?? '')) {
          return sendJson(res, 400, { error: 'Invalid mailboxTagHex' });
        }
        const tag = body.mailboxTagHex.toLowerCase();
        const rawEp =
          typeof body.directEndpoint === 'string' && body.directEndpoint.trim()
            ? body.directEndpoint.trim()
            : null;
        requireTagAuth(
          extractAuthFromReq(req, body),
          'presence_heartbeat',
          tag,
          rawEp ?? '',
          true,
          true,
        );
        const cleanEp = rawEp ? await assertSafeEndpointUrl(rawEp) : null;
        const now = Date.now();
        const expiresAtMs = now + 90_000;
        if (!presenceMap.has(tag) && presenceMap.size >= MAX_PRESENCE_ENTRIES) {
          const oldestTag = presenceMap.keys().next().value;
          if (oldestTag !== undefined) presenceMap.delete(oldestTag);
        } else if (presenceMap.has(tag)) {
          presenceMap.delete(tag);
        }
        presenceMap.set(tag, { directEndpoint: cleanEp, updatedAtMs: now, expiresAtMs });
        return sendJson(res, 200, { ok: true, directEndpoint: cleanEp, expiresAtMs });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/presence/')) {
        const tag = pathname.slice('/api/v1/presence/'.length).toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(tag)) {
          return sendJson(res, 400, { error: 'mailboxTagHex must be 64 hex characters' });
        }
        const now = Date.now();
        const pres = presenceMap.get(tag);
        const presActive = pres && pres.expiresAtMs > now;
        if (pres && !presActive) presenceMap.delete(tag);
        const hasLive = (liveWaiters.get(tag)?.size ?? 0) > 0;
        return sendJson(res, 200, {
          mailboxTagHex: tag,
          online: Boolean(presActive || hasLive),
          directEndpoint: presActive ? pres.directEndpoint : null,
          liveRelayReady: hasLive,
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/relay/frame') {
        const buf = await readBinary(req, FRAME_SIZE + 1);
        if (buf.length !== FRAME_SIZE) {
          return sendJson(res, 400, {
            error: `FSMP02 requires strictly ${FRAME_SIZE} bytes; received ${buf.length}`,
          });
        }
        const result = await admitAndDeliverFrame(new Uint8Array(buf));
        return sendJson(res, result.statusCode, result.body);
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/relay/pull/')) {
        const tag = pathname.slice('/api/v1/relay/pull/'.length).toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(tag)) {
          return sendJson(res, 400, { error: 'mailboxTagHex must be 64 hex characters' });
        }
        const rawAfter = Number(url.searchParams.get('after') ?? '0');
        const safeAfter = Number.isFinite(rawAfter) ? rawAfter : 0;
        requireTagAuth(extractAuthFromReq(req), 'relay_pull', tag, String(safeAfter), false);
        const frames = storage.pullFrames(tag, safeAfter);
        const nextCursor = frames.length > 0 ? frames[frames.length - 1].seq : safeAfter;
        return sendJson(res, 200, { mailboxTagHex: tag, nextCursor, frames });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/relay/live/')) {
        const tag = pathname.slice('/api/v1/relay/live/'.length).toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(tag)) {
          return sendJson(res, 400, { error: 'mailboxTagHex must be 64 hex characters' });
        }
        requireTagAuth(extractAuthFromReq(req), 'relay_live', tag, 'live', false);

        const parked = storage.pullFrames(tag, 0, 32);
        if (parked.length > 0) {
          return sendJson(res, 200, { mailboxTagHex: tag, mode: 'parked', frames: parked });
        }

        if (!acquireStream(ipKey)) {
          return sendJson(res, 429, { error: 'Too many concurrent live streams from this IP' });
        }

        const reqTimeout = Number(url.searchParams.get('timeoutMs') ?? '15000');
        const timeoutMs = Number.isFinite(reqTimeout)
          ? Math.max(1000, Math.min(25_000, reqTimeout))
          : 15_000;

        if (!liveWaiters.has(tag)) liveWaiters.set(tag, new Set());
        const waiters = liveWaiters.get(tag);
        if (waiters.size >= MAX_LIVE_WAITERS_PER_TAG) {
          const oldestWaiter = waiters.values().next().value;
          if (oldestWaiter) {
            waiters.delete(oldestWaiter);
            oldestWaiter.cleanup?.();
            if (!oldestWaiter.res.writableEnded && !oldestWaiter.res.destroyed) {
              try {
                sendJson(oldestWaiter.res, 200, { mailboxTagHex: tag, mode: 'idle', frames: [] });
              } catch {}
            }
          }
        }
        let streamReleased = false;
        const cleanup = () => {
          clearTimeout(waiter.timer);
          if (!streamReleased) {
            streamReleased = true;
            releaseStream(ipKey);
          }
        };
        const waiter = { res, timer: null, cleanup };
        waiter.timer = setTimeout(() => {
          waiters.delete(waiter);
          if (waiters.size === 0) liveWaiters.delete(tag);
          cleanup();
          if (!res.writableEnded && !res.destroyed) {
            sendJson(res, 200, { mailboxTagHex: tag, mode: 'idle', frames: [] });
          }
        }, timeoutMs);
        waiter.timer.unref?.();
        waiters.add(waiter);

        req.on('close', () => {
          waiters.delete(waiter);
          if (waiters.size === 0) liveWaiters.delete(tag);
          cleanup();
        });
        return;
      }

      if (req.method === 'POST' && pathname === '/api/v1/relay/ack') {
        const body = await readJson(req, 64 * 1024);
        if (!/^[0-9a-fA-F]{64}$/.test(body.mailboxTagHex ?? '')) {
          return sendJson(res, 400, { error: 'Invalid mailboxTagHex' });
        }
        const tag = body.mailboxTagHex.toLowerCase();
        const sortedSeqs = Array.isArray(body.seqs)
          ? [...new Set(body.seqs.map(Number).filter((n) => Number.isInteger(n) && n > 0))].sort(
              (a, b) => a - b,
            )
          : [];
        const cleanTokens = Array.isArray(body.liveTokens)
          ? body.liveTokens.filter((t) => typeof t === 'string' && /^[0-9a-fA-F]{32}$/.test(t))
          : [];
        const scope = `${sortedSeqs.join(',')}|${cleanTokens.join(',')}`;
        requireTagAuth(extractAuthFromReq(req, body), 'relay_ack', tag, scope, true);

        let ackedLive = 0;
        for (const tok of cleanTokens) {
          const entry = pendingLiveAcks.get(tok.toLowerCase());
          if (entry && entry.tag === tag) {
            clearTimeout(entry.timer);
            pendingLiveAcks.delete(tok.toLowerCase());
            entry.resolve(true);
            ackedLive++;
          }
        }
        const deletedParked = storage.ackFrames(tag, sortedSeqs);
        return sendJson(res, 200, { ok: true, ackedLive, deletedParked });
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
        const uploaderHash = getClientIpKey(req).slice(0, 16);
        storage.putBlob(locatorHex, chunk, uploaderHash);
        return sendJson(res, 201, { locatorId: locatorHex, size: BLOB_CHUNK_SIZE });
      }

      if (req.method === 'POST' && pathname === '/api/v1/pairing/init') {
        const body = await readJson(req, 16 * 1024);
        const sessionIdHex = String(body.sessionIdHex ?? '').trim().toLowerCase();
        const xwingPkHex = String(body.xwingPkHex ?? '').trim().toLowerCase();
        const writeTokenCommitHex = String(body.writeTokenCommitHex ?? '').trim().toLowerCase();
        const readTokenCommitHex = String(body.readTokenCommitHex ?? '').trim().toLowerCase();
        if (
          !/^[0-9a-f]{32}$/.test(sessionIdHex) ||
          !/^[0-9a-f]{2432}$/.test(xwingPkHex) ||
          !/^[0-9a-f]{64}$/.test(writeTokenCommitHex) ||
          !/^[0-9a-f]{64}$/.test(readTokenCommitHex)
        ) {
          return sendJson(res, 400, { error: 'Malformed pairing init fields' });
        }
        const now = Date.now();
        for (const [sid, s] of pairingSessions.entries()) {
          if (s.expiresAtMs <= now) pairingSessions.delete(sid);
        }
        if (pairingSessions.has(sessionIdHex)) {
          return sendJson(res, 409, { error: 'Pairing session ID already exists' });
        }
        if (pairingSessions.size >= MAX_PAIRING_SESSIONS) {
          return sendJson(res, 429, { error: 'Pairing session capacity reached; retry shortly' });
        }
        const expiresAtMs = now + PAIRING_TTL_MS;
        pairingSessions.set(sessionIdHex, {
          xwingPkHex,
          writeTokenCommitHex,
          readTokenCommitHex,
          expiresAtMs,
          envelope: null,
        });
        return sendJson(res, 201, { sessionIdHex, expiresAtMs });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/pairing/')) {
        const sessionIdHex = pathname.slice('/api/v1/pairing/'.length).trim().toLowerCase();
        if (!/^[0-9a-f]{32}$/.test(sessionIdHex)) {
          return sendJson(res, 400, { error: 'Invalid pairing session ID' });
        }
        const entry = pairingSessions.get(sessionIdHex);
        if (!entry || Date.now() > entry.expiresAtMs) {
          if (entry) pairingSessions.delete(sessionIdHex);
          return sendJson(res, 404, { error: 'Pairing session not found or expired' });
        }
        return sendJson(res, 200, {
          sessionIdHex,
          xwingPkHex: entry.xwingPkHex,
          fulfilled: Boolean(entry.envelope),
          expiresAtMs: entry.expiresAtMs,
        });
      }

      if (req.method === 'POST' && pathname.startsWith('/api/v1/pairing/') && pathname.endsWith('/fulfill')) {
        const inner = pathname.slice('/api/v1/pairing/'.length, -'/fulfill'.length).trim().toLowerCase();
        if (!/^[0-9a-f]{32}$/.test(inner)) {
          return sendJson(res, 400, { error: 'Invalid pairing session ID' });
        }
        const entry = pairingSessions.get(inner);
        if (!entry || Date.now() > entry.expiresAtMs) {
          if (entry) pairingSessions.delete(inner);
          return sendJson(res, 404, { error: 'Pairing session not found or expired' });
        }
        if (entry.envelope) {
          return sendJson(res, 409, { error: 'Pairing session already fulfilled' });
        }
        const body = await readJson(req, 64 * 1024);
        const writeTokenHex = String(body.writeTokenHex ?? '').trim().toLowerCase();
        const kemCtHex = String(body.kemCtHex ?? '').trim().toLowerCase();
        const nonceHex = String(body.nonceHex ?? '').trim().toLowerCase();
        const ciphertextHex = String(body.ciphertextHex ?? '').trim().toLowerCase();
        if (
          !/^[0-9a-f]{64}$/.test(writeTokenHex) ||
          !/^[0-9a-f]{2240}$/.test(kemCtHex) ||
          !/^[0-9a-f]{48}$/.test(nonceHex) ||
          !/^[0-9a-f]{32,98304}$/.test(ciphertextHex) ||
          ciphertextHex.length % 2 !== 0
        ) {
          return sendJson(res, 400, { error: 'Malformed pairing fulfill payload' });
        }
        const actualCommit = bytesToHex(blake3(hexToBytes(writeTokenHex)));
        if (!constantTimeHexEq(actualCommit, entry.writeTokenCommitHex)) {
          return sendJson(res, 401, { error: 'Invalid pairing write token' });
        }
        entry.envelope = { kemCtHex, nonceHex, ciphertextHex };
        return sendJson(res, 200, { ok: true });
      }

      if (req.method === 'POST' && pathname.startsWith('/api/v1/pairing/') && pathname.endsWith('/consume')) {
        const inner = pathname.slice('/api/v1/pairing/'.length, -'/consume'.length).trim().toLowerCase();
        if (!/^[0-9a-f]{32}$/.test(inner)) {
          return sendJson(res, 400, { error: 'Invalid pairing session ID' });
        }
        const entry = pairingSessions.get(inner);
        if (!entry || Date.now() > entry.expiresAtMs) {
          if (entry) pairingSessions.delete(inner);
          return sendJson(res, 404, { error: 'Pairing session not found or expired' });
        }
        const body = await readJson(req, 4 * 1024);
        const readTokenHex = String(body.readTokenHex ?? '').trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(readTokenHex)) {
          return sendJson(res, 400, { error: 'Malformed pairing readTokenHex' });
        }
        const actualCommit = bytesToHex(blake3(hexToBytes(readTokenHex)));
        if (!constantTimeHexEq(actualCommit, entry.readTokenCommitHex)) {
          return sendJson(res, 401, { error: 'Invalid pairing read token' });
        }
        if (!entry.envelope) {
          return sendJson(res, 200, { status: 'pending', expiresAtMs: entry.expiresAtMs });
        }
        const env = entry.envelope;
        pairingSessions.delete(inner);
        return sendJson(res, 200, { status: 'ready', ...env });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/blobs/')) {
        const locatorHex = pathname.slice('/api/v1/blobs/'.length).toLowerCase();
        const data = storage.getBlob(locatorHex);
        if (!data) return sendJson(res, 404, { error: 'Blob not found' });
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(data.length),
          ...BASE_SECURITY_HEADERS,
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

  const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 32 * 1024 });
  wss.on('connection', (ws, req) => {
    const wsIpKey = getClientIpKey(req);
    if (!acquireStream(wsIpKey)) {
      ws.close(1008, 'Too many concurrent streams');
      return;
    }
    let wsReleased = false;
    const releaseWsStream = () => {
      if (!wsReleased) {
        wsReleased = true;
        releaseStream(wsIpKey);
      }
      unsubscribeSocket(ws);
    };

    ws.on('message', async (raw) => {
      try {
        const msg = JSON.parse(raw.toString('utf8'));
        if (checkRateLimit(wsIpKey, msg?.action === 'frame')) {
          ws.send(JSON.stringify({ type: 'error', code: 429, error: 'Rate limit exceeded' }));
          return;
        }
        if (msg.action === 'subscribe') {
          const items = Array.isArray(msg.subscriptions)
            ? msg.subscriptions
            : msg.mailboxTagHex
              ? [msg]
              : [];
          if (items.length === 0) {
            ws.send(
              JSON.stringify({
                type: 'error',
                code: 401,
                error: 'Unauthorized subscribe: signed ownership proof required',
              }),
            );
            return;
          }
          if (items.length > 32) {
            throw Object.assign(new Error('Too many subscriptions in single request (max 32)'), {
              statusCode: 400,
            });
          }
          const authedTags = [];
          for (const sub of items) {
            const tag = String(sub.mailboxTagHex ?? '').toLowerCase();
            if (!/^[0-9a-f]{64}$/.test(tag)) {
              throw Object.assign(new Error('Invalid mailboxTagHex'), { statusCode: 400 });
            }
            requireTagAuth(
              { pkHex: sub.authPkHex, tsMs: sub.authTsMs, sigHex: sub.authSigHex },
              'ws_subscribe',
              tag,
              tag,
              true,
            );
            authedTags.push(tag);
          }
          subscribeSocket(ws, authedTags);
          ws.send(JSON.stringify({ type: 'subscribed', count: authedTags.length }));
        } else if (msg.action === 'frame' && typeof msg.dataBase64 === 'string') {
          const frameBytes = new Uint8Array(Buffer.from(msg.dataBase64, 'base64'));
          const result = await admitAndDeliverFrame(frameBytes);
          ws.send(JSON.stringify({ type: 'ack', ...result.body }));
        }
      } catch (err) {
        ws.send(JSON.stringify({ type: 'error', code: err.statusCode ?? 400, error: err.message }));
      }
    });
    ws.on('close', releaseWsStream);
    ws.on('error', releaseWsStream);
  });

  const pruneInterval = setInterval(() => {
    const res = storage.pruneExpired();
    if (res.expiredClaims > 0) refreshMerkle();
    const now = Date.now();
    const cutoff = now - 20_000;
    for (const [ip, b] of ipWindowMap.entries()) {
      if (b.windowStart < cutoff) ipWindowMap.delete(ip);
    }
    for (const [sig, exp] of seenAuthSigs.entries()) {
      if (exp <= now) seenAuthSigs.delete(sig);
    }
    for (const [tag, pres] of presenceMap.entries()) {
      if (pres.expiresAtMs <= now) presenceMap.delete(tag);
    }
    for (const [sid, p] of pairingSessions.entries()) {
      if (p.expiresAtMs <= now) pairingSessions.delete(sid);
    }
    for (const [key, b] of prekeyOtkRateMap.entries()) {
      if (now - b.windowStart >= OTK_FETCH_WINDOW_MS) prekeyOtkRateMap.delete(key);
    }
  }, 10 * 60_000);
  pruneInterval.unref();

  if (knownPeers.size > 0) {
    syncWithPeersOnce().catch(() => {});
  }
  const syncInterval = setInterval(() => {
    if (knownPeers.size > 0) {
      syncWithPeersOnce().catch(() => {});
    }
  }, 20_000);
  syncInterval.unref();

  server.on('close', () => {
    clearInterval(pruneInterval);
    clearInterval(syncInterval);
    for (const set of liveWaiters.values()) {
      for (const w of set) {
        clearTimeout(w.timer);
        if (!w.res.writableEnded && !w.res.destroyed) {
          try {
            w.res.end();
          } catch {}
        }
      }
    }
    liveWaiters.clear();
    for (const entry of pendingLiveAcks.values()) {
      clearTimeout(entry.timer);
      entry.resolve(false);
    }
    pendingLiveAcks.clear();
    pairingSessions.clear();
    storage.close();
  });

  return { server, wss, storage, syncWithPeersOnce, knownPeers };
}

function sendJson(res, status, obj) {
  const payload = Buffer.from(JSON.stringify(obj), 'utf8');
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': String(payload.length),
    ...BASE_SECURITY_HEADERS,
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
