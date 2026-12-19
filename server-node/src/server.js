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
  computeDomainCommitHash,
  computeFrameStampHash,
  hasLeadingZeroBits,
  hexToBytes,
  hrwRankRelays,
  ipSubnetKey,
  isPrivateOrLoopbackIp,
  normalizeAddress,
  normalizeDomainName,
  parseDomainName,
  parseFrameHeader,
  parseFsmpAddress,
  verifyAddressRedirect,
  verifyCdsGenesisBind,
  verifyClaimSignatureAndPow,
  verifyDomainDnsProof,
  verifyDomainMailboxRevocation,
  verifyDomainRootClaim,
  verifyHeartbeatSignature,
  verifyKtConsistencyProof,
  verifyKtSth,
  verifyOrgDelegationCert,
  verifyPrekeyRecord,
  verifyRelayAuthSignature,
  verifyEd25519Strict,
} from './crypto.js';
import { ORG_PORTAL_BUNDLE_JS, ORG_PORTAL_HTML } from './org-portal.js';
import { SETUP_PORTAL_CSP, SETUP_PORTAL_HTML } from './setup-portal.js';
import { RelayStorage } from './storage.js';
import {
  generateReadableProposals,
  isValidTag4,
  startVanityMiningJob,
  validateOpenBaseForVanity,
} from './vanity.js';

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
const DEFAULT_MIRROR_K = 5;

export const BOOTSTRAP_SEED_SLOT_CAPACITY = 8;
export const DEFAULT_BOOTSTRAP_RELAYS = Object.freeze([
  'https://fsmp.costadelgrillo.com',
  'https://fsmp.narrasite.com',
  // Slots 3..8 reserved for community seed expansion across continents (eu, na, sa, ap, af, oc)
]);
export const VALID_MACRO_REGIONS = new Set(['eu', 'na', 'sa', 'ap', 'af', 'oc']);

export function normalizeMacroRegion(raw) {
  const r = String(raw || '').trim().toLowerCase();
  return VALID_MACRO_REGIONS.has(r) ? r : 'unknown';
}

/**
 * Small-World peer selector: picks the `nearestCount` lowest-RTT healthy relays
 * across distinct /24 (or host) subnets, plus 1 fastest healthy relay for every
 * other known macro-region/continent (`eu|na|sa|ap|af|oc`).
 */
export function selectSmallWorldPeers(peerRecords, { nearestCount = 3 } = {}) {
  const list = (Array.isArray(peerRecords) ? peerRecords : []).map((p) => ({
    url: p.url,
    rttMs: Number.isFinite(p.rttMs) ? Number(p.rttMs) : null,
    region: normalizeMacroRegion(p.region),
    subnetKey: p.subnetKey || null,
    healthy: p.healthy !== false,
    relayPkHex: p.relayPkHex || null,
  }));

  const measured = list
    .filter((p) => p.healthy && p.rttMs !== null)
    .sort((a, b) => a.rttMs - b.rttMs || a.url.localeCompare(b.url));
  const unprobed = list
    .filter((p) => p.healthy && p.rttMs === null)
    .sort((a, b) => a.url.localeCompare(b.url));

  const selected = [];
  const selectedUrls = new Set();
  const usedSubnets = new Set();
  const coveredRegions = new Set();

  // Pass 1a: Nearest distinct-subnet peers
  for (const p of measured) {
    if (selected.length >= nearestCount) break;
    if (p.subnetKey && usedSubnets.has(p.subnetKey)) continue;
    selected.push({ ...p, role: 'nearest' });
    selectedUrls.add(p.url);
    if (p.subnetKey) usedSubnets.add(p.subnetKey);
    if (p.region !== 'unknown') coveredRegions.add(p.region);
  }
  // Pass 1b: Fill remaining nearest slots if fewer than nearestCount distinct subnets exist
  for (const p of measured) {
    if (selected.length >= nearestCount) break;
    if (selectedUrls.has(p.url)) continue;
    selected.push({ ...p, role: 'nearest' });
    selectedUrls.add(p.url);
    if (p.region !== 'unknown') coveredRegions.add(p.region);
  }

  // Pass 2: 1 fastest healthy peer per uncovered known macro-region / continent
  for (const p of measured) {
    if (selectedUrls.has(p.url) || p.region === 'unknown' || coveredRegions.has(p.region)) {
      continue;
    }
    selected.push({ ...p, role: 'continent-bridge' });
    selectedUrls.add(p.url);
    coveredRegions.add(p.region);
  }

  // Pass 3: Unprobed fallback so fresh bootstrap/discovered peers get measured immediately
  for (const p of unprobed) {
    if (selected.length >= nearestCount) break;
    if (selectedUrls.has(p.url)) continue;
    selected.push({ ...p, role: 'nearest' });
    selectedUrls.add(p.url);
  }

  const remaining = list.filter((p) => !selectedUrls.has(p.url));
  return {
    selected,
    orderedAll: [...selected.map((p) => p.url), ...remaining.map((p) => p.url)],
  };
}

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
  const domainPowBits = Number(
    options.domainPowBits ?? process.env.FSMP_DOMAIN_POW_BITS ?? claimPowBits + 2,
  );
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
  const requireDomainCommit = Boolean(
    options.requireDomainCommit ?? process.env.FSMP_REQUIRE_DOMAIN_COMMIT === '1',
  );
  const domainProbationMs = Number(
    options.domainProbationMs ??
      process.env.FSMP_DOMAIN_PROBATION_MS ??
      (allowPrivatePeers ? 0 : MS_PER_DAY),
  );
  const freezeOfflineMs = Number(
    options.freezeOfflineMs ?? process.env.FSMP_DOMAIN_FREEZE_MS ?? 7 * MS_PER_DAY,
  );
  const emptyPruneMs = Number(
    options.emptyPruneMs ?? process.env.FSMP_DOMAIN_EMPTY_PRUNE_MS ?? 7 * MS_PER_DAY,
  );
  const maxOtkPopsPerWindow = Number(
    options.maxOtkPopsPerWindow ??
      process.env.FSMP_MAX_OTK_POPS_PER_WINDOW ??
      DEFAULT_MAX_OTK_POPS_PER_WINDOW,
  );

  let labDnsMap = null;
  if (allowPrivatePeers && process.env.FSMP_LAB_DNS_TXT_JSON) {
    try {
      const parsed = JSON.parse(process.env.FSMP_LAB_DNS_TXT_JSON);
      if (parsed && typeof parsed === 'object') {
        labDnsMap = {};
        for (const [k, v] of Object.entries(parsed)) {
          labDnsMap[String(k).trim().toLowerCase().replace(/\.fsmp$/, '')] = String(v);
        }
      }
    } catch {}
  }

  const dnsTxtResolver =
    options.dnsTxtResolver ??
    (async (domain) => {
      const clean = String(domain || '').trim().toLowerCase().replace(/\.fsmp$/, '');
      if (allowPrivatePeers && labDnsMap && labDnsMap[clean]) {
        return [[labDnsMap[clean]]];
      }
      return dns.promises.resolveTxt(`_fsmp.${clean}`);
    });
  const wellKnownFetcher =
    options.wellKnownFetcher ??
    (async (domain) => {
      const res = await safeFetch(`https://${domain}/.well-known/fsmp-domain.json`, {
        timeoutMs: 4000,
        maxBytes: 64 * 1024,
      });
      if (!res.ok) return null;
      return res.json();
    });

  const storage = new RelayStorage(dataDir, { ...options, claimPowBits, domainPowBits });
  storage.pruneExpired();

  const requireInitialSetup = Boolean(
    options.requireInitialSetup ??
      (process.env.FSMP_REQUIRE_SETUP
        ? process.env.FSMP_REQUIRE_SETUP !== '0'
        : !allowPrivatePeers),
  );
  if (requireInitialSetup && !storage.isSetupCompleted()) {
    const setupTok = storage.ensureSetupToken();
    if (!options.quietSetupBanner) {
      console.log('==================================================================');
      console.log('FSMP FIRST-INSTALL CDS-RELAY SETUP REQUIRED');
      console.log(`  Web Wizard:  ${selfUrl || 'http://127.0.0.1:7700'}/setup`);
      console.log(`  CLI Wizard:  npm --prefix server-node run setup -- --data-dir "${storage.dataDir}"`);
      console.log(`  Setup Token: ${setupTok}`);
      console.log(`  Token File:  ${storage.setupTokenPath} (0600)`);
      console.log('==================================================================');
    }
  }

  // Per-domain Merkle trees
  const MAX_PENDING_SETUP_CANDIDATES = 64;
  const pendingSetupCandidates = new Map();
  let activeVanityJob = null;

  function storePendingSetupCandidate(cand) {
    while (pendingSetupCandidates.size >= MAX_PENDING_SETUP_CANDIDATES) {
      const oldestKey = pendingSetupCandidates.keys().next().value;
      if (oldestKey === undefined) break;
      pendingSetupCandidates.delete(oldestKey);
    }
    const candidateId = crypto.randomBytes(16).toString('hex');
    pendingSetupCandidates.set(candidateId, cand);
    return candidateId;
  }

  function cancelActiveVanityJob() {
    if (activeVanityJob) {
      const current = activeVanityJob;
      activeVanityJob = null;
      try {
        current.job.cancel();
      } catch {}
    }
  }

  const merkleStates = new Map();
  function refreshDomainMerkle(domain) {
    const clean = String(domain || '').trim().toLowerCase();
    const state = buildMerkleTree(storage.getClaims(clean));
    merkleStates.set(clean, state);
    return state;
  }
  function getDomainMerkle(domain) {
    const clean = String(domain || '').trim().toLowerCase();
    return merkleStates.get(clean) || refreshDomainMerkle(clean);
  }
  for (const d of storage.getDomains()) {
    refreshDomainMerkle(d.domainClaim.domain);
  }

  // Peer metadata: peerUrl -> { url, relayPkHex, subnetKey, region, rttMs, healthy, lastSeenMs }
  const relayRegion = normalizeMacroRegion(options.region ?? process.env.FSMP_REGION ?? 'unknown');
  const knownPeers = new Set();
  const peerMeta = new Map();
  const peerAnnouncedSet = new Set();
  const peerDomainsSthMap = new Map();
  let secondaryProbeCursor = 0;

  function ensurePeerEntry(norm) {
    knownPeers.add(norm);
    if (!peerMeta.has(norm)) {
      peerMeta.set(norm, {
        url: norm,
        relayPkHex: null,
        subnetKey: null,
        region: 'unknown',
        rttMs: null,
        healthy: true,
        lastSeenMs: 0,
      });
    }
  }

  for (const p of rawPeers) {
    const norm = normalizePeerUrl(p);
    if (norm && norm !== selfUrl && knownPeers.size < MAX_KNOWN_PEERS) {
      ensurePeerEntry(norm);
    }
  }

  const enableBootstrapSeeds = Boolean(
    options.enableBootstrapSeeds ??
      (process.env.FSMP_ENABLE_BOOTSTRAP
        ? process.env.FSMP_ENABLE_BOOTSTRAP !== '0'
        : Boolean(selfUrl && selfUrl.startsWith('https://') && !allowPrivatePeers)),
  );
  const bootstrapSeeds = Array.isArray(options.bootstrapRelays)
    ? options.bootstrapRelays
    : DEFAULT_BOOTSTRAP_RELAYS;
  if (enableBootstrapSeeds) {
    for (const seed of bootstrapSeeds.slice(0, BOOTSTRAP_SEED_SLOT_CAPACITY)) {
      const norm = normalizePeerUrl(seed);
      if (norm && norm !== selfUrl && knownPeers.size < MAX_KNOWN_PEERS) {
        ensurePeerEntry(norm);
      }
    }
  }

  const ephemeralIpSalt = crypto.randomBytes(32);
  const ipWindowMap = new Map();
  const activeStreamsByIp = new Map();
  const subscribers = new Map();
  const seenAuthSigs = new Map();
  const presenceMap = new Map();
  const liveWaiters = new Map();
  const pendingLiveAcks = new Map();
  const pairingSessions = new Map();
  const prekeyOtkRateMap = new Map();
  let liveCutThroughCount = 0;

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
            if (opts?.all) return cb(null, addresses);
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

  function getRawClientIp(req) {
    let rawIp = req.socket?.remoteAddress ?? 'unknown';
    if (trustProxy && isLoopbackSocket(rawIp)) {
      const realIp = req.headers['x-real-ip'];
      if (typeof realIp === 'string' && realIp.trim()) {
        rawIp = realIp.trim();
      } else {
        const fwd = req.headers['x-forwarded-for'];
        if (typeof fwd === 'string' && fwd.trim()) {
          const parts = fwd.split(',').map((s) => s.trim()).filter(Boolean);
          if (parts.length > 0) rawIp = parts[parts.length - 1];
        }
      }
    }
    return rawIp;
  }

  function getClientIpKey(req) {
    const rawIp = getRawClientIp(req);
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
    if (
      isWrite &&
      Number.isFinite(writeRateLimitPer10s) &&
      writeRateLimitPer10s > 0 &&
      bucket.writeCount > writeRateLimitPer10s
    ) {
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

  function getActiveMirrorCandidates() {
    const list = [];
    if (selfUrl) {
      list.push({ url: selfUrl, relayId: storage.ktPkHex, subnetKey: null });
    }
    for (const url of knownPeers) {
      const m = peerMeta.get(url);
      list.push({
        url,
        relayId: m?.relayPkHex || url,
        subnetKey: m?.subnetKey || null,
      });
    }
    return list;
  }

  function shouldMirrorDomain(domain) {
    if (!selfUrl || knownPeers.size < DEFAULT_MIRROR_K) return true;
    const ranked = hrwRankRelays(
      'FSMP-MIRROR-v1',
      domain,
      getActiveMirrorCandidates(),
      DEFAULT_MIRROR_K,
      true,
    );
    return ranked.some((c) => c.relayId === storage.ktPkHex || c.url === selfUrl);
  }

  async function verifyDnsDomainAnchor(fqdn, expectedDomainPkHex, expectedMode) {
    let txtOk = false;
    let wkOk = false;
    try {
      const records = await dnsTxtResolver(fqdn);
      if (Array.isArray(records)) {
        for (const chunks of records) {
          const txt = Array.isArray(chunks) ? chunks.join('') : String(chunks || '');
          const pkMatch = /\bpk=([0-9a-f]{64})\b/i.exec(txt);
          const modeMatch = /\bmode=(open|org)\b/i.exec(txt);
          const sigMatch = /\bsig=([0-9a-f]{128})\b/i.exec(txt);
          if (pkMatch && sigMatch) {
            const pk = pkMatch[1].toLowerCase();
            const mode = modeMatch ? modeMatch[1].toLowerCase() : expectedMode;
            if (
              pk === expectedDomainPkHex.toLowerCase() &&
              mode === expectedMode &&
              verifyDomainDnsProof(fqdn, pk, mode, sigMatch[1])
            ) {
              txtOk = true;
              break;
            }
          }
        }
      }
    } catch {}

    try {
      const wk = await wellKnownFetcher(fqdn);
      if (
        wk &&
        typeof wk.domainPkHex === 'string' &&
        typeof wk.sigHex === 'string' &&
        wk.domainPkHex.toLowerCase() === expectedDomainPkHex.toLowerCase() &&
        (!wk.domain || normalizeDomainName(wk.domain) === fqdn) &&
        (!wk.mode || String(wk.mode).toLowerCase() === expectedMode) &&
        verifyDomainDnsProof(fqdn, expectedDomainPkHex, expectedMode, wk.sigHex)
      ) {
        wkOk = true;
      }
    } catch {}

    if (txtOk) {
      return { verified: true, method: wkOk ? 'dns-txt+well-known' : 'dns-txt' };
    }
    return null;
  }

  function sweepDomainLifecycles(nowMs = Date.now()) {
    const all = storage.getDomains();
    for (const rec of all) {
      const dc = rec.domainClaim;
      const dom = dc.domain;
      const isSovereign = !dom.includes('.');
      if (!isSovereign) continue;

      const isLocalOrigin = dc.originRelayPkHex.toLowerCase() === storage.ktPkHex.toLowerCase();
      if (isLocalOrigin) {
        if (rec.status !== 'active') {
          storage.putDomain({ ...rec, status: 'active', lastOriginSeenMs: nowMs, updatedAtMs: nowMs });
        }
        continue;
      }

      const lastSeen = rec.lastOriginSeenMs ?? rec.updatedAtMs;
      const ageSinceCreated = nowMs - rec.createdAtMs;
      const ageSinceSeen = nowMs - lastSeen;
      const mboxCount = storage.countDomainMailboxes(dom);

      if (rec.status === 'probation') {
        if (ageSinceCreated >= domainProbationMs && ageSinceSeen <= freezeOfflineMs) {
          storage.putDomain({ ...rec, status: 'active', updatedAtMs: nowMs });
        } else if (ageSinceSeen > emptyPruneMs && mboxCount === 0) {
          storage.tombstoneDomain(dom, 'probation-offline-pruned', nowMs);
          merkleStates.delete(dom);
        }
      } else if (rec.status === 'active') {
        if (ageSinceSeen > freezeOfflineMs) {
          if (mboxCount > 0) {
            storage.putDomain({ ...rec, status: 'frozen', updatedAtMs: nowMs });
          } else if (ageSinceSeen > emptyPruneMs) {
            storage.tombstoneDomain(dom, 'abandoned-empty-pruned', nowMs);
            merkleStates.delete(dom);
          }
        }
      }
    }
  }

  function importExternalDomainClaim(
    rawDomainClaim,
    { originSubnet = '', commitSaltHex = null, verifiedDns = null, peerUrl = '' } = {},
  ) {
    const { normalizedDomainClaim, domainInfo, claimHashHex } = verifyDomainRootClaim(
      rawDomainClaim,
      domainPowBits,
    );
    const now = Date.now();
    const dom = normalizedDomainClaim.domain;

    if (storage.isDomainTombstoned(dom)) {
      storage.recordCdsConflict({
        conflictType: 'tombstoned_domain_reuse',
        domain: dom,
        subject: dom,
        localHashHex: 'tombstoned',
        remoteHashHex: claimHashHex,
        peerUrl,
        details: { domainPkHex: normalizedDomainClaim.domainPkHex },
      });
      throw Object.assign(new Error(`Domain '${dom}' is permanently tombstoned and cannot be recycled`), {
        statusCode: 409,
      });
    }

    const setupState = storage.getSetupState();
    if (
      setupState.mode === 'org' &&
      normalizedDomainClaim.originRelayPkHex.toLowerCase() === storage.ktPkHex.toLowerCase() &&
      dom !== setupState.domain
    ) {
      throw Object.assign(
        new Error(`Organizational CDS-Relay is dedicated exclusively to ${setupState.domain}.fsmp`),
        { statusCode: 403 },
      );
    }

    const existing = storage.getDomain(dom);
    if (existing) {
      if (existing.claimHashHex === claimHashHex) {
        if (verifiedDns && existing.anchorTier !== 'dns-verified') {
          const updatedRec = storage.putDomain({
            ...existing,
            status: 'active',
            anchorTier: 'dns-verified',
            anchorMethod: verifiedDns.method,
            updatedAtMs: now,
          });
          storage.appendKtEntry('__domains__', {
            entryType: 'domain_dns_verified',
            subject: dom,
            pkHex: updatedRec.domainClaim.domainPkHex,
            claimHashHex,
            epoch: updatedRec.domainClaim.epoch,
            timestampMs: now,
          });
          return { changed: true, record: updatedRec, claimHashHex };
        }
        return { changed: false, record: storage.getDomain(dom), claimHashHex };
      }
      const sameKey =
        existing.domainClaim.domainPkHex.toLowerCase() ===
        normalizedDomainClaim.domainPkHex.toLowerCase();
      if (!sameKey) {
        storage.recordCdsConflict({
          conflictType: 'domain_split',
          domain: dom,
          subject: dom,
          localHashHex: existing.claimHashHex,
          remoteHashHex: claimHashHex,
          peerUrl,
          details: {
            existingPkHex: existing.domainClaim.domainPkHex,
            incomingPkHex: normalizedDomainClaim.domainPkHex,
          },
        });
        throw Object.assign(new Error('Domain already registered to a different root key'), {
          statusCode: 409,
        });
      }
      if (normalizedDomainClaim.epoch < existing.domainClaim.epoch) {
        throw Object.assign(new Error('Domain epoch rollback rejected'), { statusCode: 409 });
      }
    } else if (domainInfo.kind === 'sovereign') {
      if (requireDomainCommit && !peerUrl) {
        if (!commitSaltHex) {
          throw Object.assign(new Error('Domain registration requires prior commit-reveal (commitSaltHex)'), {
            statusCode: 403,
          });
        }
        const expectedCommit = computeDomainCommitHash(
          commitSaltHex,
          dom,
          normalizedDomainClaim.domainPkHex,
        );
        if (!storage.hasDomainCommit(expectedCommit, 48 * 3600 * 1000, now)) {
          throw Object.assign(new Error('Domain commit missing or expired'), { statusCode: 403 });
        }
      }

      const relayCnt = storage.countActiveSovereignDomainsByRelay(
        normalizedDomainClaim.originRelayPkHex,
        dom,
      );
      if (relayCnt >= 1) {
        throw Object.assign(
          new Error('1-Relay-1-CDS policy: origin relay already sponsors a sovereign domain'),
          { statusCode: 409 },
        );
      }
      if (originSubnet && !allowPrivatePeers) {
        const subCnt = storage.countActiveSovereignDomainsBySubnet(originSubnet, dom);
        if (subCnt >= 1) {
          throw Object.assign(
            new Error('1-Relay-1-CDS subnet diversity: subnet already sponsors a sovereign domain'),
            { statusCode: 409 },
          );
        }
      }
    }

    let status = existing?.status || 'active';
    let anchorTier = existing?.anchorTier || 'sovereign-pow';
    let anchorMethod = existing?.anchorMethod ?? null;

    if (!existing) {
      if (domainInfo.kind === 'dns') {
        if (verifiedDns) {
          status = 'active';
          anchorTier = 'dns-verified';
          anchorMethod = verifiedDns.method;
        } else {
          status = 'pending-dns';
          anchorTier = 'pending-dns';
        }
      } else {
        const isLocalOrigin =
          normalizedDomainClaim.originRelayPkHex.toLowerCase() === storage.ktPkHex.toLowerCase();
        status =
          !isLocalOrigin && domainProbationMs > 0 && now - normalizedDomainClaim.createdAtMs < domainProbationMs
            ? 'probation'
            : 'active';
        anchorTier = 'sovereign-pow';
      }
    } else if (verifiedDns && domainInfo.kind === 'dns') {
      status = 'active';
      anchorTier = 'dns-verified';
      anchorMethod = verifiedDns.method;
    }

    const record = storage.putDomain({
      domainClaim: normalizedDomainClaim,
      claimHashHex,
      status,
      anchorTier,
      anchorMethod,
      originSubnet: existing?.originSubnet || originSubnet,
      createdAtMs: existing?.createdAtMs ?? normalizedDomainClaim.createdAtMs,
      updatedAtMs: now,
      lastOriginSeenMs: now,
      expiresAtMs: now + CLAIM_EXPIRY_DAYS * MS_PER_DAY,
    });
    storage.appendKtEntry('__domains__', {
      entryType: 'domain_claim',
      subject: dom,
      pkHex: normalizedDomainClaim.domainPkHex,
      claimHashHex,
      epoch: normalizedDomainClaim.epoch,
      timestampMs: now,
    });
    refreshDomainMerkle(dom);
    return { changed: true, record, claimHashHex };
  }

  function activeMeshTargets() {
    const records = [...knownPeers].map(
      (u) => peerMeta.get(u) || { url: u, rttMs: null, region: 'unknown', subnetKey: null, healthy: true },
    );
    return selectSmallWorldPeers(records, { nearestCount: 3 });
  }

  function gossipDomainClaimToPeers(domainClaim) {
    const { selected } = activeMeshTargets();
    for (const target of selected) {
      safeFetch(`${target.url}/api/v1/cds/domain-claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(domainClaim),
        timeoutMs: 4000,
      }).catch(() => {});
    }
  }

  function importExternalOrgRevocation(rawRev, { peerUrl = '' } = {}) {
    const rev = verifyDomainMailboxRevocation(rawRev);
    const domainRec = storage.getDomain(rev.domain);
    if (!domainRec) {
      throw Object.assign(new Error(`Domain '${rev.domain}' not registered`), { statusCode: 404 });
    }
    if (domainRec.domainClaim.mode !== 'org') {
      throw Object.assign(
        new Error('Custodial revocation is forbidden by protocol on non-custodial open domains'),
        { statusCode: 403 },
      );
    }
    if (domainRec.domainClaim.domainPkHex.toLowerCase() !== rev.domainPkHex.toLowerCase()) {
      throw Object.assign(new Error('Revocation domainPkHex does not match registered domain'), {
        statusCode: 403,
      });
    }
    const existingRev = storage.getDomainRevocation(rev.address);
    if (existingRev) {
      if (existingRev.sigHex === rev.sigHex) return { changed: false, rev };
      if (rev.minValidEpoch < existingRev.minValidEpoch) {
        storage.recordCdsConflict({
          conflictType: 'revocation_rollback',
          domain: rev.domain,
          subject: rev.address,
          localHashHex: existingRev.sigHex.slice(0, 64),
          remoteHashHex: rev.sigHex.slice(0, 64),
          peerUrl,
          details: {
            existingMinValidEpoch: existingRev.minValidEpoch,
            incomingMinValidEpoch: rev.minValidEpoch,
          },
        });
        throw Object.assign(new Error('Revocation minValidEpoch rollback rejected'), { statusCode: 409 });
      }
    }
    const { evicted, evictedClaim } = storage.putDomainRevocation(rev);
    if (evicted) {
      if (evictedClaim) evictMailboxRuntimeState([evictedClaim]);
      refreshDomainMerkle(rev.domain);
    }
    const revDigestHex = bytesToHex(
      blake3(
        Buffer.from(
          `${rev.address}|${rev.minValidEpoch}|${rev.revokedEd25519PkHex || '*'}|${rev.timestampMs}`,
          'utf8',
        ),
      ),
    );
    storage.appendKtEntry(rev.domain, {
      entryType: 'org_revoke',
      subject: rev.address,
      pkHex: rev.revokedEd25519PkHex || rev.domainPkHex,
      claimHashHex: revDigestHex,
      epoch: rev.minValidEpoch,
      timestampMs: Date.now(),
    });
    return { changed: true, rev, evicted };
  }

  function gossipOrgRevocationToPeers(rev) {
    for (const peer of knownPeers) {
      safeFetch(`${peer}/api/v1/cds/org-revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(rev),
        timeoutMs: 4000,
      }).catch(() => {});
    }
  }

  function importExternalRedirect(rawRedirect, { peerUrl = '' } = {}) {
    const redir = verifyAddressRedirect(rawRedirect);
    const domainRec = storage.getDomain(redir.oldDomain);
    if (!domainRec) {
      throw Object.assign(new Error(`Source domain '${redir.oldDomain}' not registered`), {
        statusCode: 404,
      });
    }
    if (domainRec.domainClaim.mode !== 'open') {
      throw Object.assign(new Error('Self-sovereign AddressRedirect is reserved for open domains'), {
        statusCode: 403,
      });
    }
    const existingClaim = storage.getClaim(redir.oldAddress);
    if (
      existingClaim &&
      existingClaim.claim.ed25519PkHex.toLowerCase() !== redir.oldPkHex.toLowerCase()
    ) {
      throw Object.assign(new Error('Redirect oldPkHex does not match current active mailbox owner'), {
        statusCode: 403,
      });
    }
    const existingRedir = storage.getRedirect(redir.oldAddress);
    if (existingRedir) {
      if (existingRedir.redirectHashHex === redir.redirectHashHex) {
        return { changed: false, redir };
      }
      if (redir.timestampMs <= existingRedir.timestampMs) {
        storage.recordCdsConflict({
          conflictType: 'redirect_conflict',
          domain: redir.oldDomain,
          subject: redir.oldAddress,
          localHashHex: existingRedir.redirectHashHex,
          remoteHashHex: redir.redirectHashHex,
          peerUrl,
          details: { existingNew: existingRedir.newAddress, incomingNew: redir.newAddress },
        });
        throw Object.assign(new Error('Conflicting AddressRedirect rejected'), { statusCode: 409 });
      }
    }
    storage.putRedirect(redir);
    storage.appendKtEntry(redir.oldDomain, {
      entryType: 'redirect',
      subject: redir.oldAddress,
      pkHex: redir.newPkHex,
      claimHashHex: redir.redirectHashHex,
      epoch: existingClaim?.claim?.epoch || 1,
      timestampMs: redir.timestampMs,
    });
    return { changed: true, redir };
  }

  async function obtainOriginCdsBindIfMissing(normalizedClaim, domainRec) {
    if (normalizedClaim.cdsBindSigHex) return normalizedClaim;
    const dom = domainRec.domainClaim.domain;
    const localBind = storage.signLocalCdsBind(
      dom,
      normalizedClaim.address,
      normalizedClaim.ed25519PkHex,
    );
    if (localBind) {
      return {
        ...normalizedClaim,
        domainPkHex: localBind.domainPkHex,
        cdsBindSigHex: localBind.cdsBindSigHex,
      };
    }
    // Look up online peer matching originRelayPkHex
    const originPk = domainRec.domainClaim.originRelayPkHex.toLowerCase();
    for (const [peerUrl, meta] of peerMeta.entries()) {
      if (meta.relayPkHex && meta.relayPkHex.toLowerCase() === originPk) {
        const res = await safeFetch(`${peerUrl}/api/v1/cds/bind`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(normalizedClaim),
          timeoutMs: 4000,
          maxBytes: 64 * 1024,
        });
        if (res.ok) {
          const b = await res.json();
          if (b.domainPkHex && b.cdsBindSigHex) {
            return {
              ...normalizedClaim,
              domainPkHex: String(b.domainPkHex).toLowerCase(),
              cdsBindSigHex: String(b.cdsBindSigHex).toLowerCase(),
            };
          }
        }
      }
    }
    return normalizedClaim;
  }

  function importExternalClaim(rawClaim, { peerUrl = '' } = {}) {
    sweepDomainLifecycles();
    const { normalizedClaim, parsedAddress, claimHash, claimHashHex, addressHashHex } =
      verifyClaimSignatureAndPow(rawClaim, claimPowBits);

    const dom = parsedAddress.domain;
    const domainRec = storage.getDomain(dom);
    if (!domainRec) {
      throw Object.assign(new Error(`Domain '${dom}' is not registered`), { statusCode: 403 });
    }
    if (domainRec.status === 'pending-dns') {
      throw Object.assign(new Error(`DNS verification still pending for '${dom}'`), {
        statusCode: 403,
      });
    }
    if (domainRec.status === 'probation' && normalizedClaim.epoch === 1) {
      throw Object.assign(new Error(`Domain '${dom}' is in burn-in probation for genesis claims`), {
        statusCode: 403,
      });
    }
    if (domainRec.status === 'frozen' && normalizedClaim.epoch === 1) {
      throw Object.assign(
        new Error(`Domain '${dom}' is FROZEN (no new genesis mailboxes; existing users may rotate or redirect)`),
        { statusCode: 403 },
      );
    }

    if (storage.isMailboxKeyRevoked(normalizedClaim.ed25519PkHex)) {
      throw Object.assign(new Error('Revoked mailbox Ed25519 key rejected'), { statusCode: 403 });
    }

    if (
      normalizedClaim.domainPkHex &&
      normalizedClaim.domainPkHex.toLowerCase() !== domainRec.domainClaim.domainPkHex.toLowerCase()
    ) {
      throw Object.assign(new Error('domainPkHex does not match registered DomainRootClaim'), {
        statusCode: 403,
      });
    }

    const now = Date.now();
    const existing = storage.getClaim(normalizedClaim.address);
    let certInvitePkHex = null;

    if (domainRec.domainClaim.mode === 'open') {
      if (normalizedClaim.policyTag !== 'model-a') {
        throw Object.assign(new Error('Open domain mailboxes MUST use model-a'), { statusCode: 400 });
      }
      if (normalizedClaim.orgCertSigHex) {
        throw Object.assign(new Error('Open domain mailboxes cannot carry org delegation certs'), {
          statusCode: 400,
        });
      }
      if (normalizedClaim.epoch === 1) {
        if (normalizedClaim.prevPkHex || normalizedClaim.prevSigHex) {
          throw Object.assign(new Error('Genesis epoch=1 claim cannot carry prevPkHex/prevSigHex'), {
            statusCode: 400,
          });
        }
        if (
          !normalizedClaim.cdsBindSigHex ||
          !verifyCdsGenesisBind(
            normalizedClaim.address,
            normalizedClaim.ed25519PkHex,
            domainRec.domainClaim.domainPkHex,
            normalizedClaim.cdsBindSigHex,
          )
        ) {
          throw Object.assign(new Error('Missing or invalid CDS genesis bind signature (FSMP-CDS-BIND-v1)'), {
            statusCode: 403,
          });
        }
      } else {
        if (!existing) {
          throw Object.assign(new Error('Cannot rotate epoch > 1 without an existing genesis mailbox'), {
            statusCode: 404,
          });
        }
        if (!normalizedClaim.prevPkHex || !normalizedClaim.prevSigHex) {
          throw Object.assign(new Error('Open domain epoch > 1 rotation requires prevPkHex and prevSigHex'), {
            statusCode: 403,
          });
        }
        if (
          normalizedClaim.prevPkHex.toLowerCase() !==
          existing.claim.ed25519PkHex.toLowerCase()
        ) {
          storage.recordCdsConflict({
            conflictType: 'rotation_prev_pk_mismatch',
            domain: dom,
            subject: normalizedClaim.address,
            localHashHex: existing.claimHashHex,
            remoteHashHex: claimHashHex,
            peerUrl,
            details: {
              expectedPrevPk: existing.claim.ed25519PkHex,
              receivedPrevPk: normalizedClaim.prevPkHex,
            },
          });
          throw Object.assign(new Error('Rotation prevPkHex does not match current active key'), {
            statusCode: 409,
          });
        }
        if (
          !verifyEd25519Strict(
            hexToBytes(normalizedClaim.prevSigHex),
            claimHash,
            hexToBytes(normalizedClaim.prevPkHex),
          )
        ) {
          throw Object.assign(new Error('Invalid previous-key rotation signature (prevSigHex)'), {
            statusCode: 403,
          });
        }
      }
    } else {
      // mode === 'org'
      if (!normalizedClaim.orgCertSigHex) {
        throw Object.assign(new Error(`Organizational mailbox ${normalizedClaim.address} requires cert2/invite2`), {
          statusCode: 403,
        });
      }
      const cert = verifyOrgDelegationCert(
        normalizedClaim.address,
        normalizedClaim.ed25519PkHex,
        domainRec.domainClaim.domainPkHex,
        normalizedClaim.policyTag,
        normalizedClaim.orgCertSigHex,
      );
      if (cert.expiresAtMs !== null && cert.expiresAtMs > 0 && now > cert.expiresAtMs) {
        throw Object.assign(new Error('Organization certificate or invite voucher has expired'), {
          statusCode: 403,
        });
      }
      if (cert.maxEpoch !== null && normalizedClaim.epoch > cert.maxEpoch) {
        throw Object.assign(
          new Error(`Claim epoch ${normalizedClaim.epoch} exceeds cert maxEpoch ${cert.maxEpoch}`),
          { statusCode: 403 },
        );
      }
      if (
        domainRec.domainClaim.defaultPolicyTag.startsWith('model-b:') &&
        normalizedClaim.policyTag !== domainRec.domainClaim.defaultPolicyTag
      ) {
        throw Object.assign(
          new Error(`Organizational mailbox ${normalizedClaim.address} must enforce Model B policy`),
          { statusCode: 403 },
        );
      }
      const rev = storage.getDomainRevocation(normalizedClaim.address);
      if (rev) {
        if (normalizedClaim.epoch < rev.minValidEpoch) {
          throw Object.assign(new Error(`Mailbox revoked below epoch ${rev.minValidEpoch}`), {
            statusCode: 403,
          });
        }
        if (
          rev.revokedEd25519PkHex &&
          normalizedClaim.ed25519PkHex === rev.revokedEd25519PkHex.toLowerCase()
        ) {
          throw Object.assign(new Error('Revoked mailbox Ed25519 key rejected'), { statusCode: 403 });
        }
      }
      certInvitePkHex = cert.invitePkHex || null;
      normalizedClaim.domainPkHex = cert.domainPkHex;
      normalizedClaim.orgCertSigHex = cert.orgCertSigHex;
    }

    if (existing) {
      if (
        existing.claimHashHex === claimHashHex &&
        existing.claim.orgCertSigHex === normalizedClaim.orgCertSigHex &&
        existing.claim.cdsBindSigHex === normalizedClaim.cdsBindSigHex
      ) {
        return { changed: false, normalizedClaim: existing.claim, claimHashHex, domain: dom };
      }
    }

    if (certInvitePkHex && storage.isInviteConsumed(certInvitePkHex)) {
      throw Object.assign(new Error('Invite voucher has already been consumed'), { statusCode: 403 });
    }

    const confusable = storage.findConflictingClaimByLocalSkeleton(
      dom,
      parsedAddress.localSkeleton,
      normalizedClaim.address,
      now,
    );
    if (confusable.length > 0) {
      throw Object.assign(new Error('Confusable address already claimed in this domain'), {
        statusCode: 409,
      });
    }

    if (existing) {
      if (normalizedClaim.epoch < existing.claim.epoch) {
        throw Object.assign(new Error('Epoch rollback rejected'), { statusCode: 409 });
      }
      const sameOwner = existing.claim.ed25519PkHex === normalizedClaim.ed25519PkHex;
      const validOpenRotation =
        domainRec.domainClaim.mode === 'open' && normalizedClaim.epoch > existing.claim.epoch;
      const validOrgRotation =
        domainRec.domainClaim.mode === 'org' && normalizedClaim.epoch > existing.claim.epoch;
      if (!sameOwner && !validOpenRotation && !validOrgRotation) {
        storage.recordCdsConflict({
          conflictType: 'mailbox_equivocation',
          domain: dom,
          subject: normalizedClaim.address,
          localHashHex: existing.claimHashHex,
          remoteHashHex: claimHashHex,
          peerUrl,
          details: {
            existingPkHex: existing.claim.ed25519PkHex,
            incomingPkHex: normalizedClaim.ed25519PkHex,
            epoch: normalizedClaim.epoch,
          },
        });
        throw Object.assign(new Error('Address already claimed by another key'), { statusCode: 409 });
      }
      if (sameOwner && normalizedClaim.epoch === existing.claim.epoch && existing.claimHashHex !== claimHashHex) {
        storage.recordCdsConflict({
          conflictType: 'mailbox_equivocation',
          domain: dom,
          subject: normalizedClaim.address,
          localHashHex: existing.claimHashHex,
          remoteHashHex: claimHashHex,
          peerUrl,
          details: { epoch: normalizedClaim.epoch },
        });
        throw Object.assign(new Error('Conflicting claim at same epoch'), { statusCode: 409 });
      }
    }

    normalizedClaim.domainPkHex = domainRec.domainClaim.domainPkHex;

    storage.putClaim({
      claim: normalizedClaim,
      claimHashHex,
      addressHashHex,
      firstSeenAtMs: existing?.firstSeenAtMs ?? now,
      updatedAtMs: now,
      expiresAtMs: now + CLAIM_EXPIRY_DAYS * MS_PER_DAY,
    });
    if (certInvitePkHex) {
      storage.markInviteConsumed(certInvitePkHex, dom, normalizedClaim.address, now);
    }
    refreshDomainMerkle(dom);
    storage.appendKtEntry(dom, {
      entryType: 'claim',
      subject: normalizedClaim.address,
      pkHex: normalizedClaim.ed25519PkHex,
      claimHashHex,
      epoch: normalizedClaim.epoch,
      timestampMs: now,
    });
    return { changed: true, normalizedClaim, claimHashHex, domain: dom };
  }

  function gossipClaimToPeers(claim) {
    const { selected } = activeMeshTargets();
    for (const target of selected) {
      safeFetch(`${target.url}/api/v1/cds/claim`, {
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
      const t0 = Date.now();
      const hRes = await safeFetch(`${safePeerUrl}/health`, { timeoutMs: 4000, maxBytes: 128 * 1024 });
      if (!hRes.ok) {
        const prev = peerMeta.get(safePeerUrl) || { url: safePeerUrl, relayPkHex: null, subnetKey: null, region: 'unknown', rttMs: null, lastSeenMs: 0 };
        peerMeta.set(safePeerUrl, { ...prev, healthy: false });
        return;
      }
      const hJson = await hRes.json();
      if (hJson.protocol !== 'FSMP') return;
      const rttMs = Math.max(1, Date.now() - t0);

      const parsedPeerUrl = new URL(safePeerUrl);
      const sub = ipSubnetKey(parsedPeerUrl.hostname);
      peerMeta.set(safePeerUrl, {
        url: safePeerUrl,
        relayPkHex: typeof hJson.relayKtPkHex === 'string' ? hJson.relayKtPkHex.toLowerCase() : null,
        subnetKey: sub,
        region: normalizeMacroRegion(hJson.region),
        rttMs,
        healthy: true,
        lastSeenMs: Date.now(),
      });

      if (selfUrl && selfUrl.startsWith('https://') && !peerAnnouncedSet.has(safePeerUrl)) {
        peerAnnouncedSet.add(safePeerUrl);
        safeFetch(`${safePeerUrl}/api/v1/peers/announce`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: selfUrl }),
          timeoutMs: 4000,
        }).catch(() => {});
      }

      // Refresh lastOriginSeenMs on domains sponsored by this online peer
      if (typeof hJson.relayKtPkHex === 'string') {
        const peerPk = hJson.relayKtPkHex.toLowerCase();
        const now = Date.now();
        for (const dRec of storage.getDomains()) {
          if (dRec.domainClaim.originRelayPkHex.toLowerCase() === peerPk) {
            storage.putDomain({ ...dRec, lastOriginSeenMs: now });
          }
        }
      }

      const exRes = await safeFetch(`${safePeerUrl}/api/v1/cds/export`, {
        timeoutMs: 6000,
        maxBytes: 16 * 1024 * 1024,
      });
      if (exRes.ok) {
        const exJson = await exRes.json();
        if (Array.isArray(exJson.domains)) {
          for (const d of exJson.domains) {
            try {
              const verifiedDns =
                d.anchorTier === 'dns-verified' && String(d.domainClaim?.domain || '').includes('.')
                  ? await verifyDnsDomainAnchor(
                      normalizeDomainName(d.domainClaim.domain),
                      d.domainClaim.domainPkHex,
                      d.domainClaim.mode,
                    )
                  : null;
              importExternalDomainClaim(d.domainClaim || d, {
                verifiedDns,
                peerUrl: safePeerUrl,
              });
            } catch (err) {
              // Conflicts are already recorded in storage.cds_conflicts
              if (!err?.statusCode) {
                storage.recordCdsConflict({
                  conflictType: 'peer_domain_sync_error',
                  domain: String(d?.domainClaim?.domain || d?.domain || ''),
                  subject: String(d?.domainClaim?.domain || d?.domain || ''),
                  localHashHex: 'sync',
                  remoteHashHex: 'invalid',
                  peerUrl: safePeerUrl,
                  details: { error: err.message },
                });
              }
            }
          }
        }
        if (Array.isArray(exJson.domainRevocations)) {
          for (const r of exJson.domainRevocations) {
            const rDom = r?.domain || (r?.address && r.address.split('@')[1]?.replace(/\.fsmp$/, ''));
            if (rDom && !shouldMirrorDomain(rDom)) continue;
            try {
              importExternalOrgRevocation(r, { peerUrl: safePeerUrl });
            } catch {}
          }
        }
        if (Array.isArray(exJson.claims)) {
          for (const c of exJson.claims) {
            const cDom = c?.address && c.address.split('@')[1]?.replace(/\.fsmp$/, '');
            if (cDom && !shouldMirrorDomain(cDom)) continue;
            try {
              importExternalClaim(c, { peerUrl: safePeerUrl });
            } catch {}
          }
        }
        if (Array.isArray(exJson.redirects)) {
          for (const redir of exJson.redirects) {
            const rDom = redir?.oldDomain || (redir?.oldAddress && redir.oldAddress.split('@')[1]?.replace(/\.fsmp$/, ''));
            if (rDom && !shouldMirrorDomain(rDom)) continue;
            try {
              importExternalRedirect(redir, { peerUrl: safePeerUrl });
            } catch {}
          }
        }
        // Track per-relay Level-1 __domains__ STH consistency (same relayKtPkHex only).
        // Independent relays append concurrent gossip domains in different arrival orders,
        // so comparing insertion-order Merkle roots across DIFFERENT relays creates false positives;
        // true domain ownership conflicts are caught by domain_root_conflict and per-domain KT logs.
        if (exJson.domainsSth) {
          try {
            verifyKtSth(exJson.domainsSth);
            const remoteSth = exJson.domainsSth;
            const remoteKtPk = String(remoteSth.relayKtPkHex || '').toLowerCase();
            if (remoteKtPk) {
              const prev = peerDomainsSthMap.get(remoteKtPk);
              if (prev) {
                if (remoteSth.treeSize < prev.treeSize) {
                  storage.recordCdsConflict({
                    conflictType: 'kt_rollback',
                    domain: '__domains__',
                    subject: '__domains__',
                    localHashHex: prev.rootHex,
                    remoteHashHex: remoteSth.rootHex,
                    peerUrl: safePeerUrl,
                    details: {
                      relayKtPkHex: remoteKtPk,
                      previousTreeSize: prev.treeSize,
                      treeSize: remoteSth.treeSize,
                    },
                  });
                } else if (
                  remoteSth.treeSize === prev.treeSize &&
                  remoteSth.rootHex.toLowerCase() !== prev.rootHex.toLowerCase()
                ) {
                  storage.recordCdsConflict({
                    conflictType: 'kt_root_divergence',
                    domain: '__domains__',
                    subject: '__domains__',
                    localHashHex: prev.rootHex,
                    remoteHashHex: remoteSth.rootHex,
                    peerUrl: safePeerUrl,
                    details: {
                      relayKtPkHex: remoteKtPk,
                      treeSize: remoteSth.treeSize,
                    },
                  });
                } else {
                  peerDomainsSthMap.set(remoteKtPk, {
                    treeSize: remoteSth.treeSize,
                    rootHex: remoteSth.rootHex,
                    peerUrl: safePeerUrl,
                    timestampMs: remoteSth.timestampMs,
                  });
                }
              } else {
                peerDomainsSthMap.set(remoteKtPk, {
                  treeSize: remoteSth.treeSize,
                  rootHex: remoteSth.rootHex,
                  peerUrl: safePeerUrl,
                  timestampMs: remoteSth.timestampMs,
                });
              }
            }
          } catch {}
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
                ensurePeerEntry(norm);
              } catch {}
            }
          }
        }
      }
    } catch {
      const prev = peerMeta.get(peerUrl);
      if (prev) peerMeta.set(peerUrl, { ...prev, healthy: false });
    }
  }

  async function syncWithPeersOnce() {
    sweepDomainLifecycles();
    const { selected } = activeMeshTargets();
    const chosenSet = new Set(selected.map((p) => p.url));
    const secondary = [...knownPeers].filter((u) => !chosenSet.has(u));
    const toSync = [...chosenSet];
    if (secondary.length > 0) {
      const probeCount = Math.min(2, secondary.length);
      for (let i = 0; i < probeCount; i++) {
        toSync.push(secondary[(secondaryProbeCursor + i) % secondary.length]);
      }
      secondaryProbeCursor = (secondaryProbeCursor + probeCount) % secondary.length;
    }
    for (const peer of toSync) {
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
        if (client.readyState === 1) client.send(payload);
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
        (pathname.startsWith('/api/v1/cds/') ||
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
        const setupState = storage.getSetupState();
        if (setupState.completed && setupState.mode === 'open') {
          return sendJson(res, 404, {
            error: 'Organizational portal (/org) is disabled on public open CDS-Relay nodes',
            cdsMode: 'open',
            localCdsDomain: storage.localCdsDomain,
          });
        }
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

      if (req.method === 'GET' && (pathname === '/setup' || pathname === '/setup/')) {
        if (!requireInitialSetup || storage.isSetupCompleted()) {
          return sendJson(res, 404, { error: 'Initial setup already completed and permanently disabled' });
        }
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': SETUP_PORTAL_CSP,
          ...BASE_SECURITY_HEADERS,
        });
        res.end(SETUP_PORTAL_HTML);
        return;
      }

      if (req.method === 'GET' && pathname === '/setup/fsmp-cert.js') {
        if (!requireInitialSetup || storage.isSetupCompleted()) {
          return sendJson(res, 404, { error: 'Initial setup already completed and permanently disabled' });
        }
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          ...BASE_SECURITY_HEADERS,
        });
        res.end(ORG_PORTAL_BUNDLE_JS);
        return;
      }

      if (pathname.startsWith('/api/v1/setup/')) {
        if (!requireInitialSetup || storage.isSetupCompleted()) {
          return sendJson(res, 404, { error: 'Initial setup already completed and permanently disabled' });
        }
        if (req.method === 'GET' && pathname === '/api/v1/setup/status') {
          return sendJson(res, 200, {
            setupCompleted: false,
            relayKtPkHex: storage.ktPkHex,
            domainPowBits,
            claimPowBits,
            selfUrl: selfUrl || null,
            peers: [...knownPeers],
            region: relayRegion,
            bootstrapPoolCapacity: BOOTSTRAP_SEED_SLOT_CAPACITY,
            trustProxy,
            allowPrivatePeers,
          });
        }
        const providedTok = String(req.headers['x-fsmp-setup-token'] || '');
        if (!storage.verifySetupToken(providedTok)) {
          return sendJson(res, 401, { error: 'Invalid or missing X-FSMP-Setup-Token' });
        }
        if (req.method === 'POST' && pathname === '/api/v1/setup/propose-open-tags') {
          const body = await readJson(req, 4 * 1024);
          const cleanBase = validateOpenBaseForVanity(body.base);
          const { proposals, attempts } = generateReadableProposals(cleanBase, {
            count: 8,
            isDomainTaken: (d) => Boolean(storage.getDomain(d)),
          });
          const publicProposals = proposals.map((cand) => {
            const candidateId = storePendingSetupCandidate(cand);
            return {
              candidateId,
              base: cand.base,
              tag4: cand.tag4,
              domain: cand.domain,
              fqdnFsmp: `${cand.domain}.fsmp`,
              domainPkHex: cand.domainPkHex,
            };
          });
          return sendJson(res, 200, {
            ok: true,
            base: cleanBase,
            proposals: publicProposals,
            attempts,
          });
        }
        if (req.method === 'POST' && pathname === '/api/v1/setup/mine-vanity-tag') {
          const body = await readJson(req, 4 * 1024);
          const cleanBase = validateOpenBaseForVanity(body.base);
          const cleanTag4 = String(body.tag4 || '').trim().toLowerCase();
          if (!isValidTag4(cleanTag4)) {
            return sendJson(res, 400, {
              error:
                'Invalid vanity tag: must be exactly 4 RFC 4648 base32 characters (a-z and digits 2-7; 0, 1, 8, 9 are not allowed)',
            });
          }
          const targetDomain = `${cleanBase}-${cleanTag4}`;
          if (storage.getDomain(targetDomain)) {
            return sendJson(res, 409, {
              error: `Domain ${targetDomain}.fsmp is already registered`,
            });
          }
          cancelActiveVanityJob();
          const job = startVanityMiningJob(cleanBase, cleanTag4);
          const jobId = crypto.randomBytes(16).toString('hex');
          const entry = { jobId, job, candidateId: null };
          activeVanityJob = entry;
          job.promise
            .then((outcome) => {
              if (outcome.status === 'found' && outcome.result && activeVanityJob === entry) {
                entry.candidateId = storePendingSetupCandidate(outcome.result);
              }
            })
            .catch(() => {});
          const stats = job.getStats();
          return sendJson(res, 202, {
            ok: true,
            jobId,
            base: stats.base,
            targetTag4: stats.targetTag4,
            fqdnFsmp: `${targetDomain}.fsmp`,
            status: stats.status,
            attempts: stats.attempts,
            elapsedMs: stats.elapsedMs,
            keysPerSec: stats.keysPerSec,
            workers: stats.workers,
            expectedAvgAttempts: stats.expectedAvgAttempts,
            estimatedAvgSeconds: stats.estimatedAvgSeconds,
          });
        }
        if (pathname.startsWith('/api/v1/setup/mine-vanity-tag/')) {
          const jobId = pathname.slice('/api/v1/setup/mine-vanity-tag/'.length);
          if (!activeVanityJob || activeVanityJob.jobId !== jobId) {
            return sendJson(res, 404, { error: 'Vanity mining job not found' });
          }
          if (req.method === 'DELETE') {
            cancelActiveVanityJob();
            return sendJson(res, 200, { ok: true, jobId, status: 'cancelled' });
          }
          if (req.method === 'GET') {
            const stats = activeVanityJob.job.getStats();
            if (stats.status === 'found' && stats.candidate && !activeVanityJob.candidateId) {
              activeVanityJob.candidateId = storePendingSetupCandidate(stats.candidate);
            }
            const publicResult =
              stats.status === 'found' && stats.candidate
                ? {
                    candidateId: activeVanityJob.candidateId,
                    base: stats.candidate.base,
                    tag4: stats.candidate.tag4,
                    domain: stats.candidate.domain,
                    fqdnFsmp: `${stats.candidate.domain}.fsmp`,
                    domainPkHex: stats.candidate.domainPkHex,
                  }
                : null;
            return sendJson(res, 200, {
              ok: true,
              jobId,
              base: stats.base,
              targetTag4: stats.targetTag4,
              status: stats.status,
              attempts: stats.attempts,
              elapsedMs: stats.elapsedMs,
              keysPerSec: stats.keysPerSec,
              workers: stats.workers,
              expectedAvgAttempts: stats.expectedAvgAttempts,
              estimatedAvgSeconds: stats.estimatedAvgSeconds,
              error: stats.error,
              result: publicResult,
            });
          }
        }
        if (req.method === 'POST' && pathname === '/api/v1/setup/init-open') {
          const body = await readJson(req, 4 * 1024);
          let selectedBase = body.base;
          let selectedSeedHex = null;
          if (body.candidateId) {
            const cand = pendingSetupCandidates.get(String(body.candidateId));
            if (!cand) {
              return sendJson(res, 400, { error: 'Unknown or expired tag candidateId; generate a new proposal' });
            }
            if (body.base) {
              const reqBase = String(body.base).trim().toLowerCase();
              if (reqBase !== cand.base) {
                return sendJson(res, 400, { error: 'Selected candidate does not match the current domain base name' });
              }
            }
            if (storage.getDomain(cand.domain)) {
              return sendJson(res, 409, { error: `Domain ${cand.domain}.fsmp is already registered` });
            }
            selectedBase = cand.base;
            selectedSeedHex = cand.seedHex;
          } else {
            validateOpenBaseForVanity(selectedBase);
          }
          cancelActiveVanityJob();
          const created = storage.completeOpenSetup(selectedBase, selectedSeedHex, domainPowBits);
          pendingSetupCandidates.clear();
          refreshDomainMerkle(created.domain);
          gossipDomainClaimToPeers(created.domainClaim);
          return sendJson(res, 200, {
            ok: true,
            mode: 'open',
            domain: created.domain,
            fqdnFsmp: `${created.domain}.fsmp`,
            domainPkHex: created.domainPkHex,
            emergencyBackup: {
              domain: created.domain,
              domainPkHex: created.domainPkHex,
              seedHex: created.seedHex,
            },
          });
        }
        if (req.method === 'POST' && pathname === '/api/v1/setup/stage-org') {
          const body = await readJson(req, 16 * 1024);
          const rawDomainClaim = body.domainClaim || body;
          const domInfo = parseDomainName(rawDomainClaim.domain);
          if (domInfo.kind !== 'dns' || String(rawDomainClaim.mode || '').toLowerCase() !== 'org') {
            return sendJson(res, 400, {
              error: 'Organizational setup requires a DNS-anchored <fqdn>.fsmp domain with mode="org"',
            });
          }
          const verifiedDns = await verifyDnsDomainAnchor(
            domInfo.domain,
            rawDomainClaim.domainPkHex,
            'org',
          );
          const { record } = importExternalDomainClaim(rawDomainClaim, { verifiedDns });
          return sendJson(res, 200, {
            ok: true,
            domain: record.domainClaim.domain,
            status: record.status,
            anchorTier: record.anchorTier,
            expectedTxtHost: `_fsmp.${record.domainClaim.domain}`,
          });
        }
        if (req.method === 'POST' && pathname === '/api/v1/setup/verify-org-dns') {
          const body = await readJson(req, 8 * 1024);
          const fqdn = normalizeDomainName(body.domain);
          if (!fqdn.includes('.')) {
            return sendJson(res, 400, { error: 'Organizational setup requires a <fqdn>.fsmp domain' });
          }
          const domainRec = storage.getDomain(fqdn);
          if (!domainRec || domainRec.domainClaim.mode !== 'org') {
            return sendJson(res, 404, { error: 'Staged organizational domain not found' });
          }
          const anchor = await verifyDnsDomainAnchor(
            fqdn,
            domainRec.domainClaim.domainPkHex,
            'org',
          );
          if (!anchor && !body.allowPendingDns) {
            return sendJson(res, 403, {
              error: `DNS TXT verification on _fsmp.${fqdn} failed (publish signed v=fsmp1 TXT record first)`,
            });
          }
          const now = Date.now();
          let updated = domainRec;
          if (anchor) {
            updated = storage.putDomain({
              ...domainRec,
              status: 'active',
              anchorTier: 'dns-verified',
              anchorMethod: anchor.method,
              updatedAtMs: now,
            });
            storage.appendKtEntry('__domains__', {
              entryType: 'domain_dns_verified',
              subject: fqdn,
              pkHex: updated.domainClaim.domainPkHex,
              claimHashHex: updated.claimHashHex,
              epoch: updated.domainClaim.epoch,
              timestampMs: now,
            });
            gossipDomainClaimToPeers(updated.domainClaim);
          }
          cancelActiveVanityJob();
          pendingSetupCandidates.clear();
          storage.completeOrgSetup(fqdn);
          return sendJson(res, 200, {
            ok: true,
            mode: 'org',
            domain: fqdn,
            status: updated.status,
            anchorTier: updated.anchorTier,
            method: anchor?.method ?? null,
          });
        }
        return sendJson(res, 404, { error: 'Unknown setup endpoint' });
      }

      if (
        requireInitialSetup &&
        !storage.isSetupCompleted() &&
        pathname !== '/health' &&
        (pathname.startsWith('/api/v1/cds/') ||
          pathname === '/api/v1/relay/frame' ||
          pathname === '/api/v1/store' ||
          pathname.startsWith('/api/v1/prekeys/') ||
          pathname === '/ws')
      ) {
        return sendJson(res, 503, {
          error: 'Initial CDS-Relay setup required at /setup or via npm run setup',
          setupRequired: true,
        });
      }

      if (req.method === 'GET' && pathname === '/health') {
        sweepDomainLifecycles();
        return sendJson(res, 200, {
          protocol: 'FSMP',
          version: '0.9.2',
          role: 'cds-mirror-zk-relay',
          zeroKnowledge: true,
          setupRequired: requireInitialSetup && !storage.isSetupCompleted(),
          claimPowBits,
          domainPowBits,
          stampPowBits,
          peerCount: knownPeers.size,
          region: relayRegion,
          bootstrapPoolCapacity: BOOTSTRAP_SEED_SLOT_CAPACITY,
          liveCutThroughCount,
          onlinePresenceCount: presenceMap.size,
          ...storage.stats(),
        });
      }

      if (req.method === 'GET' && pathname === '/api/v1/peers') {
        const { selected } = activeMeshTargets();
        return sendJson(res, 200, {
          selfUrl: selfUrl || null,
          relayKtPkHex: storage.ktPkHex,
          region: relayRegion,
          peers: [...knownPeers],
          activeMeshPeers: selected,
          peerDetails: [...peerMeta.values()],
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
        const t0 = Date.now();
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
        const rttMs = Math.max(1, Date.now() - t0);
        knownPeers.add(safePeer);
        peerMeta.set(safePeer, {
          url: safePeer,
          relayPkHex: typeof h.relayKtPkHex === 'string' ? h.relayKtPkHex.toLowerCase() : null,
          subnetKey: ipSubnetKey(new URL(safePeer).hostname),
          region: normalizeMacroRegion(h.region),
          rttMs,
          healthy: true,
          lastSeenMs: Date.now(),
        });
        syncWithPeer(safePeer).catch(() => {});
        return sendJson(res, 200, { peers: [...knownPeers] });
      }

      // --- CDS Level-1 & Level-2 Endpoints (/api/v1/cds/*) ---
      if (req.method === 'GET' && pathname === '/api/v1/cds/export') {
        sweepDomainLifecycles();
        return sendJson(res, 200, {
          domainsSth: storage.getKtSth('__domains__'),
          domains: storage.getDomains(),
          domainRevocations: storage.getDomainRevocations(),
          claims: storage.getClaims().map((r) => r.claim),
          redirects: storage.getRedirects(),
        });
      }

      if (req.method === 'GET' && pathname === '/api/v1/cds/conflicts') {
        const limit = Number(url.searchParams.get('limit') ?? '100');
        return sendJson(res, 200, {
          conflicts: storage.getCdsConflicts(limit),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/cds/domain-commit') {
        const body = await readJson(req, 4 * 1024);
        const commitHex = String(body.commitHex || '').trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(commitHex)) {
          return sendJson(res, 400, { error: 'commitHex must be 64 hex chars' });
        }
        storage.putDomainCommit(commitHex, Date.now());
        return sendJson(res, 200, { ok: true, commitHex });
      }

      if (req.method === 'POST' && pathname === '/api/v1/cds/domain-claim') {
        const body = await readJson(req, 16 * 1024);
        const rawDomainClaim = body.domainClaim || body;
        const commitSaltHex = body.commitSaltHex || null;
        const rawIp = getRawClientIp(req);
        const originSubnet = ipSubnetKey(rawIp) || '';

        let verifiedDns = null;
        if (typeof rawDomainClaim.domain === 'string' && rawDomainClaim.domain.includes('.')) {
          try {
            const fqdn = normalizeDomainName(rawDomainClaim.domain);
            verifiedDns = await verifyDnsDomainAnchor(
              fqdn,
              rawDomainClaim.domainPkHex,
              String(rawDomainClaim.mode || '').toLowerCase(),
            );
          } catch {}
        }

        const { changed, record, claimHashHex } = importExternalDomainClaim(rawDomainClaim, {
          originSubnet,
          commitSaltHex,
          verifiedDns,
        });
        if (changed) {
          gossipDomainClaimToPeers(record.domainClaim);
        }
        return sendJson(res, 200, {
          status: record.status,
          domain: record.domainClaim.domain,
          domainPkHex: record.domainClaim.domainPkHex,
          mode: record.domainClaim.mode,
          anchorTier: record.anchorTier,
          claimHashHex,
          sth: storage.getKtSth('__domains__'),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/cds/domain-verify-dns') {
        const body = await readJson(req, 8 * 1024);
        const fqdn = normalizeDomainName(body.domain);
        if (!fqdn.includes('.')) {
          return sendJson(res, 400, { error: 'DNS verification requires a <fqdn>.fsmp domain' });
        }
        const domainRec = storage.getDomain(fqdn);
        if (!domainRec) {
          return sendJson(res, 404, { error: 'Domain not found' });
        }
        const anchor = await verifyDnsDomainAnchor(
          fqdn,
          domainRec.domainClaim.domainPkHex,
          domainRec.domainClaim.mode,
        );
        if (!anchor) {
          return sendJson(res, 403, {
            error: `DNS TXT verification on _fsmp.${fqdn} failed (publish signed v=fsmp1 TXT record first)`,
          });
        }
        const now = Date.now();
        const updated = storage.putDomain({
          ...domainRec,
          status: 'active',
          anchorTier: 'dns-verified',
          anchorMethod: anchor.method,
          updatedAtMs: now,
        });
        storage.appendKtEntry('__domains__', {
          entryType: 'domain_dns_verified',
          subject: fqdn,
          pkHex: updated.domainClaim.domainPkHex,
          claimHashHex: updated.claimHashHex,
          epoch: updated.domainClaim.epoch,
          timestampMs: now,
        });
        gossipDomainClaimToPeers(updated.domainClaim);
        return sendJson(res, 200, {
          domain: fqdn,
          status: 'active',
          anchorTier: 'dns-verified',
          method: anchor.method,
          sth: storage.getKtSth('__domains__'),
        });
      }

      if (req.method === 'GET' && pathname === '/api/v1/cds/domains') {
        sweepDomainLifecycles();
        const mode = url.searchParams.get('mode');
        const status = url.searchParams.get('status');
        const list = storage.getDomains({ mode: mode || null, status: status || null }).map((rec) => ({
          domain: rec.domainClaim.domain,
          domainPkHex: rec.domainClaim.domainPkHex,
          mode: rec.domainClaim.mode,
          status: rec.status,
          anchorTier: rec.anchorTier,
          defaultPolicyTag: rec.domainClaim.defaultPolicyTag,
          originRelayPkHex: rec.domainClaim.originRelayPkHex,
          treeSize: storage.getKtSth(rec.domainClaim.domain).treeSize,
          mailboxCount: storage.countDomainMailboxes(rec.domainClaim.domain),
          createdAtMs: rec.createdAtMs,
          domainClaim: rec.domainClaim,
          claimHashHex: rec.claimHashHex,
        }));
        return sendJson(res, 200, {
          domains: list,
          sth: storage.getKtSth('__domains__'),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/cds/bind') {
        const body = await readJson(req, 64 * 1024);
        const { normalizedClaim, parsedAddress } = verifyClaimSignatureAndPow(body, claimPowBits);
        const dom = parsedAddress.domain;
        const domainRec = storage.getDomain(dom);
        if (!domainRec || dom !== storage.localCdsDomain) {
          return sendJson(res, 404, { error: `Domain '${dom}' is not hosted as a local CDS on this relay` });
        }
        if (domainRec.domainClaim.mode !== 'open') {
          return sendJson(res, 403, { error: 'CDS genesis bind is only for open domains' });
        }
        if (normalizedClaim.epoch !== 1) {
          return sendJson(res, 400, { error: 'CDS genesis bind is strictly for epoch 1' });
        }
        const existing = storage.getClaim(normalizedClaim.address);
        if (existing) {
          if (existing.claim.ed25519PkHex === normalizedClaim.ed25519PkHex && existing.claim.cdsBindSigHex) {
            return sendJson(res, 200, {
              domain: dom,
              domainPkHex: domainRec.domainClaim.domainPkHex,
              cdsBindSigHex: existing.claim.cdsBindSigHex,
            });
          }
          return sendJson(res, 409, { error: 'Address already claimed in this domain' });
        }
        const confusable = storage.findConflictingClaimByLocalSkeleton(
          dom,
          parsedAddress.localSkeleton,
          normalizedClaim.address,
        );
        if (confusable.length > 0) {
          return sendJson(res, 409, { error: 'Confusable address already claimed in this domain' });
        }
        const bound = storage.signLocalCdsBind(
          dom,
          normalizedClaim.address,
          normalizedClaim.ed25519PkHex,
        );
        return sendJson(res, 200, { domain: dom, ...bound });
      }

      if (req.method === 'POST' && pathname === '/api/v1/cds/claim') {
        const rawBody = await readJson(req, 64 * 1024);
        const parsed = parseFsmpAddress(rawBody.address);
        const domRec = storage.getDomain(parsed.domain);
        let preparedClaim = rawBody;
        if (domRec && domRec.domainClaim.mode === 'open' && Number(rawBody.epoch) === 1 && !rawBody.cdsBindSigHex) {
          preparedClaim = await obtainOriginCdsBindIfMissing(rawBody, domRec);
        }
        const { changed, normalizedClaim, claimHashHex, domain } = importExternalClaim(preparedClaim);
        if (changed) {
          gossipClaimToPeers(normalizedClaim);
        }
        const merkle = getDomainMerkle(domain);
        return sendJson(res, 200, {
          status: 'registered',
          domain,
          address: normalizedClaim.address,
          claim: normalizedClaim,
          claimHashHex,
          merkleRoot: merkle.rootHex,
          proof: merkle.proofs.get(normalizedClaim.address),
          domainClaim: storage.getDomain(domain).domainClaim,
          sth: storage.getKtSth(domain),
          ktProof: storage.getKtInclusionProofForSubject(domain, normalizedClaim.address),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/cds/redirect') {
        const body = await readJson(req, 16 * 1024);
        const { changed, redir } = importExternalRedirect(body);
        if (changed) {
          for (const peer of knownPeers) {
            safeFetch(`${peer}/api/v1/cds/redirect`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify(redir),
              timeoutMs: 4000,
            }).catch(() => {});
          }
        }
        return sendJson(res, 200, {
          status: 'redirected',
          redirect: redir,
          sth: storage.getKtSth(redir.oldDomain),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/cds/org-revoke') {
        const body = await readJson(req, 16 * 1024);
        const { changed, rev, evicted } = importExternalOrgRevocation(body);
        if (changed) {
          gossipOrgRevocationToPeers(rev);
        }
        const merkle = getDomainMerkle(rev.domain);
        return sendJson(res, 200, {
          status: 'revoked',
          domain: rev.domain,
          address: rev.address,
          minValidEpoch: rev.minValidEpoch,
          evicted,
          merkleRoot: merkle.rootHex,
          sth: storage.getKtSth(rev.domain),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/cds/heartbeat') {
        const body = await readJson(req, 16 * 1024);
        const parsed = parseFsmpAddress(body.address);
        const domainRec = storage.getDomain(parsed.domain);
        if (domainRec && domainRec.domainClaim.mode === 'org') {
          const rev = storage.getDomainRevocation(parsed.canonical);
          const existingCheck = storage.getClaim(parsed.canonical);
          if (
            rev &&
            (!existingCheck ||
              existingCheck.claim.epoch < rev.minValidEpoch ||
              (rev.revokedEd25519PkHex &&
                existingCheck.claim.ed25519PkHex === rev.revokedEd25519PkHex.toLowerCase()) ||
              storage.isMailboxKeyRevoked(existingCheck.claim.ed25519PkHex))
          ) {
            return sendJson(res, 403, { error: 'Mailbox has been revoked by org domain authority' });
          }
        }
        const existing = storage.getClaim(parsed.canonical);
        if (!existing) return sendJson(res, 404, { error: 'Address not registered' });
        const now = Date.now();
        const tsNum = Number(body.timestampMs);
        if (!Number.isFinite(tsNum) || Math.abs(now - tsNum) > 300_000) {
          return sendJson(res, 401, { error: 'Heartbeat timestamp outside +-5m window' });
        }
        if (
          !verifyHeartbeatSignature(
            parsed.canonical,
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
          address: parsed.canonical,
          expiresAtMs: now + CLAIM_EXPIRY_DAYS * MS_PER_DAY,
        });
      }

      if (req.method === 'GET' && pathname.startsWith('/api/v1/cds/resolve/')) {
        const rawAddr = decodeURIComponent(pathname.slice('/api/v1/cds/resolve/'.length));
        const parsed = parseFsmpAddress(rawAddr);
        const domainRec = storage.getDomain(parsed.domain);
        const record = storage.getClaim(parsed.canonical);
        if (!domainRec || !record) return sendJson(res, 404, { error: 'Address not found' });
        const merkle = getDomainMerkle(parsed.domain);
        return sendJson(res, 200, {
          domain: parsed.domain,
          domainClaim: domainRec.domainClaim,
          domainStatus: domainRec.status,
          anchorTier: domainRec.anchorTier,
          claim: record.claim,
          claimHashHex: record.claimHashHex,
          merkleRoot: merkle.rootHex,
          proof: merkle.proofs.get(parsed.canonical),
          sth: storage.getKtSth(parsed.domain),
          ktProof: storage.getKtInclusionProofForSubject(parsed.domain, parsed.canonical),
          redirect: storage.getRedirect(parsed.canonical),
        });
      }

      // Per-domain routes: /api/v1/cds/domain/:domain[/(bucket/:prefix|kt/sth|kt/consistency|kt/entries)]
      if (req.method === 'GET' && pathname.startsWith('/api/v1/cds/domain/')) {
        const rest = pathname.slice('/api/v1/cds/domain/'.length);
        const parts = rest.split('/');
        const rawDom = decodeURIComponent(parts[0] || '');
        const cleanDom =
          rawDom.toLowerCase() === '__domains__' ? '__domains__' : normalizeDomainName(rawDom);

        if (parts.length === 1) {
          sweepDomainLifecycles();
          const rec = storage.getDomain(cleanDom);
          if (!rec) return sendJson(res, 404, { error: 'Domain not found' });
          return sendJson(res, 200, {
            domain: cleanDom,
            status: rec.status,
            anchorTier: rec.anchorTier,
            anchorMethod: rec.anchorMethod,
            domainClaim: rec.domainClaim,
            claimHashHex: rec.claimHashHex,
            domainsSth: storage.getKtSth('__domains__'),
            domainsKtProof: storage.getKtInclusionProofForSubject('__domains__', cleanDom),
            sth: storage.getKtSth(cleanDom),
          });
        }

        if (parts.length === 3 && parts[1] === 'bucket') {
          sweepDomainLifecycles();
          const prefix = parts[2].toLowerCase();
          if (!/^[0-9a-f]{1,4}$/.test(prefix)) {
            return sendJson(res, 400, { error: 'Prefix must be 1..4 hex chars' });
          }
          const rec = storage.getDomain(cleanDom);
          if (!rec) return sendJson(res, 404, { error: 'Domain not found' });
          const merkle = getDomainMerkle(cleanDom);
          const sth = storage.getKtSth(cleanDom);
          const entries = storage.getClaimsByDomainAndPrefix(cleanDom, prefix).map((r) => ({
            claim: r.claim,
            claimHashHex: r.claimHashHex,
            proof: merkle.proofs.get(r.claim.address),
            ktProof: storage.getKtInclusionProofForSubject(cleanDom, r.claim.address),
            redirect: storage.getRedirect(r.claim.address),
          }));
          return sendJson(res, 200, {
            domain: cleanDom,
            domainStatus: rec.status,
            anchorTier: rec.anchorTier,
            domainClaim: rec.domainClaim,
            prefix,
            merkleRoot: merkle.rootHex,
            sth,
            entries,
          });
        }

        if (parts.length === 3 && parts[1] === 'kt' && parts[2] === 'sth') {
          return sendJson(res, 200, storage.getKtSth(cleanDom));
        }

        if (parts.length === 3 && parts[1] === 'kt' && parts[2] === 'consistency') {
          const fromSize = Number(url.searchParams.get('from') ?? '0');
          const toParam = url.searchParams.get('to');
          const toSize = toParam !== null ? Number(toParam) : null;
          const cons = storage.getKtConsistencyProof(cleanDom, fromSize, toSize);
          return sendJson(res, 200, {
            ...cons,
            sth: storage.getKtSth(cleanDom),
          });
        }

        if (parts.length === 3 && parts[1] === 'kt' && parts[2] === 'entries') {
          const start = Number(url.searchParams.get('start') ?? '0');
          const limit = Number(url.searchParams.get('limit') ?? '100');
          return sendJson(res, 200, {
            ...storage.getKtEntries(cleanDom, start, limit),
            sth: storage.getKtSth(cleanDom),
          });
        }
      }

      // --- Transport Plane (Strictly Opaque mailboxTagHex) ---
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
          ? verifyPrekeyRecord({ ...body.signedPrekey, kind: 'signed' }, tag, claims, now)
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
        return sendJson(res, 200, { mailboxTagHex: tag, ...bundle });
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
        const uploaderHash = ipKey.slice(0, 16);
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
    sweepDomainLifecycles();
    if (res.expiredClaims > 0) {
      for (const d of storage.getDomains()) refreshDomainMerkle(d.domainClaim.domain);
    }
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
    cancelActiveVanityJob();
    pendingSetupCandidates.clear();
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

  return { server, wss, storage, syncWithPeersOnce, sweepDomainLifecycles, knownPeers };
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
