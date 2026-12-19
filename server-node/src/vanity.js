import crypto from 'node:crypto';
import os from 'node:os';
import { Worker } from 'node:worker_threads';
import { ed25519 } from '@noble/curves/ed25519';
import {
  blake3,
  bytesToHex,
  deriveDomainTag4,
  deriveSovereignDomain,
  isReservedDomainSkeleton,
  isValidSovereignBase,
  labelSkeleton,
} from './crypto.js';

const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const SK_DOMAIN_SEP = Buffer.from('FSMP-DOMAIN-ROOT-SK-v2', 'utf8');
const TAG_DOMAIN_SEP = Buffer.from('FSMP-DOM-TAG-v1', 'utf8');

const READABLE_TAG_RE = /^[bcdfglmnprstvzk][aeiou][bcdfglmnprstvzk][aeiou]$/;
const VALID_TAG4_RE = /^[a-z2-7]{4}$/;
const WORKER_URL = new URL('./vanity-worker.js', import.meta.url);

export function isValidTag4(raw) {
  return VALID_TAG4_RE.test(String(raw || '').trim().toLowerCase());
}

export function isReadableTag4(raw) {
  return READABLE_TAG_RE.test(String(raw || '').trim().toLowerCase());
}

export function validateOpenBaseForVanity(rawBase) {
  const cleanBase = String(rawBase || '').trim().toLowerCase();
  if (!isValidSovereignBase(cleanBase)) {
    throw Object.assign(
      new Error(
        `Invalid sovereign domain base: "${rawBase}" (must be 4-24 chars, start with a-z, lowercase letters/digits/single hyphens)`,
      ),
      { statusCode: 400 },
    );
  }
  if (isReservedDomainSkeleton(labelSkeleton(cleanBase))) {
    throw Object.assign(
      new Error(`Reserved brand or system domain skeleton: ${cleanBase}`),
      { statusCode: 403 },
    );
  }
  return cleanBase;
}

export function deriveOpenCandidateFromSeed(rawBase, rawSeedHex) {
  const base = validateOpenBaseForVanity(rawBase);
  const seedHex = String(rawSeedHex || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(seedHex)) {
    throw new Error('seedHex must be 64 lowercase hex characters');
  }
  const privKey = blake3(Buffer.concat([SK_DOMAIN_SEP, Buffer.from(seedHex, 'hex')]));
  const pkBytes = ed25519.getPublicKey(privKey);
  const tag4 = deriveDomainTag4(pkBytes);
  const domain = deriveSovereignDomain(base, pkBytes);
  return {
    base,
    tag4,
    domain,
    domainPkHex: bytesToHex(pkBytes),
    seedHex,
  };
}

/**
 * Generates `count` sovereign domain proposals with pronounceable CVCV base32 tags
 * derived from full 256-bit CSPRNG seeds using fast OpenSSL Ed25519 keygen.
 */
export function generateReadableProposals(
  rawBase,
  { count = 8, isDomainTaken = null, maxAttempts = 200_000 } = {},
) {
  const base = validateOpenBaseForVanity(rawBase);
  const want = Math.max(1, Math.min(24, Number(count) || 8));

  const skInput = Buffer.allocUnsafe(SK_DOMAIN_SEP.length + 32);
  SK_DOMAIN_SEP.copy(skInput, 0);
  const pkcs8Der = Buffer.allocUnsafe(PKCS8_PREFIX.length + 32);
  PKCS8_PREFIX.copy(pkcs8Der, 0);
  const tagInput = Buffer.allocUnsafe(TAG_DOMAIN_SEP.length + 32);
  TAG_DOMAIN_SEP.copy(tagInput, 0);

  const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';
  const results = [];
  const seenTags = new Set();
  let attempts = 0;

  while (results.length < want && attempts < maxAttempts) {
    attempts += 1;
    crypto.randomFillSync(skInput, SK_DOMAIN_SEP.length, 32);
    const privKey = blake3(skInput);
    pkcs8Der.set(privKey, PKCS8_PREFIX.length);
    const keyObj = crypto.createPrivateKey({ key: pkcs8Der, format: 'der', type: 'pkcs8' });
    const spki = crypto.createPublicKey(keyObj).export({ format: 'der', type: 'spki' });
    const pkBytes = spki.subarray(12);

    tagInput.set(pkBytes, TAG_DOMAIN_SEP.length);
    const b = blake3(tagInput);
    const tag4 =
      BASE32[(b[0] >> 3) & 0x1f] +
      BASE32[((b[0] & 0x07) << 2) | ((b[1] >> 6) & 0x03)] +
      BASE32[(b[1] >> 1) & 0x1f] +
      BASE32[((b[1] & 0x01) << 4) | ((b[2] >> 4) & 0x0f)];

    if (!READABLE_TAG_RE.test(tag4) || seenTags.has(tag4)) continue;
    const domain = `${base}-${tag4}`;
    if (typeof isDomainTaken === 'function' && isDomainTaken(domain)) continue;

    seenTags.add(tag4);
    results.push({
      base,
      tag4,
      domain,
      domainPkHex: Buffer.from(pkBytes).toString('hex'),
      seedHex: skInput.subarray(SK_DOMAIN_SEP.length).toString('hex'),
    });
  }

  return { base, proposals: results, attempts };
}

/**
 * Starts an asynchronous multi-worker vanity tag miner for `<base>-<targetTag4>`.
 * Uses full 256-bit CSPRNG seeds; terminates all workers immediately on match or cancel.
 */
export function startVanityMiningJob(
  rawBase,
  rawTag4,
  { workersCount = null, maxAttemptsPerWorker = 0 } = {},
) {
  const base = validateOpenBaseForVanity(rawBase);
  const targetTag4 = String(rawTag4 || '').trim().toLowerCase();
  if (!isValidTag4(targetTag4)) {
    throw Object.assign(
      new Error(
        `Invalid vanity tag "${rawTag4}": must be exactly 4 RFC 4648 base32 characters (a-z and digits 2-7; 0, 1, 8, 9 are not allowed)`,
      ),
      { statusCode: 400 },
    );
  }

  const cpuCount = typeof os.availableParallelism === 'function' ? os.availableParallelism() : os.cpus().length;
  const numWorkers = Math.max(1, Math.min(4, Number(workersCount) || cpuCount || 1));
  const startedAtMs = Date.now();
  let attempts = 0;
  let status = 'running';
  let result = null;
  let errorMsg = null;
  let settled = false;
  let finishedWorkers = 0;
  const workers = [];

  const cleanupWorkers = () => {
    for (const w of workers) {
      try {
        w.terminate();
      } catch {}
    }
  };

  let resolvePromise;
  const promise = new Promise((resolve) => {
    resolvePromise = resolve;
  });

  const finish = (finalStatus, payload = null, err = null) => {
    if (settled) return;
    settled = true;
    status = finalStatus;
    result = payload;
    errorMsg = err;
    cleanupWorkers();
    resolvePromise({ status: finalStatus, result: payload, error: err, attempts });
  };

  for (let i = 0; i < numWorkers; i++) {
    const w = new Worker(WORKER_URL, {
      workerData: { base, targetTag4, maxAttemptsPerWorker },
    });
    workers.push(w);
    w.on('message', (msg) => {
      if (msg && typeof msg.delta === 'number') {
        attempts += msg.delta;
      }
      if (!msg || settled) return;
      if (msg.type === 'found' && msg.candidate) {
        finish('found', msg.candidate, null);
      } else if (msg.type === 'error') {
        finish('failed', null, msg.error || 'Worker error');
      } else if (msg.type === 'done') {
        finishedWorkers += 1;
        if (finishedWorkers >= numWorkers) {
          finish('exhausted', null, 'Maximum attempts reached without a match');
        }
      }
    });
    w.on('error', (err) => {
      if (!settled) {
        finish('failed', null, String(err?.message || err));
      }
    });
    w.on('exit', () => {
      if (!settled) {
        finishedWorkers += 1;
        if (finishedWorkers >= numWorkers) {
          finish('exhausted', null, 'Workers exited without a match');
        }
      }
    });
  }

  return {
    base,
    targetTag4,
    workers: numWorkers,
    startedAtMs,
    promise,
    cancel() {
      if (!settled) {
        finish('cancelled', null, null);
      }
    },
    getStats() {
      const elapsedMs = Math.max(1, Date.now() - startedAtMs);
      const keysPerSec = Math.round((attempts / elapsedMs) * 1000);
      return {
        base,
        targetTag4,
        status,
        attempts,
        elapsedMs,
        keysPerSec,
        workers: numWorkers,
        expectedAvgAttempts: 1_048_576,
        estimatedAvgSeconds: keysPerSec > 0 ? Math.max(1, Math.round(1_048_576 / keysPerSec)) : null,
        error: errorMsg,
        candidate: result,
      };
    },
  };
}
