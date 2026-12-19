import crypto from 'node:crypto';
import { parentPort, workerData } from 'node:worker_threads';
import { blake3 } from '@noble/hashes/blake3';

const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
const SK_DOMAIN_SEP = Buffer.from('FSMP-DOMAIN-ROOT-SK-v2', 'utf8');
const TAG_DOMAIN_SEP = Buffer.from('FSMP-DOM-TAG-v1', 'utf8');

const PROGRESS_BATCH = 4000;

function encodeTargetBytes(tag4) {
  const t0 = BASE32_ALPHABET.indexOf(tag4[0]);
  const t1 = BASE32_ALPHABET.indexOf(tag4[1]);
  const t2 = BASE32_ALPHABET.indexOf(tag4[2]);
  const t3 = BASE32_ALPHABET.indexOf(tag4[3]);
  if (t0 < 0 || t1 < 0 || t2 < 0 || t3 < 0) {
    throw new Error(`Invalid base32 tag4: ${tag4}`);
  }
  const b0 = ((t0 << 3) | (t1 >> 2)) & 0xff;
  const b1 = (((t1 & 0x03) << 6) | (t2 << 1) | ((t3 >> 4) & 0x01)) & 0xff;
  const b2High = ((t3 & 0x0f) << 4) & 0xf0;
  return { b0, b1, b2High };
}

function runWorker() {
  const { base, targetTag4, maxAttemptsPerWorker = 0 } = workerData;
  const { b0, b1, b2High } = encodeTargetBytes(targetTag4);

  // Pre-allocated buffers to minimize hot-loop allocations
  const skInput = Buffer.allocUnsafe(SK_DOMAIN_SEP.length + 32);
  SK_DOMAIN_SEP.copy(skInput, 0);

  const pkcs8Der = Buffer.allocUnsafe(PKCS8_PREFIX.length + 32);
  PKCS8_PREFIX.copy(pkcs8Der, 0);

  const tagInput = Buffer.allocUnsafe(TAG_DOMAIN_SEP.length + 32);
  TAG_DOMAIN_SEP.copy(tagInput, 0);

  let sinceReport = 0;
  let total = 0;

  while (maxAttemptsPerWorker <= 0 || total < maxAttemptsPerWorker) {
    crypto.randomFillSync(skInput, SK_DOMAIN_SEP.length, 32);
    const privKey = blake3(skInput);
    pkcs8Der.set(privKey, PKCS8_PREFIX.length);

    const keyObj = crypto.createPrivateKey({
      key: pkcs8Der,
      format: 'der',
      type: 'pkcs8',
    });
    const spki = crypto.createPublicKey(keyObj).export({ format: 'der', type: 'spki' });
    const pkBytes = spki.subarray(12);

    tagInput.set(pkBytes, TAG_DOMAIN_SEP.length);
    const h = blake3(tagInput);

    total += 1;
    sinceReport += 1;

    if (h[0] === b0 && h[1] === b1 && (h[2] & 0xf0) === b2High) {
      const seedHex = skInput.subarray(SK_DOMAIN_SEP.length).toString('hex');
      const domainPkHex = Buffer.from(pkBytes).toString('hex');
      parentPort.postMessage({
        type: 'found',
        delta: sinceReport,
        candidate: {
          base,
          tag4: targetTag4,
          domain: `${base}-${targetTag4}`,
          domainPkHex,
          seedHex,
        },
      });
      return;
    }

    if (sinceReport >= PROGRESS_BATCH) {
      parentPort.postMessage({ type: 'progress', delta: sinceReport });
      sinceReport = 0;
    }
  }

  parentPort.postMessage({ type: 'done', delta: sinceReport });
}

try {
  runWorker();
} catch (err) {
  parentPort.postMessage({ type: 'error', error: String(err?.message || err) });
}
