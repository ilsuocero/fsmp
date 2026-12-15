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
  parseFrameHeader,
  verifyClaimSignatureAndPow,
  verifyHeartbeatSignature,
} from './crypto.js';
import { RelayStorage } from './storage.js';

const COVER_FRAME_KIND = 0xff;
const MS_PER_DAY = 86_400_000;

export function createFsmpRelayServer(options = {}) {
  const dataDir = options.dataDir ?? process.env.FSMP_DATA_DIR ?? './data';
  const claimPowBits = Number(options.claimPowBits ?? process.env.FSMP_POW_BITS ?? 14);
  const stampPowBits = Number(options.stampPowBits ?? process.env.FSMP_STAMP_BITS ?? 12);

  const storage = new RelayStorage(dataDir);
  let merkleState = buildMerkleTree(storage.getClaims());

  // WebSocket subscribers: mailboxTagHex -> Set<WebSocket>
  const subscribers = new Map();

  function refreshMerkle() {
    merkleState = buildMerkleTree(storage.getClaims());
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
      const url = new URL(req.url ?? '/', 'http://localhost');
      const pathname = url.pathname;

      if (req.method === 'GET' && pathname === '/health') {
        return sendJson(res, 200, {
          protocol: 'FSMP',
          version: '0.1',
          role: 'seed-ledger-zk-relay',
          zeroKnowledge: true,
          claimPowBits,
          stampPowBits,
          frameSizeBytes: FRAME_SIZE,
          blobChunkBytes: BLOB_CHUNK_SIZE,
          merkleRoot: merkleState.rootHex,
          ...storage.stats(),
        });
      }

      if (req.method === 'POST' && pathname === '/api/v1/ledger/claim') {
        const body = await readJson(req, 64 * 1024);
        const { normalizedClaim, claimHashHex, addressHashHex } = verifyClaimSignatureAndPow(
          body,
          claimPowBits,
        );

        const now = Date.now();
        const existing = storage.getClaim(normalizedClaim.address);
        if (existing) {
          const isExpired = now > existing.expiresAtMs;
          const sameOwner = existing.claim.ed25519PkHex === normalizedClaim.ed25519PkHex;
          if (!isExpired && !sameOwner) {
            return sendJson(res, 409, { error: 'Address already claimed by another key' });
          }
          if (sameOwner && normalizedClaim.epoch < existing.claim.epoch) {
            return sendJson(res, 409, { error: 'Epoch rollback rejected' });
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

  return { server, wss, storage };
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
