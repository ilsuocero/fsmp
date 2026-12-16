import { blake3 as nobleBlake3 } from '@noble/hashes/blake3';
import { ed25519 } from '@noble/curves/ed25519';

const encoder = new TextEncoder();

export const FRAME_SIZE = 4096;
export const BLOB_CHUNK_SIZE = 262144; // 256 KiB
export const FRAME_MAGIC = new Uint8Array([0x46, 0x53, 0x4d, 0x50, 0x30, 0x31]); // "FSMP01"
export const CLAIM_EXPIRY_DAYS = 730;

export function utf8(str) {
  return encoder.encode(str);
}

export function blake3(bytes) {
  return nobleBlake3(bytes);
}

export function bytesToHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error('Invalid hex string');
  }
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

export function concatBytes(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function hasLeadingZeroBits(bytes, bits) {
  if (bits <= 0) return true;
  const fullBytes = Math.floor(bits / 8);
  const remBits = bits % 8;
  if (fullBytes > bytes.length) return false;
  for (let i = 0; i < fullBytes; i++) {
    if (bytes[i] !== 0) return false;
  }
  if (remBits > 0) {
    const mask = 0xff << (8 - remBits);
    if ((bytes[fullBytes] & mask) !== 0) return false;
  }
  return true;
}

export function isValidLabel(s) {
  return (
    typeof s === 'string' &&
    s.length >= 1 &&
    s.length <= 64 &&
    /^[a-z0-9._-]+$/.test(s) &&
    !s.startsWith('.') &&
    !s.endsWith('.')
  );
}

export function normalizeOrgName(org) {
  if (typeof org !== 'string') throw new Error('Organization name must be a string');
  const trimmed = org.trim().toLowerCase();
  if (!isValidLabel(trimmed)) {
    throw new Error('Invalid organization name');
  }
  return trimmed;
}

export function normalizeAddress(addr) {
  if (typeof addr !== 'string') throw new Error('Address must be a string');
  const trimmed = addr.trim().toLowerCase();
  if (!trimmed.startsWith('p:') && !trimmed.startsWith('o:')) {
    throw new Error('Address must start with p: or o:');
  }
  if (trimmed.length < 3 || trimmed.length > 160) {
    throw new Error('Address length out of bounds');
  }
  return trimmed;
}

export function computeOrgRootCanonical(orgClaim) {
  const org = normalizeOrgName(orgClaim.org);
  return [
    'FSMP-ORG-ROOT-v1',
    org,
    orgClaim.orgRootPkHex.toLowerCase(),
    orgClaim.defaultPolicyTag,
    String(orgClaim.epoch),
    String(orgClaim.powNonce),
  ].join('|');
}

export function computeOrgRootHash(orgClaim) {
  return blake3(utf8(computeOrgRootCanonical(orgClaim)));
}

export function verifyOrgRootClaim(orgClaim, requiredOrgPowBits) {
  if (!orgClaim || typeof orgClaim !== 'object') {
    throw new Error('Org claim must be an object');
  }
  const org = normalizeOrgName(orgClaim.org);
  const orgRootPk = hexToBytes(orgClaim.orgRootPkHex);
  const sig = hexToBytes(orgClaim.sigHex);
  if (orgRootPk.length !== 32) throw new Error('orgRootPkHex must be 32 bytes');
  if (sig.length !== 64) throw new Error('sigHex must be 64 bytes');
  if (typeof orgClaim.defaultPolicyTag !== 'string' || orgClaim.defaultPolicyTag.length === 0) {
    throw new Error('defaultPolicyTag is required');
  }
  if (!Number.isInteger(orgClaim.epoch) || orgClaim.epoch < 1) {
    throw new Error('epoch must be a positive integer');
  }
  if (!Number.isInteger(orgClaim.powNonce) || orgClaim.powNonce < 0) {
    throw new Error('powNonce must be a non-negative integer');
  }

  const normalized = { ...orgClaim, org };
  const claimHash = computeOrgRootHash(normalized);
  if (!hasLeadingZeroBits(claimHash, requiredOrgPowBits)) {
    throw new Error(`Insufficient org PoW difficulty (requires ${requiredOrgPowBits} leading zero bits)`);
  }
  if (!ed25519.verify(sig, claimHash, orgRootPk)) {
    throw new Error('Invalid Ed25519 org root claim signature');
  }

  return {
    normalizedOrgClaim: {
      org,
      orgRootPkHex: bytesToHex(orgRootPk),
      defaultPolicyTag: orgClaim.defaultPolicyTag,
      epoch: orgClaim.epoch,
      powNonce: Number(orgClaim.powNonce),
      sigHex: bytesToHex(sig),
    },
    claimHashHex: bytesToHex(claimHash),
  };
}

export function computeOrgCertCanonical(address, ed25519PkHex, orgRootPkHex, policyTag) {
  return [
    'FSMP-ORG-CERT-v1',
    normalizeAddress(address),
    ed25519PkHex.toLowerCase(),
    orgRootPkHex.toLowerCase(),
    policyTag,
  ].join('|');
}

export function computeOrgInviteCanonical(
  address,
  invitePkHex,
  orgRootPkHex,
  policyTag,
  expiresAtMs,
) {
  return [
    'FSMP-ORG-INVITE-v1',
    normalizeAddress(address),
    invitePkHex.toLowerCase(),
    orgRootPkHex.toLowerCase(),
    policyTag,
    String(expiresAtMs),
  ].join('|');
}

export function computeInviteBindCanonical(address, mailboxEd25519PkHex, invitePkHex) {
  return [
    'FSMP-INVITE-BIND-v1',
    normalizeAddress(address),
    mailboxEd25519PkHex.toLowerCase(),
    invitePkHex.toLowerCase(),
  ].join('|');
}

export function verifyOrgDelegationCert(
  address,
  ed25519PkHex,
  orgRootPkHex,
  policyTag,
  orgCertSigHex,
) {
  const addr = normalizeAddress(address);
  if (!addr.startsWith('o:')) {
    throw new Error('Org delegation certificate is only valid for o: addresses');
  }
  const edPk = hexToBytes(ed25519PkHex);
  const orgRootPk = hexToBytes(orgRootPkHex);
  if (edPk.length !== 32) throw new Error('ed25519PkHex must be 32 bytes');
  if (orgRootPk.length !== 32) throw new Error('orgRootPkHex must be 32 bytes');

  const sigStr = String(orgCertSigHex || '').trim().toLowerCase();
  if (sigStr.startsWith('invite1:')) {
    const parts = sigStr.slice('invite1:'.length).split(':');
    if (parts.length !== 4) {
      throw new Error('Malformed invite1 delegation certificate');
    }
    const [invitePkHex, expiresStr, grantSigHex, bindSigHex] = parts;
    const invitePk = hexToBytes(invitePkHex);
    const grantSig = hexToBytes(grantSigHex);
    const bindSig = hexToBytes(bindSigHex);
    if (invitePk.length !== 32 || grantSig.length !== 64 || bindSig.length !== 64) {
      throw new Error('Invalid invite1 certificate key or signature length');
    }
    if (!/^\d+$/.test(expiresStr)) {
      throw new Error('Invalid invite1 expiration timestamp');
    }
    const grantDigest = blake3(
      utf8(
        computeOrgInviteCanonical(
          addr,
          bytesToHex(invitePk),
          bytesToHex(orgRootPk),
          policyTag,
          expiresStr,
        ),
      ),
    );
    if (!ed25519.verify(grantSig, grantDigest, orgRootPk)) {
      throw new Error('Invalid org root invite grant signature');
    }
    const bindDigest = blake3(
      utf8(computeInviteBindCanonical(addr, bytesToHex(edPk), bytesToHex(invitePk))),
    );
    if (!ed25519.verify(bindSig, bindDigest, invitePk)) {
      throw new Error('Invalid invite binding signature');
    }
    return {
      orgRootPkHex: bytesToHex(orgRootPk),
      orgCertSigHex: `invite1:${bytesToHex(invitePk)}:${expiresStr}:${bytesToHex(grantSig)}:${bytesToHex(bindSig)}`,
      expiresAtMs: Number(expiresStr),
    };
  }

  const sig = hexToBytes(sigStr);
  if (sig.length !== 64) throw new Error('orgCertSigHex must be 64 bytes');

  const digest = blake3(
    utf8(computeOrgCertCanonical(addr, bytesToHex(edPk), bytesToHex(orgRootPk), policyTag)),
  );
  if (!ed25519.verify(sig, digest, orgRootPk)) {
    throw new Error('Invalid Ed25519 org delegation certificate signature');
  }
  return {
    orgRootPkHex: bytesToHex(orgRootPk),
    orgCertSigHex: bytesToHex(sig),
    expiresAtMs: null,
  };
}

export function computeClaimCanonical(claim) {
  const addr = normalizeAddress(claim.address);
  return [
    'FSMP-CLAIM-v1',
    addr,
    claim.ed25519PkHex.toLowerCase(),
    claim.x25519PkHex.toLowerCase(),
    claim.mlkem768PkHex.toLowerCase(),
    claim.mailboxTagHex.toLowerCase(),
    claim.policyTag,
    String(claim.epoch),
    String(claim.powNonce),
  ].join('|');
}

export function computeClaimHash(claim) {
  return blake3(utf8(computeClaimCanonical(claim)));
}

export function verifyClaimSignatureAndPow(claim, requiredPowBits) {
  const addr = normalizeAddress(claim.address);
  const edPk = hexToBytes(claim.ed25519PkHex);
  const xPk = hexToBytes(claim.x25519PkHex);
  const mlPk = hexToBytes(claim.mlkem768PkHex);
  const mailboxTag = hexToBytes(claim.mailboxTagHex);
  const sig = hexToBytes(claim.sigHex);

  if (edPk.length !== 32) throw new Error('ed25519PkHex must be 32 bytes');
  if (xPk.length !== 32) throw new Error('x25519PkHex must be 32 bytes');
  if (mlPk.length !== 1184) throw new Error('mlkem768PkHex must be 1184 bytes (FIPS 203)');
  if (mailboxTag.length !== 32) throw new Error('mailboxTagHex must be 32 bytes');
  if (sig.length !== 64) throw new Error('sigHex must be 64 bytes');
  if (typeof claim.policyTag !== 'string' || claim.policyTag.length === 0) {
    throw new Error('policyTag is required');
  }
  if (!Number.isInteger(claim.epoch) || claim.epoch < 1) {
    throw new Error('epoch must be a positive integer');
  }

  const normalized = { ...claim, address: addr };
  const claimHash = computeClaimHash(normalized);
  if (!hasLeadingZeroBits(claimHash, requiredPowBits)) {
    throw new Error(`Insufficient PoW difficulty (requires ${requiredPowBits} leading zero bits)`);
  }
  const ok = ed25519.verify(sig, claimHash, edPk);
  if (!ok) {
    throw new Error('Invalid Ed25519 claim signature');
  }

  const normalizedClaim = {
    address: addr,
    ed25519PkHex: bytesToHex(edPk),
    x25519PkHex: bytesToHex(xPk),
    mlkem768PkHex: bytesToHex(mlPk),
    mailboxTagHex: bytesToHex(mailboxTag),
    policyTag: claim.policyTag,
    epoch: claim.epoch,
    powNonce: Number(claim.powNonce),
    sigHex: bytesToHex(sig),
  };

  let certExpiresAtMs = null;
  if (claim.orgRootPkHex !== undefined || claim.orgCertSigHex !== undefined) {
    if (!claim.orgRootPkHex || !claim.orgCertSigHex) {
      throw new Error('Both orgRootPkHex and orgCertSigHex must be supplied together');
    }
    const cert = verifyOrgDelegationCert(
      addr,
      normalizedClaim.ed25519PkHex,
      claim.orgRootPkHex,
      normalizedClaim.policyTag,
      claim.orgCertSigHex,
    );
    normalizedClaim.orgRootPkHex = cert.orgRootPkHex;
    normalizedClaim.orgCertSigHex = cert.orgCertSigHex;
    certExpiresAtMs = cert.expiresAtMs;
  }

  return {
    normalizedClaim,
    claimHashHex: bytesToHex(claimHash),
    addressHashHex: bytesToHex(blake3(utf8(addr))),
    certExpiresAtMs,
  };
}

export function verifyHeartbeatSignature(address, epoch, timestampMs, sigHex, ed25519PkHex) {
  const msg = utf8(`FSMP-HEARTBEAT-v1|${normalizeAddress(address)}|${epoch}|${timestampMs}`);
  const digest = blake3(msg);
  return ed25519.verify(hexToBytes(sigHex), digest, hexToBytes(ed25519PkHex));
}

export function computeFrameStampHash(frame) {
  if (!(frame instanceof Uint8Array) || frame.length !== FRAME_SIZE) {
    throw new Error(`Frame must be exactly ${FRAME_SIZE} bytes`);
  }
  for (let i = 0; i < FRAME_MAGIC.length; i++) {
    if (frame[i] !== FRAME_MAGIC[i]) {
      throw new Error('Invalid FSMP01 magic header');
    }
  }
  const payloadDigest = blake3(frame.subarray(81, FRAME_SIZE));
  return blake3(concatBytes([utf8('FSMP-STAMP-v1'), frame.subarray(6, 49), payloadDigest]));
}

export function computeBlobStampHash(locatorBytes, nonceBigInt) {
  const nonceBuf = new Uint8Array(8);
  new DataView(nonceBuf.buffer).setBigUint64(0, nonceBigInt, false);
  return blake3(concatBytes([utf8('FSMP-BLOB-STAMP-v1'), locatorBytes, nonceBuf]));
}

export function parseFrameHeader(frame) {
  if (!(frame instanceof Uint8Array) || frame.length !== FRAME_SIZE) {
    throw new Error(`Frame must be exactly ${FRAME_SIZE} bytes`);
  }
  for (let i = 0; i < FRAME_MAGIC.length; i++) {
    if (frame[i] !== FRAME_MAGIC[i]) {
      throw new Error('Invalid FSMP01 magic');
    }
  }
  const kind = frame[6];
  const mailboxTag = frame.subarray(7, 39);
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const coarseTtlDay = view.getUint16(39, false);
  const powNonce = view.getBigUint64(41, false);
  const blindPass = frame.subarray(49, 81);
  const isZeroPass = blindPass.every((b) => b === 0);

  return {
    kind,
    mailboxTagHex: bytesToHex(mailboxTag),
    coarseTtlDay,
    powNonce,
    blindPass,
    blindPassHex: bytesToHex(blindPass),
    isZeroPass,
  };
}

/**
 * Deterministic binary Merkle tree matching Rust fsmp-identity crate bit-for-bit.
 */
export function buildMerkleTree(records) {
  if (records.length === 0) {
    return {
      rootHex: bytesToHex(blake3(utf8('FSMP-MERKLE-EMPTY-v1'))),
      proofs: new Map(),
    };
  }

  const sorted = [...records].sort((a, b) => a.addressHashHex.localeCompare(b.addressHashHex));
  const leaves = sorted.map((rec) => ({
    address: rec.claim.address,
    hash: blake3(
      concatBytes([
        utf8('FSMP-MERKLE-LEAF-v1'),
        hexToBytes(rec.addressHashHex),
        hexToBytes(rec.claimHashHex),
      ]),
    ),
  }));

  const levels = [leaves.map((l) => l.hash)];
  while (levels[levels.length - 1].length > 1) {
    const current = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(concatAndHashNode(left, right));
    }
    levels.push(next);
  }

  const rootHex = bytesToHex(levels[levels.length - 1][0]);
  const proofs = new Map();

  for (let leafIdx = 0; leafIdx < leaves.length; leafIdx++) {
    let idx = leafIdx;
    const siblings = [];
    for (let lvl = 0; lvl < levels.length - 1; lvl++) {
      const layer = levels[lvl];
      const isRightNode = idx % 2 === 1;
      const siblingIdx = isRightNode
        ? idx - 1
        : idx + 1 < layer.length
          ? idx + 1
          : idx;
      siblings.push({
        side: isRightNode ? 'left' : 'right',
        hashHex: bytesToHex(layer[siblingIdx]),
      });
      idx = Math.floor(idx / 2);
    }
    proofs.set(leaves[leafIdx].address, { rootHex, siblings });
  }

  return { rootHex, proofs };
}

function concatAndHashNode(left, right) {
  return blake3(concatBytes([utf8('FSMP-MERKLE-NODE-v1'), left, right]));
}

export function verifyMerkleProof(address, claimHashHex, proof) {
  const addrHash = blake3(utf8(normalizeAddress(address)));
  let current = blake3(
    concatBytes([utf8('FSMP-MERKLE-LEAF-v1'), addrHash, hexToBytes(claimHashHex)]),
  );
  for (const sib of proof.siblings) {
    const sibBytes = hexToBytes(sib.hashHex);
    if (sib.side === 'left') {
      current = concatAndHashNode(sibBytes, current);
    } else {
      current = concatAndHashNode(current, sibBytes);
    }
  }
  return bytesToHex(current) === proof.rootHex;
}
