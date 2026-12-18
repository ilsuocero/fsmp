import { blake3 as nobleBlake3 } from '@noble/hashes/blake3';
import { ed25519 } from '@noble/curves/ed25519';

const encoder = new TextEncoder();

export const FRAME_SIZE = 4096;
export const BLOB_CHUNK_SIZE = 262144; // 256 KiB
export const FRAME_MAGIC = new Uint8Array([0x46, 0x53, 0x4d, 0x50, 0x30, 0x32]); // "FSMP02"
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

export function verifyEd25519Strict(sigBytes, msgBytes, pkBytes) {
  try {
    if (
      !(sigBytes instanceof Uint8Array) ||
      sigBytes.length !== 64 ||
      !(pkBytes instanceof Uint8Array) ||
      pkBytes.length !== 32
    ) {
      return false;
    }
    return ed25519.verify(sigBytes, msgBytes, pkBytes, { zip215: false });
  } catch {
    return false;
  }
}

export function deriveMailboxTagHex(ed25519Pk) {
  const pkBytes = typeof ed25519Pk === 'string' ? hexToBytes(ed25519Pk) : ed25519Pk;
  if (!(pkBytes instanceof Uint8Array) || pkBytes.length !== 32) {
    throw new Error('ed25519Pk must be 32 bytes');
  }
  return bytesToHex(blake3(concatBytes([utf8('FSMP-MBOX-TAG-v1'), pkBytes])));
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

export function labelSkeleton(s) {
  return String(s || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/rn/g, 'm');
}

export function isValidLabel(s) {
  return (
    typeof s === 'string' &&
    s.length >= 1 &&
    s.length <= 64 &&
    /^[a-z0-9._-]+$/.test(s) &&
    !s.startsWith('.') &&
    !s.endsWith('.') &&
    !s.includes('..') &&
    labelSkeleton(s).length > 0
  );
}

export function confusableAddressSkeleton(rawAddr) {
  const addr = normalizeAddress(rawAddr);
  if (addr.startsWith('p:')) {
    const rest = addr.slice(2);
    const hashIdx = rest.indexOf('#');
    if (hashIdx >= 0) {
      const alias = rest.slice(0, hashIdx);
      const tag = rest.slice(hashIdx + 1);
      return `p:${labelSkeleton(alias)}#${tag}`;
    }
    return `p:${labelSkeleton(rest)}`;
  }
  const rest = addr.slice(2);
  const atIdx = rest.indexOf('@');
  const handle = rest.slice(0, atIdx);
  const org = rest.slice(atIdx + 1);
  return `o:${labelSkeleton(handle)}@${org}`;
}

export function confusableOrgSkeleton(rawOrg) {
  const clean = normalizeOrgName(rawOrg);
  if (clean.includes('.')) {
    const parts = clean.split('.').map((seg) => {
      const skel = labelSkeleton(seg);
      if (!skel) throw new Error('Invalid domain org label');
      return skel;
    });
    return `domain:${parts.join('.')}`;
  }
  return `sovereign:${labelSkeleton(clean)}`;
}

export function validatePolicyTag(tag) {
  if (tag === 'model-a') return true;
  if (typeof tag !== 'string' || !tag.startsWith('model-b:')) {
    throw new Error(`Invalid enterprise policyTag: ${tag}`);
  }
  const m = /^model-b:(\d+)-of-(\d+):([0-9a-fA-F]{64}):([0-9a-fA-F]{2368})$/.exec(tag);
  if (!m) {
    throw new Error(`Malformed Model B policyTag: ${tag}`);
  }
  const threshold = Number(m[1]);
  const total = Number(m[2]);
  if (!Number.isInteger(threshold) || !Number.isInteger(total) || threshold < 1 || threshold > total) {
    throw new Error('Model B threshold/total out of range');
  }
  return true;
}

export function countLeadingZeroBits(bytes) {
  let count = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 0) {
      count += 8;
    } else {
      count += Math.clz32(b) - 24;
      break;
    }
  }
  return count;
}

export function normalizeOrgName(org) {
  if (typeof org !== 'string') throw new Error('Organization name must be a string');
  const trimmed = org.trim().toLowerCase();
  if (!isValidLabel(trimmed)) {
    throw new Error('Invalid organization name');
  }
  if (trimmed.includes('.')) {
    const parts = trimmed.split('.');
    if (parts.length < 2 || parts.some((seg) => !isValidLabel(seg))) {
      throw new Error('Invalid domain organization name');
    }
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
  if (trimmed.startsWith('p:')) {
    const rest = trimmed.slice(2);
    const hashIdx = rest.indexOf('#');
    if (hashIdx >= 0) {
      if (rest.indexOf('#', hashIdx + 1) >= 0) {
        throw new Error('Invalid p: address tag delimiter');
      }
      const alias = rest.slice(0, hashIdx);
      const tag = rest.slice(hashIdx + 1);
      if (!isValidLabel(alias) || !/^[a-z0-9]{4,16}$/.test(tag)) {
        throw new Error('Invalid p: address alias or tag');
      }
    } else if (!isValidLabel(rest)) {
      throw new Error('Invalid p: address handle');
    }
    return trimmed;
  }
  const rest = trimmed.slice(2);
  const atIdx = rest.indexOf('@');
  if (atIdx <= 0 || rest.indexOf('@', atIdx + 1) >= 0) {
    throw new Error('o: address must have exact handle@org structure');
  }
  const handle = rest.slice(0, atIdx);
  const org = rest.slice(atIdx + 1);
  if (!isValidLabel(handle)) {
    throw new Error('Invalid o: address handle');
  }
  normalizeOrgName(org);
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
  validatePolicyTag(orgClaim.defaultPolicyTag);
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
  if (!verifyEd25519Strict(sig, claimHash, orgRootPk)) {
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

export function computeOrgCertV2Canonical(
  address,
  ed25519PkHex,
  orgRootPkHex,
  policyTag,
  maxEpoch,
  expiresAtMs,
) {
  return [
    'FSMP-ORG-CERT-v2',
    normalizeAddress(address),
    ed25519PkHex.toLowerCase(),
    orgRootPkHex.toLowerCase(),
    policyTag,
    String(maxEpoch),
    String(expiresAtMs),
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

export function computeOrgInviteV2Canonical(
  address,
  invitePkHex,
  orgRootPkHex,
  policyTag,
  maxEpoch,
  expiresAtMs,
) {
  return [
    'FSMP-ORG-INVITE-v2',
    normalizeAddress(address),
    invitePkHex.toLowerCase(),
    orgRootPkHex.toLowerCase(),
    policyTag,
    String(maxEpoch),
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

export function computeInviteBindV2Canonical(
  address,
  mailboxEd25519PkHex,
  invitePkHex,
  maxEpoch,
  expiresAtMs,
) {
  return [
    'FSMP-INVITE-BIND-v2',
    normalizeAddress(address),
    mailboxEd25519PkHex.toLowerCase(),
    invitePkHex.toLowerCase(),
    String(maxEpoch),
    String(expiresAtMs),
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
  if (sigStr.startsWith('cert2:')) {
    const parts = sigStr.slice('cert2:'.length).split(':');
    if (parts.length !== 3 || !/^\d+$/.test(parts[0]) || !/^\d+$/.test(parts[1])) {
      throw new Error('Malformed cert2 delegation certificate');
    }
    const maxEpoch = Number(parts[0]);
    const expiresAtNum = Number(parts[1]);
    const sig = hexToBytes(parts[2]);
    if (maxEpoch < 1 || sig.length !== 64) {
      throw new Error('Invalid cert2 maxEpoch or signature length');
    }
    const digest = blake3(
      utf8(
        computeOrgCertV2Canonical(
          addr,
          bytesToHex(edPk),
          bytesToHex(orgRootPk),
          policyTag,
          parts[0],
          parts[1],
        ),
      ),
    );
    if (!verifyEd25519Strict(sig, digest, orgRootPk)) {
      throw new Error('Invalid Ed25519 cert2 org delegation certificate signature');
    }
    return {
      orgRootPkHex: bytesToHex(orgRootPk),
      orgCertSigHex: `cert2:${parts[0]}:${parts[1]}:${bytesToHex(sig)}`,
      version: 2,
      maxEpoch,
      expiresAtMs: expiresAtNum > 0 ? expiresAtNum : null,
    };
  }

  if (sigStr.startsWith('invite2:')) {
    const parts = sigStr.slice('invite2:'.length).split(':');
    if (parts.length !== 5 || !/^\d+$/.test(parts[1]) || !/^\d+$/.test(parts[2])) {
      throw new Error('Malformed invite2 delegation certificate');
    }
    const [invitePkHex, maxEpochStr, expiresStr, grantSigHex, bindSigHex] = parts;
    const maxEpoch = Number(maxEpochStr);
    const expiresAtMs = Number(expiresStr);
    const invitePk = hexToBytes(invitePkHex);
    const grantSig = hexToBytes(grantSigHex);
    const bindSig = hexToBytes(bindSigHex);
    if (
      maxEpoch < 1 ||
      !Number.isFinite(expiresAtMs) ||
      expiresAtMs <= 0 ||
      invitePk.length !== 32 ||
      grantSig.length !== 64 ||
      bindSig.length !== 64
    ) {
      throw new Error('Invalid invite2 key, epoch, expiration, or signature length');
    }
    const grantDigest = blake3(
      utf8(
        computeOrgInviteV2Canonical(
          addr,
          bytesToHex(invitePk),
          bytesToHex(orgRootPk),
          policyTag,
          maxEpochStr,
          expiresStr,
        ),
      ),
    );
    if (!verifyEd25519Strict(grantSig, grantDigest, orgRootPk)) {
      throw new Error('Invalid org root invite2 grant signature');
    }
    const bindDigest = blake3(
      utf8(
        computeInviteBindV2Canonical(
          addr,
          bytesToHex(edPk),
          bytesToHex(invitePk),
          maxEpochStr,
          expiresStr,
        ),
      ),
    );
    if (!verifyEd25519Strict(bindSig, bindDigest, invitePk)) {
      throw new Error('Invalid invite2 binding signature');
    }
    return {
      orgRootPkHex: bytesToHex(orgRootPk),
      orgCertSigHex: `invite2:${bytesToHex(invitePk)}:${maxEpochStr}:${expiresStr}:${bytesToHex(grantSig)}:${bytesToHex(bindSig)}`,
      version: 2,
      maxEpoch,
      expiresAtMs,
      invitePkHex: bytesToHex(invitePk),
    };
  }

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
    const expiresAtMs = Number(expiresStr);
    if (!Number.isFinite(expiresAtMs) || expiresAtMs <= 0) {
      throw new Error('Invalid invite1 positive expiration timestamp');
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
    if (!verifyEd25519Strict(grantSig, grantDigest, orgRootPk)) {
      throw new Error('Invalid org root invite grant signature');
    }
    const bindDigest = blake3(
      utf8(computeInviteBindCanonical(addr, bytesToHex(edPk), bytesToHex(invitePk))),
    );
    if (!verifyEd25519Strict(bindSig, bindDigest, invitePk)) {
      throw new Error('Invalid invite binding signature');
    }
    return {
      orgRootPkHex: bytesToHex(orgRootPk),
      orgCertSigHex: `invite1:${bytesToHex(invitePk)}:${expiresStr}:${bytesToHex(grantSig)}:${bytesToHex(bindSig)}`,
      version: 1,
      maxEpoch: null,
      expiresAtMs,
      invitePkHex: bytesToHex(invitePk),
    };
  }

  const sig = hexToBytes(sigStr);
  if (sig.length !== 64) throw new Error('orgCertSigHex must be 64 bytes');

  const digest = blake3(
    utf8(computeOrgCertCanonical(addr, bytesToHex(edPk), bytesToHex(orgRootPk), policyTag)),
  );
  if (!verifyEd25519Strict(sig, digest, orgRootPk)) {
    throw new Error('Invalid Ed25519 org delegation certificate signature');
  }
  return {
    orgRootPkHex: bytesToHex(orgRootPk),
    orgCertSigHex: bytesToHex(sig),
    version: 1,
    maxEpoch: null,
    expiresAtMs: null,
  };
}

export function verifyOrgMailboxRevocation(raw) {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Revocation payload must be an object');
  }
  const address = normalizeAddress(raw.address);
  if (!address.startsWith('o:')) {
    throw new Error('Org revocation applies only to o: addresses');
  }
  const atIdx = address.indexOf('@');
  const org = address.slice(atIdx + 1);
  const orgRootPk = hexToBytes(raw.orgRootPkHex);
  const sig = hexToBytes(raw.sigHex);
  if (orgRootPk.length !== 32 || sig.length !== 64) {
    throw new Error('Invalid orgRootPkHex or sigHex length');
  }
  const minValidEpoch = Number(raw.minValidEpoch);
  if (!Number.isInteger(minValidEpoch) || minValidEpoch < 2) {
    throw new Error('minValidEpoch must be an integer >= 2');
  }
  const tsMs = Number(raw.timestampMs);
  if (!Number.isFinite(tsMs) || tsMs <= 0) {
    throw new Error('Invalid revocation timestampMs');
  }
  let revokedNorm = '*';
  if (raw.revokedEd25519PkHex && String(raw.revokedEd25519PkHex).trim() !== '*') {
    const rPk = hexToBytes(String(raw.revokedEd25519PkHex).trim());
    if (rPk.length !== 32) throw new Error('revokedEd25519PkHex must be 32 bytes');
    revokedNorm = bytesToHex(rPk);
  }
  const canon = `FSMP-ORG-REVOKE-v1|${address}|${bytesToHex(orgRootPk)}|${minValidEpoch}|${revokedNorm}|${tsMs}`;
  const digest = blake3(utf8(canon));
  if (!verifyEd25519Strict(sig, digest, orgRootPk)) {
    throw new Error('Invalid Ed25519 org mailbox revocation signature');
  }
  return {
    address,
    org,
    orgRootPkHex: bytesToHex(orgRootPk),
    minValidEpoch,
    revokedEd25519PkHex: revokedNorm === '*' ? null : revokedNorm,
    timestampMs: tsMs,
    sigHex: bytesToHex(sig),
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
  if (bytesToHex(mailboxTag) !== deriveMailboxTagHex(edPk)) {
    throw new Error('mailboxTagHex must equal BLAKE3("FSMP-MBOX-TAG-v1" || ed25519Pk)');
  }
  if (sig.length !== 64) throw new Error('sigHex must be 64 bytes');
  if (typeof claim.policyTag !== 'string' || claim.policyTag.length === 0) {
    throw new Error('policyTag is required');
  }
  validatePolicyTag(claim.policyTag);
  if (!Number.isInteger(claim.epoch) || claim.epoch < 1) {
    throw new Error('epoch must be a positive integer');
  }

  const normalized = { ...claim, address: addr };
  const claimHash = computeClaimHash(normalized);
  if (!hasLeadingZeroBits(claimHash, requiredPowBits)) {
    throw new Error(`Insufficient PoW difficulty (requires ${requiredPowBits} leading zero bits)`);
  }
  const ok = verifyEd25519Strict(sig, claimHash, edPk);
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

  let certVersion = 1;
  let certMaxEpoch = null;
  let certExpiresAtMs = null;
  let certInvitePkHex = null;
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
    if (cert.maxEpoch !== null && normalizedClaim.epoch > cert.maxEpoch) {
      throw Object.assign(
        new Error(`Claim epoch ${normalizedClaim.epoch} exceeds org delegation cert maxEpoch ${cert.maxEpoch}`),
        { statusCode: 403 },
      );
    }
    normalizedClaim.orgRootPkHex = cert.orgRootPkHex;
    normalizedClaim.orgCertSigHex = cert.orgCertSigHex;
    certVersion = cert.version;
    certMaxEpoch = cert.maxEpoch;
    certExpiresAtMs = cert.expiresAtMs;
    certInvitePkHex = cert.invitePkHex || null;
  }

  return {
    normalizedClaim,
    claimHashHex: bytesToHex(claimHash),
    addressHashHex: bytesToHex(blake3(utf8(addr))),
    certVersion,
    certMaxEpoch,
    certExpiresAtMs,
    certInvitePkHex,
  };
}

export function verifyHeartbeatSignature(address, epoch, timestampMs, sigHex, ed25519PkHex) {
  const msg = utf8(`FSMP-HEARTBEAT-v1|${normalizeAddress(address)}|${epoch}|${timestampMs}`);
  const digest = blake3(msg);
  try {
    return verifyEd25519Strict(hexToBytes(sigHex), digest, hexToBytes(ed25519PkHex));
  } catch {
    return false;
  }
}

export function computeFrameStampHash(frame) {
  if (!(frame instanceof Uint8Array) || frame.length !== FRAME_SIZE) {
    throw new Error(`Frame must be exactly ${FRAME_SIZE} bytes`);
  }
  for (let i = 0; i < FRAME_MAGIC.length; i++) {
    if (frame[i] !== FRAME_MAGIC[i]) {
      throw new Error('Invalid FSMP02 magic header');
    }
  }
  const payloadDigest = blake3(frame.subarray(80, FRAME_SIZE));
  return blake3(concatBytes([utf8('FSMP-STAMP-v2'), frame.subarray(6, 48), payloadDigest]));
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
      throw new Error('Invalid FSMP02 magic');
    }
  }
  const mailboxTag = frame.subarray(6, 38);
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const coarseTtlDay = view.getUint16(38, false);
  const powNonce = view.getBigUint64(40, false);
  const blindPass = frame.subarray(48, 80);
  const isZeroPass = blindPass.every((b) => b === 0);

  return {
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

export function computeRelayAuthDigest(action, mailboxTagHex, tsMs, scope = '') {
  const canonical = `FSMP-RELAY-AUTH-v2|${action}|${mailboxTagHex.toLowerCase()}|${String(tsMs)}|${scope}`;
  return blake3(utf8(canonical));
}

export function verifyRelayAuthSignature({
  pkHex,
  tsMs,
  sigHex,
  action,
  mailboxTagHex,
  scope = '',
  claimRecordsForTag = [],
  requireRegisteredClaim = false,
  nowMs = Date.now(),
}) {
  if (typeof pkHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(pkHex)) return false;
  if (typeof mailboxTagHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(mailboxTagHex)) return false;
  if (typeof sigHex !== 'string' || !/^[0-9a-fA-F]{128}$/.test(sigHex)) return false;
  const tsNum = Number(tsMs);
  if (!Number.isFinite(tsNum) || Math.abs(nowMs - tsNum) > 300_000) return false;

  const normPk = pkHex.toLowerCase();
  const normTag = mailboxTagHex.toLowerCase();
  const pkBytes = hexToBytes(normPk);

  if (deriveMailboxTagHex(pkBytes) !== normTag) {
    return false;
  }

  const hasRegisteredClaims = Array.isArray(claimRecordsForTag) && claimRecordsForTag.length > 0;
  if (requireRegisteredClaim && !hasRegisteredClaims) {
    return false;
  }
  if (hasRegisteredClaims) {
    const ownsTag = claimRecordsForTag.some(
      (r) => r?.claim?.ed25519PkHex?.toLowerCase() === normPk,
    );
    if (!ownsTag) return false;
  }

  const digest = computeRelayAuthDigest(action, normTag, tsNum, scope);
  return verifyEd25519Strict(hexToBytes(sigHex), digest, pkBytes);
}

function parseIpv4Octets(str) {
  const parts = str.split('.');
  if (parts.length !== 4) return null;
  const octets = new Uint8Array(4);
  for (let i = 0; i < 4; i++) {
    const p = parts[i];
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    octets[i] = n;
  }
  return octets;
}

function isNonPublicIpv4Octets(octets) {
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127) return true; // unspecified, RFC1918, loopback
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT RFC6598
  if (a === 169 && b === 254) return true; // link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF protocol / TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 relay anycast
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking RFC2544
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast + reserved + limited broadcast
  return false;
}

function parseIpv6Bytes(str) {
  let s = str;
  let embeddedV4 = null;
  const lastColon = s.lastIndexOf(':');
  if (s.includes('.')) {
    if (lastColon < 0) return null;
    const v4Part = s.slice(lastColon + 1);
    embeddedV4 = parseIpv4Octets(v4Part);
    if (!embeddedV4) return null;
    const hi = ((embeddedV4[0] << 8) | embeddedV4[1]).toString(16);
    const lo = ((embeddedV4[2] << 8) | embeddedV4[3]).toString(16);
    s = `${s.slice(0, lastColon)}:${hi}:${lo}`;
  }
  const doubleColonParts = s.split('::');
  if (doubleColonParts.length > 2) return null;
  let groups = [];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const fill = 8 - (left.length + right.length);
    if (fill < 1) return null;
    groups = [...left, ...Array(fill).fill('0'), ...right];
  } else {
    groups = s.split(':');
  }
  if (groups.length !== 8) return null;
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
    const val = parseInt(groups[i], 16);
    bytes[i * 2] = (val >> 8) & 0xff;
    bytes[i * 2 + 1] = val & 0xff;
  }
  return bytes;
}

export function isPrivateOrLoopbackIp(ipRaw) {
  if (typeof ipRaw !== 'string' || !ipRaw.trim()) return true;
  let ip = ipRaw.trim().toLowerCase();
  if (ip.startsWith('[') && ip.endsWith(']')) {
    ip = ip.slice(1, -1);
  }
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx >= 0) ip = ip.slice(0, zoneIdx);

  if (!ip.includes(':')) {
    const octets = parseIpv4Octets(ip);
    if (!octets) return true;
    return isNonPublicIpv4Octets(octets);
  }

  const b = parseIpv6Bytes(ip);
  if (!b) return true;

  // All-zeros (::) and loopback (::1)
  let nonZeroPrefix15 = 0;
  for (let i = 0; i < 15; i++) nonZeroPrefix15 |= b[i];
  if (nonZeroPrefix15 === 0 && (b[15] === 0 || b[15] === 1)) return true;

  // IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96)
  let first10Zero = 0;
  for (let i = 0; i < 10; i++) first10Zero |= b[i];
  if (first10Zero === 0 && ((b[10] === 0xff && b[11] === 0xff) || (b[10] === 0 && b[11] === 0))) {
    return isNonPublicIpv4Octets(b.subarray(12, 16));
  }

  // NAT64 well-known prefix 64:ff9b::/96
  if (
    b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b &&
    b[4] === 0 && b[5] === 0 && b[6] === 0 && b[7] === 0 &&
    b[8] === 0 && b[9] === 0 && b[10] === 0 && b[11] === 0
  ) {
    return isNonPublicIpv4Octets(b.subarray(12, 16));
  }

  // Discard prefix 100::/64
  if (
    b[0] === 0x01 && b[1] === 0x00 &&
    b[2] === 0 && b[3] === 0 && b[4] === 0 && b[5] === 0 && b[6] === 0 && b[7] === 0
  ) {
    return true;
  }

  // 6to4 (2002::/16) wraps IPv4 in bytes 2..6
  if (b[0] === 0x20 && b[1] === 0x02) {
    if (isNonPublicIpv4Octets(b.subarray(2, 6))) return true;
  }

  // Teredo (2001:0000::/32)
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x00 && b[3] === 0x00) {
    return true;
  }

  // Documentation 2001:db8::/32
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) {
    return true;
  }

  // Unique Local IPv6 (fc00::/7)
  if ((b[0] & 0xfe) === 0xfc) return true;
  // Link-local unicast (fe80::/10)
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return true;
  // Multicast (ff00::/8)
  if (b[0] === 0xff) return true;
  return false;
}

// --- RFC 6962 Append-Only Key Transparency Log ---
export const KT_EMPTY_ROOT = blake3(utf8('FSMP-KT-EMPTY-v1'));
export const KT_EMPTY_ROOT_HEX = bytesToHex(KT_EMPTY_ROOT);

function largestPow2Lt(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

export function computeKtLeafHash(entry) {
  const canon = `FSMP-KT-LEAF-v1|${entry.entryType}|${entry.subject}|${entry.pkHex.toLowerCase()}|${entry.claimHashHex.toLowerCase()}|${entry.epoch}|${entry.timestampMs}`;
  return blake3(concatBytes([new Uint8Array([0x00]), utf8(canon)]));
}

export function ktParentHash(left, right) {
  return blake3(concatBytes([new Uint8Array([0x01]), left, right]));
}

export function computeKtTreeRoot(leaves, start = 0, end = leaves.length) {
  const n = end - start;
  if (n <= 0) return KT_EMPTY_ROOT;
  if (n === 1) return leaves[start];
  const k = largestPow2Lt(n);
  return ktParentHash(
    computeKtTreeRoot(leaves, start, start + k),
    computeKtTreeRoot(leaves, start + k, end),
  );
}

function ktPathSlice(m, leaves, start, end) {
  const n = end - start;
  if (n <= 1) return [];
  const k = largestPow2Lt(n);
  if (m < k) {
    const sub = ktPathSlice(m, leaves, start, start + k);
    sub.push(bytesToHex(computeKtTreeRoot(leaves, start + k, end)));
    return sub;
  }
  const sub = ktPathSlice(m - k, leaves, start + k, end);
  sub.push(bytesToHex(computeKtTreeRoot(leaves, start, start + k)));
  return sub;
}

export function buildKtInclusionProof(leafIndex, leaves, entry) {
  if (leafIndex < 0 || leafIndex >= leaves.length) {
    throw new Error('KT leafIndex out of bounds');
  }
  return {
    leafIndex,
    treeSize: leaves.length,
    leafHashHex: bytesToHex(leaves[leafIndex]),
    auditPath: ktPathSlice(leafIndex, leaves, 0, leaves.length),
    entry,
  };
}

function ktConsistencySubproof(m, start, end, complete, leaves) {
  const n = end - start;
  if (m === n) {
    return complete ? [] : [bytesToHex(computeKtTreeRoot(leaves, start, end))];
  }
  const k = largestPow2Lt(n);
  if (m <= k) {
    const sub = ktConsistencySubproof(m, start, start + k, complete, leaves);
    sub.push(bytesToHex(computeKtTreeRoot(leaves, start + k, end)));
    return sub;
  }
  const sub = ktConsistencySubproof(m - k, start + k, end, false, leaves);
  sub.push(bytesToHex(computeKtTreeRoot(leaves, start, start + k)));
  return sub;
}

export function buildKtConsistencyProof(oldSize, newSize, leaves) {
  if (oldSize < 0 || newSize < oldSize || newSize > leaves.length) {
    throw new Error('Invalid KT consistency proof range');
  }
  if (oldSize === 0 || oldSize === newSize) return [];
  return ktConsistencySubproof(oldSize, 0, newSize, true, leaves);
}

export function signKtSth(treeSize, rootHex, timestampMs, ktPrivKey, ktPkHex) {
  const normRoot = rootHex.toLowerCase();
  const digest = blake3(utf8(`FSMP-KT-STH-v1|${treeSize}|${normRoot}|${timestampMs}`));
  const sigHex = bytesToHex(ed25519.sign(digest, ktPrivKey));
  return {
    treeSize,
    rootHex: normRoot,
    timestampMs,
    relayKtPkHex: ktPkHex.toLowerCase(),
    sigHex,
  };
}

export function verifyKtSth(sth) {
  if (!sth || typeof sth !== 'object' || !Number.isInteger(sth.treeSize) || sth.treeSize < 0) {
    throw new Error('Invalid STH');
  }
  const root = hexToBytes(sth.rootHex);
  if (root.length !== 32) throw new Error('Invalid STH rootHex length');
  if (sth.treeSize === 0 && bytesToHex(root) !== KT_EMPTY_ROOT_HEX) {
    throw new Error('Empty KT tree root mismatch');
  }
  const digest = blake3(utf8(`FSMP-KT-STH-v1|${sth.treeSize}|${bytesToHex(root)}|${sth.timestampMs}`));
  if (!verifyEd25519Strict(hexToBytes(sth.sigHex), digest, hexToBytes(sth.relayKtPkHex))) {
    throw new Error('Invalid STH Ed25519 signature');
  }
  return root;
}

function evalKtInclusion(m, n, leafHash, path) {
  if (n === 1) {
    if (m !== 0 || path.length !== 0) throw new Error('Invalid inclusion path base');
    return leafHash;
  }
  if (path.length === 0) throw new Error('Truncated inclusion path');
  const k = largestPow2Lt(n);
  const last = path[path.length - 1];
  const sub = path.slice(0, -1);
  if (m < k) {
    return ktParentHash(evalKtInclusion(m, k, leafHash, sub), last);
  }
  return ktParentHash(last, evalKtInclusion(m - k, n - k, leafHash, sub));
}

export function verifyKtInclusionProof(proof, sth) {
  const sthRoot = verifyKtSth(sth);
  if (sth.treeSize === 0 || proof.treeSize !== sth.treeSize || proof.leafIndex >= sth.treeSize) {
    throw new Error('KT inclusion proof bounds mismatch');
  }
  const leafHash = computeKtLeafHash(proof.entry);
  if (bytesToHex(leafHash) !== String(proof.leafHashHex).toLowerCase()) {
    throw new Error('KT leaf hash mismatch');
  }
  const path = (proof.auditPath || []).map(hexToBytes);
  const root = evalKtInclusion(proof.leafIndex, proof.treeSize, leafHash, path);
  if (bytesToHex(root) !== bytesToHex(sthRoot)) {
    throw new Error('KT inclusion proof root mismatch');
  }
  return true;
}

function evalKtConsistencySubproof(m, n, complete, oldRoot, proof) {
  if (m === n) {
    if (complete) {
      if (proof.length !== 0) throw new Error('Unexpected trailing consistency proof nodes');
      return [oldRoot, oldRoot];
    }
    if (proof.length !== 1) throw new Error('Expected single subtree hash');
    return [proof[0], proof[0]];
  }
  if (proof.length === 0) throw new Error('Truncated consistency proof');
  const k = largestPow2Lt(n);
  const last = proof[proof.length - 1];
  const sub = proof.slice(0, -1);
  if (m <= k) {
    const [compOld, leftNew] = evalKtConsistencySubproof(m, k, complete, oldRoot, sub);
    return [compOld, ktParentHash(leftNew, last)];
  }
  const [rightOld, rightNew] = evalKtConsistencySubproof(m - k, n - k, false, oldRoot, sub);
  return [ktParentHash(last, rightOld), ktParentHash(last, rightNew)];
}

export function verifyKtConsistencyProof(oldSize, newSize, oldRootHex, newRootHex, proofHex) {
  const oldRoot = hexToBytes(oldRootHex);
  const newRoot = hexToBytes(newRootHex);
  if (oldSize > newSize) throw new Error('KT rollback detected');
  if (oldSize === 0) {
    if ((proofHex || []).length !== 0) throw new Error('Expected empty proof for empty oldSize');
    return true;
  }
  if (oldSize === newSize) {
    if ((proofHex || []).length !== 0 || bytesToHex(oldRoot) !== bytesToHex(newRoot)) {
      throw new Error('KT split-view mismatch');
    }
    return true;
  }
  const proof = (proofHex || []).map(hexToBytes);
  const [compOld, compNew] = evalKtConsistencySubproof(oldSize, newSize, true, oldRoot, proof);
  if (bytesToHex(compOld) !== bytesToHex(oldRoot) || bytesToHex(compNew) !== bytesToHex(newRoot)) {
    throw new Error('KT consistency proof failed append-only invariant');
  }
  return true;
}

export function computePrekeyDigest(mailboxTagHex, prekeyId, kind, x25519PkHex, mlkem768PkHex, expiresAtMs) {
  const canon = `FSMP-PREKEY-v1|${mailboxTagHex.toLowerCase()}|${prekeyId}|${kind}|${x25519PkHex.toLowerCase()}|${mlkem768PkHex.toLowerCase()}|${expiresAtMs}`;
  return blake3(utf8(canon));
}

export function verifyPrekeyRecord(rec, mailboxTagHex, claimRecordsForTag, nowMs = Date.now()) {
  if (!rec || typeof rec !== 'object') throw new Error('Invalid prekey record');
  const prekeyId = Number(rec.prekeyId);
  if (!Number.isInteger(prekeyId) || prekeyId < 0) throw new Error('Invalid prekeyId');
  if (rec.kind !== 'signed' && rec.kind !== 'one-time') throw new Error('Invalid prekey kind');
  const xPk = hexToBytes(rec.x25519PkHex);
  const mlPk = hexToBytes(rec.mlkem768PkHex);
  const sig = hexToBytes(rec.sigHex);
  if (xPk.length !== 32 || mlPk.length !== 1184 || sig.length !== 64) {
    throw new Error('Invalid prekey key or signature length');
  }
  const expiresAtMs = Number(rec.expiresAtMs);
  if (!Number.isFinite(expiresAtMs) || expiresAtMs <= nowMs) {
    throw new Error('Prekey has expired');
  }
  if (!Array.isArray(claimRecordsForTag) || claimRecordsForTag.length === 0) {
    throw new Error('Mailbox claim not found for prekey verification');
  }
  const normTag = String(mailboxTagHex || '').trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normTag)) {
    throw new Error('Invalid mailboxTagHex');
  }
  const digest = computePrekeyDigest(
    normTag,
    prekeyId,
    rec.kind,
    bytesToHex(xPk),
    bytesToHex(mlPk),
    expiresAtMs,
  );
  const validOwner = claimRecordsForTag.some((r) => {
    try {
      const ownerPkHex = r?.claim?.ed25519PkHex;
      if (typeof ownerPkHex !== 'string') return false;
      const ownerPk = hexToBytes(ownerPkHex);
      if (deriveMailboxTagHex(ownerPk) !== normTag) return false;
      return verifyEd25519Strict(sig, digest, ownerPk);
    } catch {
      return false;
    }
  });
  if (!validOwner) {
    throw new Error('Prekey Ed25519 signature invalid for mailbox owner');
  }
  return {
    prekeyId,
    kind: rec.kind,
    x25519PkHex: bytesToHex(xPk),
    mlkem768PkHex: bytesToHex(mlPk),
    createdAtMs: Number(rec.createdAtMs || nowMs),
    expiresAtMs,
    sigHex: bytesToHex(sig),
  };
}
