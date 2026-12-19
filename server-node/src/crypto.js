import { blake3 as nobleBlake3 } from '@noble/hashes/blake3';
import { ed25519 } from '@noble/curves/ed25519';
import { RESERVED_SKELETONS } from './reserved-skeletons.js';

const encoder = new TextEncoder();
const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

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
    const mask = (0xff << (8 - remBits)) & 0xff;
    if ((bytes[fullBytes] & mask) !== 0) return false;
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

export function reservedSkeletonsCount() {
  return RESERVED_SKELETONS.size;
}

export function reservedSkeletonsBlake3Hex() {
  const sorted = [...RESERVED_SKELETONS].sort();
  return bytesToHex(blake3(utf8(sorted.join('\n'))));
}

export function isReservedDomainSkeleton(skel) {
  return RESERVED_SKELETONS.has(String(skel || '').trim().toLowerCase());
}

export function labelSkeleton(s) {
  return String(s || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, '')
    .replace(/vv/g, 'w')
    .replace(/rn/g, 'm')
    .replace(/0/g, 'o')
    .replace(/1/g, 'l')
    .replace(/i/g, 'l');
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

export function isValidSovereignBase(s) {
  return (
    typeof s === 'string' &&
    s.length >= 4 &&
    s.length <= 24 &&
    /^[a-z][a-z0-9-]*[a-z0-9]$/.test(s) &&
    !s.includes('--') &&
    labelSkeleton(s).length > 0
  );
}

function isValidDnsLabel(s) {
  return (
    typeof s === 'string' &&
    s.length >= 1 &&
    s.length <= 63 &&
    /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(s)
  );
}

function isValidDnsTld(s) {
  if (typeof s !== 'string') return false;
  if (s.startsWith('xn--')) {
    return s.length > 4 && s.length <= 24 && /^xn--[a-z0-9-]*[a-z0-9]$/.test(s);
  }
  return s.length >= 2 && s.length <= 24 && /^[a-z]+$/.test(s) && s !== 'fsmp';
}

export function deriveDomainTag4(domainEd25519Pk) {
  const pkBytes = typeof domainEd25519Pk === 'string' ? hexToBytes(domainEd25519Pk) : domainEd25519Pk;
  if (!(pkBytes instanceof Uint8Array) || pkBytes.length !== 32) {
    throw new Error('domainEd25519Pk must be 32 bytes');
  }
  const b = blake3(concatBytes([utf8('FSMP-DOM-TAG-v1'), pkBytes]));
  const idx0 = (b[0] >> 3) & 0x1f;
  const idx1 = ((b[0] & 0x07) << 2) | ((b[1] >> 6) & 0x03);
  const idx2 = (b[1] >> 1) & 0x1f;
  const idx3 = ((b[1] & 0x01) << 4) | ((b[2] >> 4) & 0x0f);
  return (
    BASE32_ALPHABET[idx0] +
    BASE32_ALPHABET[idx1] +
    BASE32_ALPHABET[idx2] +
    BASE32_ALPHABET[idx3]
  );
}

export function deriveSovereignDomain(base, domainEd25519Pk) {
  const cleanBase = String(base || '').trim().toLowerCase();
  if (!isValidSovereignBase(cleanBase)) {
    throw new Error(`Invalid sovereign domain base: ${base}`);
  }
  if (isReservedDomainSkeleton(labelSkeleton(cleanBase))) {
    throw Object.assign(new Error(`Reserved brand or system domain skeleton: ${cleanBase}`), {
      statusCode: 403,
    });
  }
  return `${cleanBase}-${deriveDomainTag4(domainEd25519Pk)}`;
}

export function parseDomainName(rawDomain) {
  if (typeof rawDomain !== 'string') throw new Error('Domain must be a string');
  let clean = rawDomain.trim().toLowerCase();
  if (clean.endsWith('.fsmp')) clean = clean.slice(0, -5);
  if (!clean || clean.length > 180) throw new Error('Invalid domain length');
  if (clean.includes('.')) {
    const parts = clean.split('.');
    if (
      parts.length < 2 ||
      parts.some((p) => !isValidDnsLabel(p)) ||
      !isValidDnsTld(parts[parts.length - 1])
    ) {
      throw new Error(`Invalid DNS-anchored domain: ${rawDomain}`);
    }
    return { kind: 'dns', domain: clean, fqdn: clean, skeleton: `dns:${clean}` };
  }
  const dashIdx = clean.lastIndexOf('-');
  if (dashIdx <= 0) {
    throw new Error(`Sovereign domain must be <base>-<tag4>: ${rawDomain}`);
  }
  const base = clean.slice(0, dashIdx);
  const tag4 = clean.slice(dashIdx + 1);
  if (!isValidSovereignBase(base) || !/^[a-z2-7]{4}$/.test(tag4)) {
    throw new Error(`Invalid sovereign domain syntax: ${rawDomain}`);
  }
  const skel = labelSkeleton(base);
  if (isReservedDomainSkeleton(skel)) {
    throw Object.assign(new Error(`Reserved brand or system domain skeleton: ${base}`), {
      statusCode: 403,
    });
  }
  return { kind: 'sovereign', domain: clean, base, tag4, skeleton: `sovereign:${clean}` };
}

export function normalizeDomainName(rawDomain) {
  return parseDomainName(rawDomain).domain;
}

export const normalizeOrgName = normalizeDomainName;

export function parseFsmpAddress(raw) {
  if (typeof raw !== 'string') throw new Error('Address must be a string');
  let trimmed = raw.trim().toLowerCase();
  if (trimmed.startsWith('<') && trimmed.endsWith('>')) {
    trimmed = trimmed.slice(1, -1).trim();
  }
  if (!trimmed || trimmed.length > 254) {
    throw new Error('Address length out of bounds');
  }
  const atIdx = trimmed.indexOf('@');
  if (atIdx <= 0 || trimmed.indexOf('@', atIdx + 1) >= 0) {
    throw new Error('FSMP address must have exact <local>@<domain>.fsmp structure');
  }
  const local = trimmed.slice(0, atIdx);
  const domWithSuffix = trimmed.slice(atIdx + 1);
  if (!isValidLabel(local) || !domWithSuffix.endsWith('.fsmp')) {
    throw new Error(`Invalid FSMP address: ${raw}`);
  }
  const dom = parseDomainName(domWithSuffix.slice(0, -5));
  return {
    local,
    localSkeleton: labelSkeleton(local),
    domain: dom.domain,
    domainInfo: dom,
    canonical: `${local}@${dom.domain}.fsmp`,
  };
}

export function normalizeAddress(raw) {
  return parseFsmpAddress(raw).canonical;
}

export function confusableAddressSkeleton(rawAddr) {
  const parsed = parseFsmpAddress(rawAddr);
  return `${parsed.localSkeleton}@${parsed.domain}.fsmp`;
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

export function computeDomainRootCanonical(claim) {
  const dom = normalizeDomainName(claim.domain);
  return [
    'FSMP-DOMAIN-ROOT-v2',
    dom,
    String(claim.domainPkHex).trim().toLowerCase(),
    String(claim.mode).trim().toLowerCase(),
    claim.defaultPolicyTag,
    String(claim.originRelayPkHex).trim().toLowerCase(),
    String(claim.epoch),
    String(claim.createdAtMs),
    String(claim.powNonce),
  ].join('|');
}

export function computeDomainRootHash(claim) {
  return blake3(utf8(computeDomainRootCanonical(claim)));
}

export function mineAndSignDomainRootClaim({
  domain,
  domainSk,
  mode = 'open',
  defaultPolicyTag = 'model-a',
  originRelayPkHex,
  epoch = 1,
  createdAtMs = Date.now(),
  difficultyBits = 16,
}) {
  const sk = typeof domainSk === 'string' ? hexToBytes(domainSk) : domainSk;
  const domainPkHex = bytesToHex(ed25519.getPublicKey(sk));
  const domInfo = parseDomainName(domain);
  const cleanMode = String(mode || '').trim().toLowerCase();
  if (domInfo.kind === 'sovereign' && cleanMode !== 'open') {
    throw Object.assign(
      new Error('Sovereign <base>-<tag4>.fsmp domains must use mode="open" (organizations require a DNS <fqdn>.fsmp domain)'),
      { statusCode: 400 },
    );
  }
  if (domInfo.kind === 'dns' && cleanMode !== 'org') {
    throw Object.assign(
      new Error('DNS-anchored <fqdn>.fsmp domains must use mode="org"'),
      { statusCode: 400 },
    );
  }
  if (domInfo.kind === 'sovereign' && domInfo.tag4 !== deriveDomainTag4(hexToBytes(domainPkHex))) {
    throw new Error('Domain tag4 does not match domain public key');
  }
  if (cleanMode === 'open' && defaultPolicyTag !== 'model-a') {
    throw new Error('Open domains must enforce model-a');
  }
  validatePolicyTag(defaultPolicyTag);
  const cleanOrigin = bytesToHex(hexToBytes(originRelayPkHex));
  if (cleanOrigin.length !== 64 || /^0+$/.test(cleanOrigin)) {
    throw new Error('Invalid originRelayPkHex');
  }
  const base = {
    domain: domInfo.domain,
    domainPkHex,
    mode: cleanMode,
    defaultPolicyTag,
    originRelayPkHex: cleanOrigin,
    epoch,
    createdAtMs,
    powNonce: 0,
  };
  for (let nonce = 0; ; nonce++) {
    const cand = { ...base, powNonce: nonce };
    const hash = computeDomainRootHash(cand);
    if (hasLeadingZeroBits(hash, difficultyBits)) {
      return {
        ...cand,
        sigHex: bytesToHex(ed25519.sign(hash, sk)),
      };
    }
  }
}

export function verifyDomainRootClaim(rawClaim, requiredPowBits) {
  if (!rawClaim || typeof rawClaim !== 'object') {
    throw new Error('Domain root claim must be an object');
  }
  const domInfo = parseDomainName(rawClaim.domain);
  const mode = String(rawClaim.mode || '').trim().toLowerCase();
  if (mode !== 'open' && mode !== 'org') {
    throw new Error('Domain mode must be open or org');
  }
  if (domInfo.kind === 'sovereign' && mode !== 'open') {
    throw Object.assign(
      new Error('Sovereign <base>-<tag4>.fsmp domains must use mode="open" (organizations require a DNS <fqdn>.fsmp domain)'),
      { statusCode: 400 },
    );
  }
  if (domInfo.kind === 'dns' && mode !== 'org') {
    throw Object.assign(
      new Error('DNS-anchored <fqdn>.fsmp domains must use mode="org"'),
      { statusCode: 400 },
    );
  }
  const domainPk = hexToBytes(rawClaim.domainPkHex);
  const originRelayPk = hexToBytes(rawClaim.originRelayPkHex);
  const sig = hexToBytes(rawClaim.sigHex);
  if (domainPk.length !== 32) throw new Error('domainPkHex must be 32 bytes');
  if (originRelayPk.length !== 32 || originRelayPk.every((b) => b === 0)) {
    throw new Error('originRelayPkHex must be non-zero 32 bytes');
  }
  if (sig.length !== 64) throw new Error('sigHex must be 64 bytes');
  if (domInfo.kind === 'sovereign' && domInfo.tag4 !== deriveDomainTag4(domainPk)) {
    throw new Error(`Domain tag4 '${domInfo.tag4}' does not match domainPkHex`);
  }
  if (typeof rawClaim.defaultPolicyTag !== 'string' || !rawClaim.defaultPolicyTag) {
    throw new Error('defaultPolicyTag is required');
  }
  validatePolicyTag(rawClaim.defaultPolicyTag);
  if (mode === 'open' && rawClaim.defaultPolicyTag !== 'model-a') {
    throw Object.assign(new Error('Open domains MUST enforce model-a'), { statusCode: 400 });
  }
  if (!Number.isInteger(rawClaim.epoch) || rawClaim.epoch < 1) {
    throw new Error('epoch must be a positive integer');
  }
  if (!Number.isInteger(rawClaim.createdAtMs) || rawClaim.createdAtMs <= 0) {
    throw new Error('createdAtMs must be a positive integer');
  }
  if (!Number.isInteger(rawClaim.powNonce) || rawClaim.powNonce < 0) {
    throw new Error('powNonce must be a non-negative integer');
  }

  const normalizedDomainClaim = {
    domain: domInfo.domain,
    domainPkHex: bytesToHex(domainPk),
    mode,
    defaultPolicyTag: rawClaim.defaultPolicyTag,
    originRelayPkHex: bytesToHex(originRelayPk),
    epoch: rawClaim.epoch,
    createdAtMs: rawClaim.createdAtMs,
    powNonce: Number(rawClaim.powNonce),
    sigHex: bytesToHex(sig),
  };
  const claimHash = computeDomainRootHash(normalizedDomainClaim);
  if (!hasLeadingZeroBits(claimHash, requiredPowBits)) {
    throw new Error(`Insufficient domain PoW difficulty (requires ${requiredPowBits} leading zero bits)`);
  }
  if (!verifyEd25519Strict(sig, claimHash, domainPk)) {
    throw new Error('Invalid Ed25519 domain root claim signature');
  }

  return {
    normalizedDomainClaim,
    domainInfo: domInfo,
    claimHashHex: bytesToHex(claimHash),
  };
}

export function computeDomainCommitHash(saltHex, domain, domainPkHex) {
  const cleanSalt = bytesToHex(hexToBytes(saltHex));
  if (cleanSalt.length !== 64) throw new Error('saltHex must be 32 bytes');
  const cleanDom = normalizeDomainName(domain);
  const cleanPk = bytesToHex(hexToBytes(domainPkHex));
  if (cleanPk.length !== 64) throw new Error('domainPkHex must be 32 bytes');
  return bytesToHex(blake3(utf8(`FSMP-DOM-COMMIT-v1|${cleanSalt}|${cleanDom}|${cleanPk}`)));
}

export function computeDomainDnsDigest(fqdn, domainPkHex, mode) {
  const info = parseDomainName(fqdn);
  if (info.kind !== 'dns') {
    throw new Error('DNS verification applies only to multi-label <fqdn>.fsmp domains');
  }
  const cleanPk = bytesToHex(hexToBytes(domainPkHex));
  const cleanMode = String(mode || '').trim().toLowerCase();
  if (cleanMode !== 'open' && cleanMode !== 'org') throw new Error('Invalid mode');
  return blake3(utf8(`FSMP-DOM-DNS-v2|${info.fqdn}|${cleanPk}|${cleanMode}`));
}

export function signDomainDnsProof(domainSk, fqdn, mode = 'org') {
  const sk = typeof domainSk === 'string' ? hexToBytes(domainSk) : domainSk;
  const pkHex = bytesToHex(ed25519.getPublicKey(sk));
  return bytesToHex(ed25519.sign(computeDomainDnsDigest(fqdn, pkHex, mode), sk));
}

export function verifyDomainDnsProof(fqdn, domainPkHex, mode, sigHex) {
  const digest = computeDomainDnsDigest(fqdn, domainPkHex, mode);
  return verifyEd25519Strict(hexToBytes(sigHex), digest, hexToBytes(domainPkHex));
}

export function computeCdsBindDigest(address, ed25519PkHex) {
  const addr = normalizeAddress(address);
  const pkHex = bytesToHex(hexToBytes(ed25519PkHex));
  return blake3(utf8(`FSMP-CDS-BIND-v1|${addr}|${pkHex}|1`));
}

export function signCdsGenesisBind(domainSk, address, ed25519PkHex) {
  const sk = typeof domainSk === 'string' ? hexToBytes(domainSk) : domainSk;
  return bytesToHex(ed25519.sign(computeCdsBindDigest(address, ed25519PkHex), sk));
}

export function verifyCdsGenesisBind(address, ed25519PkHex, domainPkHex, cdsBindSigHex) {
  return verifyEd25519Strict(
    hexToBytes(cdsBindSigHex),
    computeCdsBindDigest(address, ed25519PkHex),
    hexToBytes(domainPkHex),
  );
}

export function computeOrgCertV2Canonical(
  address,
  ed25519PkHex,
  domainPkHex,
  policyTag,
  maxEpoch,
  expiresAtMs,
) {
  return [
    'FSMP-ORG-CERT-v2',
    normalizeAddress(address),
    ed25519PkHex.toLowerCase(),
    domainPkHex.toLowerCase(),
    policyTag,
    String(maxEpoch),
    String(expiresAtMs),
  ].join('|');
}

export function computeOrgInviteV2Canonical(
  address,
  invitePkHex,
  domainPkHex,
  policyTag,
  maxEpoch,
  expiresAtMs,
) {
  return [
    'FSMP-ORG-INVITE-v2',
    normalizeAddress(address),
    invitePkHex.toLowerCase(),
    domainPkHex.toLowerCase(),
    policyTag,
    String(maxEpoch),
    String(expiresAtMs),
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
  domainPkHex,
  policyTag,
  orgCertSigHex,
) {
  const addr = normalizeAddress(address);
  const edPk = hexToBytes(ed25519PkHex);
  const domPk = hexToBytes(domainPkHex);
  if (edPk.length !== 32) throw new Error('ed25519PkHex must be 32 bytes');
  if (domPk.length !== 32) throw new Error('domainPkHex must be 32 bytes');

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
          bytesToHex(domPk),
          policyTag,
          parts[0],
          parts[1],
        ),
      ),
    );
    if (!verifyEd25519Strict(sig, digest, domPk)) {
      throw new Error('Invalid Ed25519 cert2 org delegation certificate signature');
    }
    return {
      domainPkHex: bytesToHex(domPk),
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
          bytesToHex(domPk),
          policyTag,
          maxEpochStr,
          expiresStr,
        ),
      ),
    );
    if (!verifyEd25519Strict(grantSig, grantDigest, domPk)) {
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
      domainPkHex: bytesToHex(domPk),
      orgCertSigHex: `invite2:${bytesToHex(invitePk)}:${maxEpochStr}:${expiresStr}:${bytesToHex(grantSig)}:${bytesToHex(bindSig)}`,
      version: 2,
      maxEpoch,
      expiresAtMs,
      invitePkHex: bytesToHex(invitePk),
    };
  }

  throw new Error('Unsupported or legacy delegation certificate (requires cert2: or invite2:)');
}

export function verifyDomainMailboxRevocation(raw) {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Revocation payload must be an object');
  }
  const parsed = parseFsmpAddress(raw.address);
  const domainPk = hexToBytes(raw.domainPkHex);
  const sig = hexToBytes(raw.sigHex);
  if (domainPk.length !== 32 || sig.length !== 64) {
    throw new Error('Invalid domainPkHex or sigHex length');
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
  const canon = `FSMP-ORG-REVOKE-v1|${parsed.canonical}|${bytesToHex(domainPk)}|${minValidEpoch}|${revokedNorm}|${tsMs}`;
  const digest = blake3(utf8(canon));
  if (!verifyEd25519Strict(sig, digest, domainPk)) {
    throw new Error('Invalid Ed25519 domain mailbox revocation signature');
  }
  return {
    address: parsed.canonical,
    domain: parsed.domain,
    domainPkHex: bytesToHex(domainPk),
    minValidEpoch,
    revokedEd25519PkHex: revokedNorm === '*' ? null : revokedNorm,
    timestampMs: tsMs,
    sigHex: bytesToHex(sig),
  };
}

export const verifyOrgMailboxRevocation = verifyDomainMailboxRevocation;

export function verifyAddressRedirect(raw) {
  if (!raw || typeof raw !== 'object') {
    throw new Error('Redirect payload must be an object');
  }
  const oldParsed = parseFsmpAddress(raw.oldAddress);
  const newParsed = parseFsmpAddress(raw.newAddress);
  if (oldParsed.canonical === newParsed.canonical) {
    throw new Error('Redirect oldAddress and newAddress must differ');
  }
  const oldPk = hexToBytes(raw.oldPkHex);
  const newPk = hexToBytes(raw.newPkHex);
  const oldSig = hexToBytes(raw.oldSigHex);
  const newSig = hexToBytes(raw.newSigHex);
  if (oldPk.length !== 32 || newPk.length !== 32 || oldSig.length !== 64 || newSig.length !== 64) {
    throw new Error('Invalid redirect key or signature length');
  }
  const tsMs = Number(raw.timestampMs);
  if (!Number.isFinite(tsMs) || tsMs <= 0) {
    throw new Error('Invalid redirect timestampMs');
  }
  const canon = `FSMP-REDIRECT-v1|${oldParsed.canonical}|${newParsed.canonical}|${bytesToHex(oldPk)}|${bytesToHex(newPk)}|${tsMs}`;
  const digest = blake3(utf8(canon));
  if (!verifyEd25519Strict(oldSig, digest, oldPk) || !verifyEd25519Strict(newSig, digest, newPk)) {
    throw new Error('Invalid Ed25519 signature on AddressRedirect');
  }
  return {
    oldAddress: oldParsed.canonical,
    oldDomain: oldParsed.domain,
    newAddress: newParsed.canonical,
    newDomain: newParsed.domain,
    oldPkHex: bytesToHex(oldPk),
    newPkHex: bytesToHex(newPk),
    timestampMs: tsMs,
    oldSigHex: bytesToHex(oldSig),
    newSigHex: bytesToHex(newSig),
    redirectHashHex: bytesToHex(digest),
  };
}

export function computeClaimCanonical(claim) {
  const addr = normalizeAddress(claim.address);
  return [
    'FSMP-MAILBOX-CLAIM-v2',
    addr,
    String(claim.ed25519PkHex).trim().toLowerCase(),
    String(claim.x25519PkHex).trim().toLowerCase(),
    String(claim.mlkem768PkHex).trim().toLowerCase(),
    String(claim.mailboxTagHex).trim().toLowerCase(),
    claim.policyTag,
    String(claim.epoch),
    String(claim.prevPkHex || '').trim().toLowerCase(),
    String(claim.powNonce),
  ].join('|');
}

export function computeClaimHash(claim) {
  return blake3(utf8(computeClaimCanonical(claim)));
}

export function verifyClaimSignatureAndPow(claim, requiredPowBits) {
  const parsed = parseFsmpAddress(claim.address);
  const addr = parsed.canonical;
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

  let prevPkHex = '';
  if (claim.prevPkHex) {
    prevPkHex = bytesToHex(hexToBytes(claim.prevPkHex));
    if (prevPkHex.length !== 64) throw new Error('prevPkHex must be 32 bytes');
  }

  const normalized = {
    address: addr,
    ed25519PkHex: bytesToHex(edPk),
    x25519PkHex: bytesToHex(xPk),
    mlkem768PkHex: bytesToHex(mlPk),
    mailboxTagHex: bytesToHex(mailboxTag),
    policyTag: claim.policyTag,
    epoch: claim.epoch,
    prevPkHex,
    powNonce: Number(claim.powNonce),
    sigHex: bytesToHex(sig),
  };
  const claimHash = computeClaimHash(normalized);
  if (!hasLeadingZeroBits(claimHash, requiredPowBits)) {
    throw new Error(`Insufficient PoW difficulty (requires ${requiredPowBits} leading zero bits)`);
  }
  if (!verifyEd25519Strict(sig, claimHash, edPk)) {
    throw new Error('Invalid Ed25519 claim signature');
  }

  if (claim.domainPkHex) {
    const domPk = hexToBytes(claim.domainPkHex);
    if (domPk.length !== 32) throw new Error('domainPkHex must be 32 bytes');
    normalized.domainPkHex = bytesToHex(domPk);
  }
  if (claim.cdsBindSigHex) {
    const bindSig = hexToBytes(claim.cdsBindSigHex);
    if (bindSig.length !== 64) throw new Error('cdsBindSigHex must be 64 bytes');
    normalized.cdsBindSigHex = bytesToHex(bindSig);
  }
  if (claim.prevSigHex) {
    const prevSig = hexToBytes(claim.prevSigHex);
    if (prevSig.length !== 64) throw new Error('prevSigHex must be 64 bytes');
    normalized.prevSigHex = bytesToHex(prevSig);
  }
  if (claim.orgCertSigHex) {
    normalized.orgCertSigHex = String(claim.orgCertSigHex).trim().toLowerCase();
  }

  return {
    normalizedClaim: normalized,
    parsedAddress: parsed,
    claimHash,
    claimHashHex: bytesToHex(claimHash),
    addressHashHex: bytesToHex(blake3(utf8(addr))),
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
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6Bytes(str) {
  let s = str;
  const lastColon = s.lastIndexOf(':');
  if (s.includes('.')) {
    if (lastColon < 0) return null;
    const v4Part = s.slice(lastColon + 1);
    const embeddedV4 = parseIpv4Octets(v4Part);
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
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx >= 0) ip = ip.slice(0, zoneIdx);

  if (!ip.includes(':')) {
    const octets = parseIpv4Octets(ip);
    if (!octets) return true;
    return isNonPublicIpv4Octets(octets);
  }

  const b = parseIpv6Bytes(ip);
  if (!b) return true;
  let nonZeroPrefix15 = 0;
  for (let i = 0; i < 15; i++) nonZeroPrefix15 |= b[i];
  if (nonZeroPrefix15 === 0 && (b[15] === 0 || b[15] === 1)) return true;

  let first10Zero = 0;
  for (let i = 0; i < 10; i++) first10Zero |= b[i];
  if (first10Zero === 0 && ((b[10] === 0xff && b[11] === 0xff) || (b[10] === 0 && b[11] === 0))) {
    return isNonPublicIpv4Octets(b.subarray(12, 16));
  }

  if (
    b[0] === 0x00 && b[1] === 0x64 && b[2] === 0xff && b[3] === 0x9b &&
    b[4] === 0 && b[5] === 0 && b[6] === 0 && b[7] === 0 &&
    b[8] === 0 && b[9] === 0 && b[10] === 0 && b[11] === 0
  ) {
    return isNonPublicIpv4Octets(b.subarray(12, 16));
  }

  if (
    b[0] === 0x01 && b[1] === 0x00 &&
    b[2] === 0 && b[3] === 0 && b[4] === 0 && b[5] === 0 && b[6] === 0 && b[7] === 0
  ) {
    return true;
  }

  if (b[0] === 0x20 && b[1] === 0x02 && isNonPublicIpv4Octets(b.subarray(2, 6))) return true;
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x00 && b[3] === 0x00) return true;
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return true;
  if ((b[0] & 0xfe) === 0xfc) return true;
  if (b[0] === 0xfe && (b[1] & 0xc0) === 0x80) return true;
  if (b[0] === 0xff) return true;
  return false;
}

export function ipSubnetKey(ipRaw) {
  if (typeof ipRaw !== 'string' || !ipRaw.trim()) return null;
  let ip = ipRaw.trim().toLowerCase();
  if (ip.startsWith('[') && ip.endsWith(']')) ip = ip.slice(1, -1);
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx >= 0) ip = ip.slice(0, zoneIdx);
  if (!ip.includes(':')) {
    const octets = parseIpv4Octets(ip);
    if (!octets || isNonPublicIpv4Octets(octets)) return null;
    return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
  }
  const b = parseIpv6Bytes(ip);
  if (!b || isPrivateOrLoopbackIp(ip)) return null;
  const h0 = ((b[0] << 8) | b[1]).toString(16).padStart(4, '0');
  const h1 = ((b[2] << 8) | b[3]).toString(16).padStart(4, '0');
  const h2 = ((b[4] << 8) | b[5]).toString(16).padStart(4, '0');
  return `${h0}:${h1}:${h2}::/48`;
}

export function hrwRankRelays(
  purposeTag,
  targetKey,
  candidates,
  maxK = 5,
  allowSameSubnetFallback = true,
) {
  if (!Array.isArray(candidates) || candidates.length === 0 || maxK <= 0) return [];
  const pBytes = typeof purposeTag === 'string' ? utf8(purposeTag) : purposeTag;
  const kBytes = typeof targetKey === 'string' ? utf8(targetKey) : targetKey;
  const sep = utf8('|');

  const scored = candidates.map((c, idx) => ({
    idx,
    cand: c,
    scoreHex: bytesToHex(blake3(concatBytes([pBytes, sep, kBytes, sep, utf8(String(c.relayId || c.url))]))),
  }));
  scored.sort(
    (a, b) =>
      b.scoreHex.localeCompare(a.scoreHex) ||
      String(a.cand.relayId || a.cand.url).localeCompare(String(b.cand.relayId || b.cand.url)),
  );

  const out = [];
  const usedSubnets = new Set();
  const deferred = [];
  for (const item of scored) {
    if (out.length >= maxK) break;
    const sub = item.cand.subnetKey || null;
    if (sub) {
      if (!usedSubnets.has(sub)) {
        usedSubnets.add(sub);
        out.push(item.cand);
      } else {
        deferred.push(item.cand);
      }
    } else {
      out.push(item.cand);
    }
  }
  if (allowSameSubnetFallback) {
    for (const c of deferred) {
      if (out.length >= maxK) break;
      out.push(c);
    }
  }
  return out;
}

// --- RFC 6962 Append-Only Per-Domain Key Transparency Log ---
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

export function signKtSth(domain, treeSize, rootHex, timestampMs, ktPrivKey, ktPkHex) {
  const cleanDom = String(domain || '__domains__').trim().toLowerCase();
  const normRoot = rootHex.toLowerCase();
  const digest = blake3(utf8(`FSMP-KT-STH-v2|${cleanDom}|${treeSize}|${normRoot}|${timestampMs}`));
  const sigHex = bytesToHex(ed25519.sign(digest, ktPrivKey));
  return {
    domain: cleanDom,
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
  const cleanDom = String(sth.domain || '').trim().toLowerCase();
  if (!cleanDom) throw new Error('STH domain is required');
  if (cleanDom !== '__domains__') normalizeDomainName(cleanDom);
  const root = hexToBytes(sth.rootHex);
  if (root.length !== 32) throw new Error('Invalid STH rootHex length');
  if (sth.treeSize === 0 && bytesToHex(root) !== KT_EMPTY_ROOT_HEX) {
    throw new Error('Empty KT tree root mismatch');
  }
  const digest = blake3(utf8(`FSMP-KT-STH-v2|${cleanDom}|${sth.treeSize}|${bytesToHex(root)}|${sth.timestampMs}`));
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
    throw new Error('Prekey signature does not match registered mailbox key');
  }
  return {
    prekeyId,
    kind: rec.kind,
    x25519PkHex: bytesToHex(xPk),
    mlkem768PkHex: bytesToHex(mlPk),
    createdAtMs: Number(rec.createdAtMs) || nowMs,
    expiresAtMs,
    sigHex: bytesToHex(sig),
  };
}
