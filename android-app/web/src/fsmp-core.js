import { blake3 } from '@noble/hashes/blake3';
import { sha3_256 } from '@noble/hashes/sha3';
import { ed25519, x25519 } from '@noble/curves/ed25519';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';

export const FRAME_SIZE = 4096;
export const HEADER_SIZE = 80;
export const HEADER_AAD_LEN = 40;
export const SEALED_REGION_SIZE = FRAME_SIZE - HEADER_SIZE;
export const MODEL_A_PLAINTEXT_SIZE = 2784;
export const MODEL_A_MAX_JSON = MODEL_A_PLAINTEXT_SIZE - 3;
export const MODEL_B_PLAINTEXT_SIZE = 1592;
export const MODEL_B_MAX_JSON = MODEL_B_PLAINTEXT_SIZE - 3;
export const MAX_INLINE_CIPHERTEXT = MODEL_A_MAX_JSON;
export const FRAME_MAGIC = new Uint8Array([0x46, 0x53, 0x4d, 0x50, 0x30, 0x32]);
export const XWING_LABEL = new Uint8Array([0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c]); // "\.//^\"

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const SYLLABLES = [
  'alba', 'argo', 'aura', 'brio', 'coda', 'coro', 'duna', 'echo', 'elba', 'faro', 'fiat', 'gala',
  'giro', 'halo', 'iris', 'juno', 'kilo', 'lago', 'lama', 'lira', 'luna', 'mago', 'mare', 'mira',
  'modo', 'mora', 'moto', 'nido', 'nodo', 'nora', 'nova', 'onda', 'orbe', 'oroa', 'palo', 'pila',
  'polo', 'puma', 'pura', 'ramo', 'rara', 'remo', 'riva', 'rosa', 'rota', 'rupe', 'sala', 'selo',
  'sena', 'sila', 'sole', 'soma', 'stel', 'tala', 'tema', 'toga', 'toro', 'vela', 'vena', 'vera',
  'viva', 'volo', 'zero', 'zona',
];

export function utf8(str) {
  return encoder.encode(str);
}

export function randomBytes(len) {
  const out = new Uint8Array(len);
  globalThis.crypto.getRandomValues(out);
  return out;
}

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]*$/.test(clean)) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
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

export function deriveMailboxTagHex(ed25519PkBytes) {
  if (!(ed25519PkBytes instanceof Uint8Array) || ed25519PkBytes.length !== 32) {
    throw new Error('ed25519Pk must be 32 bytes');
  }
  return bytesToHex(blake3(concatBytes([utf8('FSMP-MBOX-TAG-v1'), ed25519PkBytes])));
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

export function normalizeAddress(raw) {
  if (typeof raw !== 'string') throw new Error('Address must be a string');
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed.startsWith('p:') && !trimmed.startsWith('o:')) {
    throw new Error('Address must start with p: or o:');
  }
  if (trimmed.length < 3 || trimmed.length > 160) {
    throw new Error('Invalid address length');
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

export function confusableAddressSkeleton(rawAddr) {
  const addr = normalizeAddress(rawAddr);
  if (addr.startsWith('p:')) {
    const rest = addr.slice(2);
    const hashIdx = rest.indexOf('#');
    if (hashIdx >= 0) {
      return `p:${labelSkeleton(rest.slice(0, hashIdx))}#${rest.slice(hashIdx + 1)}`;
    }
    return `p:${labelSkeleton(rest)}`;
  }
  const rest = addr.slice(2);
  const atIdx = rest.indexOf('@');
  return `o:${labelSkeleton(rest.slice(0, atIdx))}@${rest.slice(atIdx + 1)}`;
}

export function computePrekeyHint(ephemX25519Pk, targetX25519Pk) {
  return blake3(concatBytes([utf8('FSMP02-PKHINT-v1'), ephemX25519Pk, targetX25519Pk])).subarray(0, 4);
}

export function signPrekeyRecord({ identity, prekeyId, kind = 'signed', keypair, createdAtMs = Date.now(), expiresAtMs }) {
  const xHex = bytesToHex(keypair.x25519Pk);
  const mlHex = bytesToHex(keypair.mlkemEk);
  const canon = `FSMP-PREKEY-v1|${identity.mailboxTagHex.toLowerCase()}|${prekeyId}|${kind}|${xHex}|${mlHex}|${expiresAtMs}`;
  const sig = ed25519.sign(blake3(utf8(canon)), identity.masterSk);
  return {
    prekeyId,
    kind,
    x25519PkHex: xHex,
    mlkem768PkHex: mlHex,
    createdAtMs,
    expiresAtMs,
    sigHex: bytesToHex(sig),
  };
}

export function verifyPrekeyRecord(rec, expectedMailboxTagHex, ownerEd25519PkHex, nowMs = Date.now()) {
  if (!rec || (rec.kind !== 'signed' && rec.kind !== 'one-time')) {
    throw new Error('Invalid prekey kind');
  }
  if (Number(rec.expiresAtMs) <= nowMs) {
    throw new Error('Prekey expired');
  }
  const xPk = hexToBytes(rec.x25519PkHex);
  const mlPk = hexToBytes(rec.mlkem768PkHex);
  if (xPk.length !== 32 || mlPk.length !== 1184) {
    throw new Error('Invalid prekey public key length');
  }
  const ownerPk = hexToBytes(ownerEd25519PkHex);
  const normTag = String(expectedMailboxTagHex || '').trim().toLowerCase();
  if (deriveMailboxTagHex(ownerPk) !== normTag) {
    throw new Error('mailboxTagHex does not match owner Ed25519 public key');
  }
  const canon = `FSMP-PREKEY-v1|${normTag}|${rec.prekeyId}|${rec.kind}|${bytesToHex(xPk)}|${bytesToHex(mlPk)}|${rec.expiresAtMs}`;
  if (!verifyEd25519Strict(hexToBytes(rec.sigHex), blake3(utf8(canon)), ownerPk)) {
    throw new Error('Invalid prekey Ed25519 signature');
  }
  return { x25519Pk: xPk, mlkemEk: mlPk };
}

export function addressHash(addr) {
  return blake3(utf8(normalizeAddress(addr)));
}

export function prefixBucketHex(addr) {
  return bytesToHex(addressHash(addr).subarray(0, 2));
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

export function deriveMnemonicTag(ed25519Pk) {
  const digest = blake3(concatBytes([utf8('FSMP-TAG-v1'), ed25519Pk]));
  const word = SYLLABLES[digest[0] % SYLLABLES.length];
  const num = ((digest[1] << 8) | digest[2]) % 100;
  return `${word}${String(num).padStart(2, '0')}`;
}

export function deriveIdentityFromSeed(address, seed32) {
  const normAddr = normalizeAddress(address);
  const masterSk = blake3(concatBytes([utf8('FSMP-MASTER-SK-v1'), seed32]));
  const masterPk = ed25519.getPublicKey(masterSk);
  const x25519Sk = blake3(concatBytes([utf8('FSMP-X25519-SK-v1'), seed32]));
  const x25519Pk = x25519.getPublicKey(x25519Sk);

  const mlD = blake3(concatBytes([utf8('FSMP-MLKEM-D-v1'), seed32]));
  const mlZ = blake3(concatBytes([utf8('FSMP-MLKEM-Z-v1'), seed32]));
  const mlKem = ml_kem768.keygen(concatBytes([mlD, mlZ]));

  const mailboxTag = blake3(concatBytes([utf8('FSMP-MBOX-TAG-v1'), masterPk]));
  const mnemonicTag = deriveMnemonicTag(masterPk);

  return {
    address: normAddr,
    seedHex: bytesToHex(seed32),
    masterSk,
    masterPk,
    x25519Sk,
    x25519Pk,
    mlkemEk: mlKem.publicKey,
    mlkemDk: mlKem.secretKey,
    mailboxTag,
    mailboxTagHex: bytesToHex(mailboxTag),
    mnemonicTag,
  };
}

export function computeClaimHash(claim) {
  const canonical = [
    'FSMP-CLAIM-v1',
    normalizeAddress(claim.address),
    claim.ed25519PkHex.toLowerCase(),
    claim.x25519PkHex.toLowerCase(),
    claim.mlkem768PkHex.toLowerCase(),
    claim.mailboxTagHex.toLowerCase(),
    claim.policyTag,
    String(claim.epoch),
    String(claim.powNonce),
  ].join('|');
  return blake3(utf8(canonical));
}

export function mineAndSignClaim(identity, difficultyBits = 14, epoch = 1, policyTag = 'model-a') {
  const base = {
    address: identity.address,
    ed25519PkHex: bytesToHex(identity.masterPk),
    x25519PkHex: bytesToHex(identity.x25519Pk),
    mlkem768PkHex: bytesToHex(identity.mlkemEk),
    mailboxTagHex: identity.mailboxTagHex,
    policyTag,
    epoch,
    powNonce: 0,
  };

  for (let nonce = 0; ; nonce++) {
    const candidate = { ...base, powNonce: nonce };
    const hash = computeClaimHash(candidate);
    if (hasLeadingZeroBits(hash, difficultyBits)) {
      const sig = ed25519.sign(hash, identity.masterSk);
      return { ...candidate, sigHex: bytesToHex(sig) };
    }
  }
}

export function verifyClaimAndProof(claim, claimHashHex, proof, requiredPowBits = 14) {
  const hash = computeClaimHash(claim);
  if (!hasLeadingZeroBits(hash, requiredPowBits)) {
    throw new Error('Claim PoW difficulty insufficient');
  }
  if (bytesToHex(hash) !== claimHashHex.toLowerCase()) {
    throw new Error('Claim hash mismatch');
  }
  const edPk = hexToBytes(claim.ed25519PkHex);
  if (String(claim.mailboxTagHex || '').trim().toLowerCase() !== deriveMailboxTagHex(edPk)) {
    throw new Error('Claim mailboxTagHex does not match Ed25519 public key');
  }
  if (!verifyEd25519Strict(hexToBytes(claim.sigHex), hash, edPk)) {
    throw new Error('Invalid claim Ed25519 signature');
  }
  const addrHash = addressHash(claim.address);
  let current = blake3(concatBytes([utf8('FSMP-MERKLE-LEAF-v1'), addrHash, hash]));
  for (const sib of proof.siblings) {
    const sibBytes = hexToBytes(sib.hashHex);
    if (sib.side === 'left') {
      current = blake3(concatBytes([utf8('FSMP-MERKLE-NODE-v1'), sibBytes, current]));
    } else {
      current = blake3(concatBytes([utf8('FSMP-MERKLE-NODE-v1'), current, sibBytes]));
    }
  }
  if (bytesToHex(current) !== proof.rootHex.toLowerCase()) {
    throw new Error('Invalid Merkle inclusion proof');
  }
  return true;
}

function constantTimeEq(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function u32be(n) {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, n >>> 0, false);
  return buf;
}

function u64be(n) {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(n), false);
  return buf;
}

function lpBytes(bytes) {
  return concatBytes([u32be(bytes.length), bytes]);
}

function lpStr(str) {
  return lpBytes(utf8(str ?? ''));
}

function optStr(str) {
  return str != null ? concatBytes([new Uint8Array([1]), lpStr(str)]) : new Uint8Array([0]);
}

function combineXWingSecret(mlSs, xSs, ephemX25519Pk, recipientX25519Pk) {
  return sha3_256(concatBytes([mlSs, xSs, ephemX25519Pk, recipientX25519Pk, XWING_LABEL]));
}

export function xwingEncapsulate(recipientX25519Pk, recipientMlkemEk) {
  const ephemSk = randomBytes(32);
  const ephemPk = x25519.getPublicKey(ephemSk);
  const xSs = x25519.getSharedSecret(ephemSk, recipientX25519Pk);
  if (xSs.every((b) => b === 0)) {
    throw new Error('Rejected all-zero X25519 shared secret');
  }
  const { cipherText, sharedSecret: mlSs } = ml_kem768.encapsulate(recipientMlkemEk);
  const shared = combineXWingSecret(mlSs, xSs, ephemPk, recipientX25519Pk);
  return { ephemPk, mlkemCt: cipherText, sharedSecret: shared };
}

export function xwingDecapsulate(identity, ephemX25519Pk, mlkemCt) {
  const xSs = x25519.getSharedSecret(identity.x25519Sk, ephemX25519Pk);
  if (xSs.every((b) => b === 0)) {
    throw new Error('Rejected all-zero X25519 shared secret');
  }
  const mlSs = ml_kem768.decapsulate(mlkemCt, identity.mlkemDk);
  return combineXWingSecret(mlSs, xSs, ephemX25519Pk, identity.x25519Pk);
}

export function computeContentDigest(content) {
  const parts = [
    utf8('FSMP-ENVELOPE-DIGEST-v2'),
    lpStr(content.msgId),
    lpStr(content.threadId),
    optStr(content.inReplyTo ?? null),
    lpStr(content.sentAtUtc),
    lpStr(normalizeAddress(content.senderAddress)),
    hexToBytes(content.senderEd25519PkHex),
    hexToBytes(content.senderX25519PkHex),
    lpStr(normalizeAddress(content.recipientAddress)),
    lpStr(content.subject),
    lpStr(content.bodyMarkdown),
    content.replyPassTokenHex
      ? concatBytes([new Uint8Array([1]), hexToBytes(content.replyPassTokenHex)])
      : new Uint8Array([0]),
  ];
  const attachments = content.attachments || [];
  parts.push(u32be(attachments.length));
  for (const att of attachments) {
    parts.push(
      lpStr(att.filename),
      lpStr(att.mimeType),
      u64be(att.realSize),
      hexToBytes(att.kBlobHex),
      hexToBytes(att.plaintextBlake3Hex),
    );
    const locs = att.locators || [];
    parts.push(u32be(locs.length));
    for (const loc of locs) parts.push(lpStr(loc));
  }
  parts.push(new Uint8Array([content.requestDeliveryReceipt ? 1 : 0]));
  if (content.deliveryReceipt) {
    const dr = content.deliveryReceipt;
    parts.push(
      new Uint8Array([1]),
      lpStr(dr.msgId),
      lpStr(dr.contentDigestHex.toLowerCase()),
      lpStr(normalizeAddress(dr.recipientAddress)),
      hexToBytes(dr.recipientEd25519PkHex),
      lpStr(dr.deliveredAtUtc),
      lpStr(dr.sigHex.toLowerCase()),
    );
  } else {
    parts.push(new Uint8Array([0]));
  }
  if (content.identityAttestation) {
    const ia = content.identityAttestation;
    parts.push(
      new Uint8Array([1]),
      lpStr(ia.scheme),
      lpStr(ia.issuer),
      lpStr(ia.subjectId),
      lpStr(ia.issuedAtUtc),
      lpStr(ia.proofHex),
    );
  } else {
    parts.push(new Uint8Array([0]));
  }
  parts.push(
    new Uint8Array([content.complianceAudited ? 1 : 0]),
    optStr(content.complianceNotice ?? null),
  );
  return blake3(concatBytes(parts));
}

function deliveryReceiptDigest(msgId, contentDigestHex, recipientAddress, recipientEdPk, deliveredAtUtc) {
  return blake3(
    concatBytes([
      utf8('FSMP-DELIVERY-RECEIPT-v2'),
      lpStr(msgId),
      lpStr(contentDigestHex.toLowerCase()),
      lpStr(normalizeAddress(recipientAddress)),
      recipientEdPk,
      lpStr(deliveredAtUtc),
    ]),
  );
}

export function signDeliveryReceipt({ msgId, contentDigestHex, recipientIdentity, deliveredAtUtc }) {
  const digest = deliveryReceiptDigest(
    msgId,
    contentDigestHex,
    recipientIdentity.address,
    recipientIdentity.masterPk,
    deliveredAtUtc,
  );
  const sig = ed25519.sign(digest, recipientIdentity.masterSk);
  return {
    msgId,
    contentDigestHex: contentDigestHex.toLowerCase(),
    recipientAddress: normalizeAddress(recipientIdentity.address),
    recipientEd25519PkHex: bytesToHex(recipientIdentity.masterPk),
    deliveredAtUtc,
    sigHex: bytesToHex(sig),
  };
}

export function verifyDeliveryReceipt(receipt) {
  const pk = hexToBytes(receipt.recipientEd25519PkHex);
  const sig = hexToBytes(receipt.sigHex);
  const digest = deliveryReceiptDigest(
    receipt.msgId,
    receipt.contentDigestHex,
    receipt.recipientAddress,
    pk,
    receipt.deliveredAtUtc,
  );
  if (!verifyEd25519Strict(sig, digest, pk)) {
    throw new Error('Delivery receipt Ed25519 verification failed');
  }
  return true;
}

export function verifySenderClaimBinding(content, claim) {
  if (normalizeAddress(content.senderAddress) !== normalizeAddress(claim.address)) {
    throw new Error('Sender address mismatch against verified NameClaim');
  }
  if (content.senderEd25519PkHex.toLowerCase() !== claim.ed25519PkHex.toLowerCase()) {
    throw new Error('Sender Ed25519 key does not match verified NameClaim');
  }
  if (content.senderX25519PkHex.toLowerCase() !== claim.x25519PkHex.toLowerCase()) {
    throw new Error('Sender X25519 static key does not match verified NameClaim');
  }
  if (content.deliveryReceipt) {
    verifyDeliveryReceipt(content.deliveryReceipt);
  }
  return true;
}

function deriveDeniable2dhMacKey(xwingSs, staticDh, senderXPk, recipXPk) {
  return blake3(concatBytes([utf8('FSMP-DENIABLE-2DH-v2'), xwingSs, staticDh, senderXPk, recipXPk]));
}

export function sealEnvelopeFrame({
  kind = 0x01,
  senderIdentity,
  recipientClaim,
  subject,
  bodyMarkdown,
  authMode = 'SignedNonRepudiable',
  replyPassToken = null,
  attachments = [],
  requestDeliveryReceipt = false,
  deliveryReceipt = null,
  identityAttestation = null,
  recipientPrekey = null,
  blindPass = null,
  ttlDays = 14,
  stampPowBits = 12,
  overrideContentKeys = null,
}) {
  const msgId = `msg-${globalThis.crypto.randomUUID()}`;
  const threadId = `thr-${globalThis.crypto.randomUUID()}`;
  const sentAtUtc = new Date().toISOString();
  const isModelB = recipientClaim.policyTag.startsWith('model-b:');
  const resolvedAuthMode = authMode === 'SignedPecGrade' ? 'SignedNonRepudiable' : authMode;

  const content = {
    msgId,
    threadId,
    inReplyTo: null,
    sentAtUtc,
    senderAddress: normalizeAddress(senderIdentity.address),
    senderEd25519PkHex: (overrideContentKeys?.ed25519PkHex ?? bytesToHex(senderIdentity.masterPk)).toLowerCase(),
    senderX25519PkHex: (overrideContentKeys?.x25519PkHex ?? bytesToHex(senderIdentity.x25519Pk)).toLowerCase(),
    recipientAddress: normalizeAddress(recipientClaim.address),
    subject,
    bodyMarkdown,
    replyPassTokenHex: replyPassToken ? bytesToHex(replyPassToken) : null,
    attachments,
    requestDeliveryReceipt: Boolean(requestDeliveryReceipt),
    deliveryReceipt,
    identityAttestation,
    complianceAudited: isModelB,
    complianceNotice: isModelB
      ? `Model B Legal Continuity Active (${recipientClaim.policyTag.split(':').slice(0, 2).join(':')})`
      : null,
  };

  const recipX = hexToBytes(recipientPrekey?.x25519PkHex ?? recipientClaim.x25519PkHex);
  const recipMl = hexToBytes(recipientPrekey?.mlkem768PkHex ?? recipientClaim.mlkem768PkHex);
  const { ephemPk, mlkemCt, sharedSecret } = xwingEncapsulate(recipX, recipMl);

  const digest = computeContentDigest(content);
  let authProof;
  if (resolvedAuthMode === 'DeniableConfidential') {
    const staticDh = x25519.getSharedSecret(senderIdentity.x25519Sk, recipX);
    if (staticDh.every((b) => b === 0)) {
      throw new Error('Rejected all-zero static X25519 shared secret');
    }
    const macKey = deriveDeniable2dhMacKey(
      sharedSecret,
      staticDh,
      hexToBytes(content.senderX25519PkHex),
      recipX,
    );
    authProof = blake3(digest, { key: macKey });
  } else if (resolvedAuthMode === 'SignedNonRepudiable') {
    authProof = ed25519.sign(digest, senderIdentity.masterSk);
  } else {
    throw new Error(`Unsupported authMode: ${resolvedAuthMode}`);
  }

  const wireEnv = {
    content,
    authMode: resolvedAuthMode,
    authProofHex: bytesToHex(authProof),
  };

  const jsonBytes = utf8(JSON.stringify(wireEnv));
  let escrow = null;
  if (isModelB) {
    const parts = recipientClaim.policyTag.split(':');
    if (parts.length === 4) {
      escrow = { exPk: hexToBytes(parts[2]), emPk: hexToBytes(parts[3]) };
    }
  }
  const plaintextTotal = escrow ? MODEL_B_PLAINTEXT_SIZE : MODEL_A_PLAINTEXT_SIZE;
  if (jsonBytes.length > plaintextTotal - 3) {
    throw new Error(`Envelope JSON (${jsonBytes.length}B) exceeds FSMP02 fixed frame capacity (${plaintextTotal - 3}B)`);
  }

  const frame = new Uint8Array(FRAME_SIZE);
  frame.set(FRAME_MAGIC, 0);
  frame.set(hexToBytes(recipientClaim.mailboxTagHex), 6);
  const view = new DataView(frame.buffer);
  const coarseTtlDay = Math.floor(Date.now() / 86_400_000) + ttlDays;
  view.setUint16(38, coarseTtlDay, false);
  if (blindPass) {
    frame.set(blindPass, 48);
  }

  const contentKey = randomBytes(32);
  const keyNonce = randomBytes(24);
  keyNonce.set(computePrekeyHint(ephemPk, recipX), 0);
  const contentNonce = randomBytes(24);
  const wrappedKey = xchacha20poly1305(sharedSecret, keyNonce, utf8('FSMP02-KEYWRAP')).encrypt(contentKey);

  const plaintext = randomBytes(plaintextTotal);
  plaintext[0] = kind;
  new DataView(plaintext.buffer).setUint16(1, jsonBytes.length, false);
  plaintext.set(jsonBytes, 3);

  if (escrow) {
    const esc = xwingEncapsulate(escrow.exPk, escrow.emPk);
    const eNonce = randomBytes(24);
    const eWrapped = xchacha20poly1305(esc.sharedSecret, eNonce, utf8('FSMP02-ESCROW-KEYWRAP')).encrypt(contentKey);
    frame.set(esc.ephemPk, 2904);
    frame.set(esc.mlkemCt, 2936);
    frame.set(eNonce, 4024);
    frame.set(eWrapped, 4048);
  }

  const headerAad = escrow
    ? concatBytes([frame.subarray(0, HEADER_AAD_LEN), blake3(frame.subarray(2904, FRAME_SIZE))])
    : frame.subarray(0, HEADER_AAD_LEN);
  const ciphertext = xchacha20poly1305(contentKey, contentNonce, headerAad).encrypt(plaintext);

  frame.set(ephemPk, 80);
  frame.set(mlkemCt, 112);
  frame.set(keyNonce, 1200);
  frame.set(wrappedKey, 1224);
  frame.set(contentNonce, 1272);
  frame.set(ciphertext, 1296);

  if (!blindPass && stampPowBits > 0) {
    const payloadDigest = blake3(frame.subarray(HEADER_SIZE));
    for (let nonce = 0n; ; nonce++) {
      view.setBigUint64(40, nonce, false);
      const stamp = blake3(concatBytes([utf8('FSMP-STAMP-v2'), frame.subarray(6, 48), payloadDigest]));
      if (hasLeadingZeroBits(stamp, stampPowBits)) break;
    }
  }

  return { frame, content, authMode: resolvedAuthMode };
}

export function openAsymmetricFrame(frame, recipientIdentity, extraPrekeys = []) {
  if (!(frame instanceof Uint8Array) || frame.length !== FRAME_SIZE) {
    throw new Error(`Expected ${FRAME_SIZE} bytes, got ${frame?.length}`);
  }
  for (let i = 0; i < FRAME_MAGIC.length; i++) {
    if (frame[i] !== FRAME_MAGIC[i]) throw new Error('Invalid FSMP02 magic');
  }
  const mailboxTag = frame.subarray(6, 38);
  const headerAad = frame.subarray(0, HEADER_AAD_LEN);

  const ephemX = frame.subarray(80, 112);
  const mlkemCt = frame.subarray(112, 1200);
  const keyNonce = frame.subarray(1200, 1224);
  const keyHint = keyNonce.subarray(0, 4);
  const wrappedKey = frame.subarray(1224, 1272);
  const contentNonce = frame.subarray(1272, 1296);

  const allCandidates = [recipientIdentity, ...(Array.isArray(extraPrekeys) ? extraPrekeys : [])];
  const ordered = [];
  for (const cand of allCandidates) {
    if (constantTimeEq(computePrekeyHint(ephemX, cand.x25519Pk), keyHint)) {
      ordered.push(cand);
    }
  }
  if (!ordered.includes(recipientIdentity)) {
    ordered.push(recipientIdentity);
  }

  let matchedIdentity = null;
  let sharedSecret = null;
  let contentKey = null;
  let lastErr = null;
  for (const cand of ordered) {
    try {
      const ss = xwingDecapsulate(cand, ephemX, mlkemCt);
      const ck = xchacha20poly1305(ss, keyNonce, utf8('FSMP02-KEYWRAP')).decrypt(wrappedKey);
      matchedIdentity = cand;
      sharedSecret = ss;
      contentKey = ck;
      break;
    } catch (e) {
      lastErr = e;
    }
  }
  if (!matchedIdentity) {
    throw lastErr || new Error('Failed to decapsulate FSMP02 frame');
  }

  let plaintext;
  let isModelBWire = false;
  try {
    plaintext = xchacha20poly1305(contentKey, contentNonce, headerAad).decrypt(frame.subarray(1296, 4096));
  } catch {
    isModelBWire = true;
    const modelBAad = concatBytes([headerAad, blake3(frame.subarray(2904, FRAME_SIZE))]);
    plaintext = xchacha20poly1305(contentKey, contentNonce, modelBAad).decrypt(frame.subarray(1296, 2904));
  }

  const kind = plaintext[0];
  if (kind === 0xff) {
    return { kind, mailboxTag, content: null, authMode: null, authVerified: false };
  }
  const jsonLen = new DataView(plaintext.buffer, plaintext.byteOffset, 3).getUint16(1, false);
  if (3 + jsonLen > plaintext.length) {
    throw new Error('Truncated inner FSMP02 envelope');
  }
  const wireEnv = JSON.parse(decoder.decode(plaintext.subarray(3, 3 + jsonLen)));
  if (Boolean(wireEnv?.content?.complianceAudited) !== isModelBWire) {
    throw new Error('Model A/B wire escrow mode mismatches complianceAudited flag');
  }

  const digest = computeContentDigest(wireEnv.content);
  const proofBytes = hexToBytes(wireEnv.authProofHex);
  let verified = false;
  if (wireEnv.authMode === 'DeniableConfidential') {
    const senderXPk = hexToBytes(wireEnv.content.senderX25519PkHex);
    const staticDh = x25519.getSharedSecret(matchedIdentity.x25519Sk, senderXPk);
    if (staticDh.every((b) => b === 0)) {
      throw new Error('Rejected all-zero static X25519 shared secret');
    }
    const macKey = deriveDeniable2dhMacKey(sharedSecret, staticDh, senderXPk, matchedIdentity.x25519Pk);
    const expected = blake3(digest, { key: macKey });
    verified = constantTimeEq(expected, proofBytes);
  } else if (wireEnv.authMode === 'SignedNonRepudiable' || wireEnv.authMode === 'SignedPecGrade') {
    const senderPk = hexToBytes(wireEnv.content.senderEd25519PkHex);
    verified = verifyEd25519Strict(proofBytes, digest, senderPk);
  } else {
    throw new Error(`Unsupported envelope authMode: ${wireEnv.authMode}`);
  }
  if (!verified) {
    throw new Error('Envelope signature / 2-DH deniable MAC verification failed');
  }
  if (wireEnv.content.deliveryReceipt) {
    verifyDeliveryReceipt(wireEnv.content.deliveryReceipt);
  }
  return {
    kind,
    mailboxTag,
    ...wireEnv,
    authVerified: true,
    matchedPrekeyId: matchedIdentity.prekeyId ?? null,
  };
}

export const sealEnvelope = sealEnvelopeFrame;
export const openEnvelope = openAsymmetricFrame;

// --- Verifiable Shamir Secret Sharing over GF(2^8) matching crates/fsmp-recovery ---
function gfMul(a, b) {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if ((b & 1) !== 0) p ^= a;
    const hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi !== 0) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}

function gfPow(base, exp) {
  let res = 1;
  while (exp > 0) {
    if ((exp & 1) !== 0) res = gfMul(res, base);
    base = gfMul(base, base);
    exp >>= 1;
  }
  return res;
}

function gfInv(a) {
  return gfPow(a, 254);
}

export function splitSecret(secret, threshold, total) {
  if (!(secret instanceof Uint8Array) || secret.length === 0) {
    throw new Error('Secret must be a non-empty byte array');
  }
  if (!Number.isInteger(threshold) || !Number.isInteger(total) || threshold < 2 || threshold > total || total > 255) {
    throw new Error(`Invalid Shamir parameters (${threshold} of ${total})`);
  }
  const commitment = blake3(concatBytes([utf8('FSMP-VSS-v1'), secret]));
  const coeffs = Array.from(secret, (b) => {
    const poly = new Uint8Array(threshold);
    poly[0] = b;
    poly.set(randomBytes(threshold - 1), 1);
    return poly;
  });

  const shares = [];
  for (let idx = 1; idx <= total; idx++) {
    const data = new Uint8Array(secret.length);
    for (let j = 0; j < coeffs.length; j++) {
      let acc = 0;
      for (let k = coeffs[j].length - 1; k >= 0; k--) {
        acc = gfMul(acc, idx) ^ coeffs[j][k];
      }
      data[j] = acc;
    }
    const shareMac = blake3(
      concatBytes([utf8('FSMP-SHARE-v1'), commitment, new Uint8Array([idx, threshold]), data]),
    );
    shares.push({
      index: idx,
      threshold,
      total,
      commitmentHex: bytesToHex(commitment),
      dataHex: bytesToHex(data),
      shareMacHex: bytesToHex(shareMac),
    });
  }
  return shares;
}

export function recoverSecret(shares) {
  if (!Array.isArray(shares) || shares.length === 0) {
    throw new Error('No shares provided');
  }
  const threshold = Number(shares[0]?.threshold);
  const total = Number(shares[0]?.total);
  if (!Number.isInteger(threshold) || threshold < 2 || !Number.isInteger(total) || total < threshold) {
    throw new Error(`Invalid share threshold ${shares[0]?.threshold}`);
  }
  if (shares.length < threshold) throw new Error(`Need ${threshold} shares`);
  const active = shares.slice(0, threshold);
  const commitment = hexToBytes(active[0].commitmentHex);
  const commitmentHex = bytesToHex(commitment);
  const secretLen = hexToBytes(active[0].dataHex).length;
  if (secretLen === 0) {
    throw new Error('Empty share data');
  }

  const seenIndices = new Set();
  const parsed = active.map((s) => {
    const idx = Number(s?.index);
    if (!Number.isInteger(idx) || idx < 1 || idx > 255 || seenIndices.has(idx)) {
      throw new Error(`Invalid or duplicate share index #${s?.index}`);
    }
    seenIndices.add(idx);
    if (
      Number(s?.threshold) !== threshold ||
      Number(s?.total) !== total ||
      String(s?.commitmentHex || '').trim().toLowerCase() !== commitmentHex
    ) {
      throw new Error('Mismatched Shamir share metadata or commitment');
    }
    const data = hexToBytes(s.dataHex);
    if (data.length !== secretLen) {
      throw new Error(`Mismatched share payload length on #${idx}`);
    }
    const mac = blake3(
      concatBytes([utf8('FSMP-SHARE-v1'), commitment, new Uint8Array([idx, threshold]), data]),
    );
    if (bytesToHex(mac) !== String(s.shareMacHex || '').trim().toLowerCase()) {
      throw new Error(`Corrupted share #${idx}`);
    }
    return { index: idx, data };
  });

  const lagrange = parsed.map((sj, j) => {
    let num = 1;
    let den = 1;
    for (let m = 0; m < parsed.length; m++) {
      if (m !== j) {
        num = gfMul(num, parsed[m].index);
        den = gfMul(den, parsed[m].index ^ sj.index);
      }
    }
    return gfMul(num, gfInv(den));
  });

  const out = new Uint8Array(secretLen);
  for (let i = 0; i < secretLen; i++) {
    let val = 0;
    for (let j = 0; j < parsed.length; j++) {
      val ^= gfMul(parsed[j].data[i], lagrange[j]);
    }
    out[i] = val;
  }

  const check = blake3(concatBytes([utf8('FSMP-VSS-v1'), out]));
  if (bytesToHex(check) !== active[0].commitmentHex) {
    throw new Error('Recovered secret commitment mismatch');
  }
  return out;
}

export function computeRelayAuthDigest(action, mailboxTagHex, tsMs, scope = '') {
  const canonical = `FSMP-RELAY-AUTH-v2|${action}|${mailboxTagHex.toLowerCase()}|${String(tsMs)}|${scope}`;
  return blake3(utf8(canonical));
}

export function buildRelayAuthHeaders(identity, action, mailboxTagHex, scope = '', tsMs = Date.now()) {
  const digest = computeRelayAuthDigest(action, mailboxTagHex, tsMs, scope);
  const sig = ed25519.sign(digest, identity.masterSk);
  return {
    'X-FSMP-Auth-Pk': bytesToHex(identity.masterPk),
    'X-FSMP-Auth-Ts': String(tsMs),
    'X-FSMP-Auth-Sig': bytesToHex(sig),
  };
}

// --- RFC 6962 Key Transparency Verification Helpers ---
const KT_EMPTY_ROOT_HEX = bytesToHex(blake3(utf8('FSMP-KT-EMPTY-v1')));

function largestPow2Lt(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

export function computeKtLeafHash(entry) {
  const canon = `FSMP-KT-LEAF-v1|${entry.entryType}|${entry.subject}|${entry.pkHex.toLowerCase()}|${entry.claimHashHex.toLowerCase()}|${entry.epoch}|${entry.timestampMs}`;
  return blake3(concatBytes([new Uint8Array([0x00]), utf8(canon)]));
}

function ktParentHash(left, right) {
  return blake3(concatBytes([new Uint8Array([0x01]), left, right]));
}

export function verifyKtSth(sth) {
  const root = hexToBytes(sth.rootHex);
  if (root.length !== 32) throw new Error('Invalid STH rootHex');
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
    if (m !== 0 || path.length !== 0) throw new Error('Invalid KT inclusion path base');
    return leafHash;
  }
  if (path.length === 0) throw new Error('Truncated KT inclusion path');
  const k = largestPow2Lt(n);
  const last = path[path.length - 1];
  const sub = path.slice(0, -1);
  if (m < k) return ktParentHash(evalKtInclusion(m, k, leafHash, sub), last);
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
    throw new Error('KT inclusion root mismatch');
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
    if ((proofHex || []).length !== 0) throw new Error('Expected empty consistency proof for empty tree');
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
    throw new Error('KT consistency proof failed');
  }
  return true;
}
