import { blake3 } from '@noble/hashes/blake3';
import { ed25519 } from '@noble/curves/ed25519';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import {
  bytesToHex,
  concatBytes,
  deriveMnemonicTag,
  hasLeadingZeroBits,
  hexToBytes,
  normalizeAddress,
  randomBytes,
  recoverSecret,
  splitSecret,
  utf8,
} from './fsmp-core.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const MIN_CERT_PASSPHRASE_CHARS = 16;

export function deriveCertKey(passphrase, saltBytes) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('Certificate passphrase cannot be empty');
  }
  const salt = saltBytes instanceof Uint8Array ? saltBytes : hexToBytes(saltBytes);
  if (salt.length !== 16) throw new Error('Salt must be 16 bytes');
  let state = blake3(concatBytes([utf8('FSMP-CERT-KDF-v1|'), salt, utf8('|'), utf8(passphrase)]));
  const block = new Uint8Array(52);
  block.set(salt, 32);
  const view = new DataView(block.buffer);
  for (let i = 0; i < 65536; i++) {
    block.set(state, 0);
    view.setUint32(48, i, true);
    state = blake3(block);
  }
  return state;
}

export function encryptSovereignCert(certKind, hint, passphrase, payload) {
  if (typeof passphrase !== 'string' || [...passphrase].length < MIN_CERT_PASSPHRASE_CHARS) {
    throw new Error(`Certificate passphrase must be at least ${MIN_CERT_PASSPHRASE_CHARS} characters`);
  }
  const salt = randomBytes(16);
  const nonce = randomBytes(24);
  const key = deriveCertKey(passphrase, salt);
  const plainBytes = encoder.encode(JSON.stringify(payload));
  const ct = xchacha20poly1305(key, nonce).encrypt(plainBytes);
  return {
    format: 'fsmp-encrypted-cert-v1',
    certKind,
    hint,
    kdf: 'blake3-iter-65536',
    cipher: 'xchacha20-poly1305',
    saltHex: bytesToHex(salt),
    nonceHex: bytesToHex(nonce),
    ciphertextHex: bytesToHex(ct),
  };
}

export function decryptSovereignCert(env, passphrase) {
  if (!env || env.format !== 'fsmp-encrypted-cert-v1') {
    throw new Error('Invalid FSMP certificate envelope');
  }
  const salt = hexToBytes(env.saltHex);
  const nonce = hexToBytes(env.nonceHex);
  const ct = hexToBytes(env.ciphertextHex);
  const key = deriveCertKey(passphrase, salt);
  const plainBytes = xchacha20poly1305(key, nonce).decrypt(ct);
  return JSON.parse(decoder.decode(plainBytes));
}

export function normalizeShare(s) {
  const toHex = (hexVal, byteArr) =>
    typeof hexVal === 'string' && hexVal.length > 0 ? hexVal.toLowerCase() : bytesToHex(Uint8Array.from(byteArr || []));
  return {
    index: s.index,
    threshold: s.threshold,
    total: s.total,
    commitmentHex: toHex(s.commitmentHex, s.commitment),
    dataHex: toHex(s.dataHex, s.data),
    shareMacHex: toHex(s.shareMacHex, s.shareMac),
  };
}

export function splitShamir3of5(seedHex) {
  const seed = hexToBytes(seedHex);
  return splitSecret(seed, 3, 5);
}

export function recoverShamirSeedHex(shares) {
  const normalized = (shares || []).map(normalizeShare);
  return bytesToHex(recoverSecret(normalized));
}

export function deriveMasterSkFromSeedHex(seedHex) {
  return blake3(concatBytes([utf8('FSMP-MASTER-SK-v1'), hexToBytes(seedHex)]));
}

export function deriveOrgRootSkFromSeedHex(orgRootSeedHex) {
  return blake3(concatBytes([utf8('FSMP-ORG-ROOT-SK-v1'), hexToBytes(orgRootSeedHex)]));
}

export function deriveSuggestedPersonalTag(seedHex) {
  const sk = deriveMasterSkFromSeedHex(seedHex);
  return deriveMnemonicTag(ed25519.getPublicKey(sk));
}

export function normalizeOrgLabel(rawOrg) {
  const org = String(rawOrg || '').trim().toLowerCase();
  if (!org || org.length > 64 || !/^[a-z0-9._-]+$/.test(org) || org.startsWith('.') || org.endsWith('.')) {
    throw new Error('Invalid organization name (use lowercase letters, digits, -, _, .)');
  }
  return org;
}

export function mineOrgRootClaim(orgName, orgRootSeedHex, powBits = 16, defaultPolicyTag = 'model-a') {
  const org = normalizeOrgLabel(orgName);
  const rootSk = deriveOrgRootSkFromSeedHex(orgRootSeedHex);
  const orgRootPkHex = bytesToHex(ed25519.getPublicKey(rootSk));
  const prefix = `FSMP-ORG-ROOT-v1|${org}|${orgRootPkHex}|${defaultPolicyTag}|1|`;
  for (let nonce = 0; ; nonce++) {
    const hash = blake3(utf8(`${prefix}${nonce}`));
    if (hasLeadingZeroBits(hash, powBits)) {
      const sigHex = bytesToHex(ed25519.sign(hash, rootSk));
      return {
        orgRootPkHex,
        orgClaim: {
          org,
          orgRootPkHex,
          defaultPolicyTag,
          epoch: 1,
          powNonce: nonce,
          sigHex,
        },
      };
    }
  }
}

export function buildOrgRootVaultPayload(orgName, relayUrl, orgRootSeedHex, orgClaim, defaultPolicyTag = 'model-a') {
  const org = normalizeOrgLabel(orgName);
  return {
    version: 1,
    org,
    relayUrl: String(relayUrl || '').trim().replace(/\/+$/, ''),
    defaultPolicyTag,
    orgRootSeedHex: orgRootSeedHex.toLowerCase(),
    orgRootPkHex: orgClaim.orgRootPkHex.toLowerCase(),
    shamirShares: splitShamir3of5(orgRootSeedHex),
    orgClaim,
  };
}

export function issueCollaboratorInvite(vaultPayload, handle, { policyTag, validHours = 72 } = {}) {
  const cleanHandle = normalizeOrgLabel(handle);
  const address = normalizeAddress(`o:${cleanHandle}@${vaultPayload.org}`);
  const pol = policyTag || vaultPayload.defaultPolicyTag || 'model-a';
  const expiresAtMs = Date.now() + Math.max(1, Number(validHours)) * 3600 * 1000;

  const rootSk = deriveOrgRootSkFromSeedHex(vaultPayload.orgRootSeedHex);
  const orgRootPkHex = bytesToHex(ed25519.getPublicKey(rootSk));
  const inviteSk = randomBytes(32);
  const invitePkHex = bytesToHex(ed25519.getPublicKey(inviteSk));

  const digest = blake3(
    utf8(`FSMP-ORG-INVITE-v1|${address}|${invitePkHex}|${orgRootPkHex}|${pol}|${expiresAtMs}`),
  );
  const grantSigHex = bytesToHex(ed25519.sign(digest, rootSk));

  return {
    format: 'fsmp-org-invite-v1',
    org: vaultPayload.org,
    address,
    relayUrl: vaultPayload.relayUrl,
    policyTag: pol,
    expiresAtMs,
    orgRootPkHex,
    invitePkHex,
    inviteSkHex: bytesToHex(inviteSk),
    grantSigHex,
  };
}

export function issuePreconfiguredMailbox(vaultPayload, handle, { claimEpoch = 1, policyMode = 'model-a', mailboxSeedHex = null } = {}) {
  const cleanHandle = normalizeOrgLabel(handle);
  const address = normalizeAddress(`o:${cleanHandle}@${vaultPayload.org}`);
  const seedHex = (mailboxSeedHex || bytesToHex(randomBytes(32))).toLowerCase();
  const mailboxSk = deriveMasterSkFromSeedHex(seedHex);
  const mailboxPkHex = bytesToHex(ed25519.getPublicKey(mailboxSk));

  const rootSk = deriveOrgRootSkFromSeedHex(vaultPayload.orgRootSeedHex);
  const orgRootPkHex = bytesToHex(ed25519.getPublicKey(rootSk));
  const pol = policyMode === 'model-b' ? vaultPayload.defaultPolicyTag : 'model-a';
  const digest = blake3(utf8(`FSMP-ORG-CERT-v1|${address}|${mailboxPkHex}|${orgRootPkHex}|${pol}`));
  const certSigHex = bytesToHex(ed25519.sign(digest, rootSk));

  return {
    version: 1,
    address,
    bridgeEmail: `${cleanHandle}@${vaultPayload.org}.o.fsmp`,
    seedHex,
    relayUrls: [vaultPayload.relayUrl],
    policyMode,
    claimEpoch: Math.max(1, Number(claimEpoch) || 1),
    fsmpOrgCert: `${orgRootPkHex}:${certSigHex}`,
  };
}

export function redeemCollaboratorInvite(invite, mailboxSeedHex = null) {
  if (!invite || invite.format !== 'fsmp-org-invite-v1') {
    throw new Error('Invalid .fsmp-invite file');
  }
  const address = normalizeAddress(invite.address);
  const seedHex = (mailboxSeedHex || bytesToHex(randomBytes(32))).toLowerCase();
  const mailboxSk = deriveMasterSkFromSeedHex(seedHex);
  const mailboxPkHex = bytesToHex(ed25519.getPublicKey(mailboxSk));
  const inviteSk = hexToBytes(invite.inviteSkHex);
  const invitePkHex = bytesToHex(ed25519.getPublicKey(inviteSk));

  const digest = blake3(utf8(`FSMP-INVITE-BIND-v1|${address}|${mailboxPkHex}|${invitePkHex}`));
  const bindSigHex = bytesToHex(ed25519.sign(digest, inviteSk));
  const chained = `invite1:${invitePkHex}:${invite.expiresAtMs}:${invite.grantSigHex.toLowerCase()}:${bindSigHex}`;

  return {
    address,
    seedHex,
    relayUrl: invite.relayUrl,
    policyMode: String(invite.policyTag || 'model-a').startsWith('model-b') ? 'model-b' : 'model-a',
    fsmpOrgCert: `${invite.orgRootPkHex.toLowerCase()}:${chained}`,
  };
}

export { bytesToHex, randomBytes };
