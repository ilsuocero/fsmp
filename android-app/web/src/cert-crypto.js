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

export const USB_QA_KDF_ROUNDS = 131072;

const ACCENT_FOLD = {
  à: 'a', á: 'a', â: 'a', ã: 'a', ä: 'a', å: 'a',
  è: 'e', é: 'e', ê: 'e', ë: 'e',
  ì: 'i', í: 'i', î: 'i', ï: 'i',
  ò: 'o', ó: 'o', ô: 'o', õ: 'o', ö: 'o',
  ù: 'u', ú: 'u', û: 'u', ü: 'u',
  ç: 'c', ñ: 'n',
};

export function normalizeRecoveryAnswer(raw) {
  let out = '';
  for (const ch of String(raw || '').toLowerCase()) {
    const folded = ACCENT_FOLD[ch] || ch;
    if (/^[a-z0-9]$/i.test(folded) || /^[\p{L}\p{N}]$/u.test(folded)) {
      out += folded;
    }
  }
  return out;
}

export function deriveUsbQaMask(saltBytes, slotIndex, normalizedAnswer) {
  const salt = saltBytes instanceof Uint8Array ? saltBytes : hexToBytes(saltBytes);
  if (salt.length !== 16) throw new Error('Salt must be 16 bytes');
  const idxByte = new Uint8Array([slotIndex & 0xff]);
  let state = blake3(
    concatBytes([utf8('FSMP-USB-QA-KDF-v1|'), salt, idxByte, utf8('|'), utf8(normalizedAnswer)]),
  );
  const block = new Uint8Array(53);
  block.set(salt, 32);
  block[48] = slotIndex & 0xff;
  const view = new DataView(block.buffer);
  for (let i = 0; i < USB_QA_KDF_ROUNDS; i++) {
    block.set(state, 0);
    view.setUint32(49, i, true);
    state = blake3(block);
  }
  return state;
}

export function createPersonalUsbRecovery({ address, seedHex, relayUrls = [], qaList = [] }) {
  const cleanAddr = normalizeAddress(address);
  if (!cleanAddr.startsWith('p:')) {
    throw new Error('5-question USB recovery vault is reserved for personal (p:) mailboxes');
  }
  if (!Array.isArray(qaList) || qaList.length !== 5) {
    throw new Error('Exactly 5 recovery questions and answers are required');
  }
  const normalizedPairs = qaList.map((item, idx) => {
    const question = String(item?.question || '').trim();
    if (!question) throw new Error(`Question #${idx + 1} cannot be empty`);
    const normAnswer = normalizeRecoveryAnswer(item?.answer);
    if ([...normAnswer].length < 2) {
      throw new Error(`Answer #${idx + 1} must contain at least 2 alphanumeric characters`);
    }
    return { question, normAnswer };
  });

  const seedBytes = hexToBytes(seedHex);
  if (seedBytes.length !== 32) throw new Error('Master seed must be 32 bytes (64 hex chars)');
  const shares = splitSecret(seedBytes, 3, 5);
  const salt = randomBytes(16);

  const slots = shares.map((share, idx) => {
    const shareData = hexToBytes(share.dataHex);
    const mask = deriveUsbQaMask(salt, share.index, normalizedPairs[idx].normAnswer);
    const masked = new Uint8Array(32);
    for (let b = 0; b < 32; b++) {
      masked[b] = shareData[b] ^ mask[b];
    }
    return {
      index: share.index,
      question: normalizedPairs[idx].question,
      maskedShareHex: bytesToHex(masked),
    };
  });

  return {
    format: 'fsmp-personal-usb-recovery-v1',
    address: cleanAddr,
    relayUrls: Array.isArray(relayUrls) ? relayUrls : [],
    threshold: 3,
    total: 5,
    kdf: `blake3-iter-${USB_QA_KDF_ROUNDS}`,
    saltHex: bytesToHex(salt),
    commitmentHex: shares[0].commitmentHex,
    slots,
  };
}

export function recoverPersonalUsbRecovery(vault, answersList = []) {
  if (
    !vault ||
    vault.format !== 'fsmp-personal-usb-recovery-v1' ||
    vault.threshold !== 3 ||
    vault.total !== 5 ||
    !Array.isArray(vault.slots) ||
    vault.slots.length !== 5
  ) {
    throw new Error('Invalid .fsmp-usb-recovery vault file');
  }
  const salt = hexToBytes(vault.saltHex);
  const commitment = hexToBytes(vault.commitmentHex);
  if (salt.length !== 16 || commitment.length !== 32) {
    throw new Error('Corrupted salt or commitment in USB recovery vault');
  }

  const seen = new Set();
  const candidates = [];
  for (const item of answersList) {
    const idx = Number(item?.index);
    if (!Number.isInteger(idx) || seen.has(idx)) continue;
    const norm = normalizeRecoveryAnswer(item?.answer);
    if (!norm) continue;
    const slot = vault.slots.find((s) => s.index === idx);
    if (!slot) continue;
    const masked = hexToBytes(slot.maskedShareHex);
    if (masked.length !== 32) throw new Error(`Invalid masked share length for slot #${idx}`);
    const mask = deriveUsbQaMask(salt, idx, norm);
    const data = new Uint8Array(32);
    for (let b = 0; b < 32; b++) {
      data[b] = masked[b] ^ mask[b];
    }
    const shareMac = blake3(
      concatBytes([utf8('FSMP-SHARE-v1'), commitment, new Uint8Array([idx, 3]), data]),
    );
    seen.add(idx);
    candidates.push({
      index: idx,
      threshold: 3,
      total: 5,
      commitmentHex: vault.commitmentHex.toLowerCase(),
      dataHex: bytesToHex(data),
      shareMacHex: bytesToHex(shareMac),
    });
  }

  if (candidates.length < 3) {
    throw new Error(`Enter at least 3 answers (received ${candidates.length})`);
  }

  for (let a = 0; a < candidates.length; a++) {
    for (let b = a + 1; b < candidates.length; b++) {
      for (let c = b + 1; c < candidates.length; c++) {
        try {
          const recovered = recoverSecret([candidates[a], candidates[b], candidates[c]]);
          if (recovered.length === 32) {
            return {
              address: vault.address,
              seedHex: bytesToHex(recovered),
              relayUrls: Array.isArray(vault.relayUrls) ? vault.relayUrls : [],
            };
          }
        } catch {
          // Try next 3-of-N combination
        }
      }
    }
  }

  throw new Error('Fewer than 3 answers matched — check spelling and try again');
}

export function buildOrgShamirShareFiles(orgName, relayUrl, shares) {
  const org = normalizeOrgLabel(orgName);
  const cleanRelay = String(relayUrl || '').trim().replace(/\/+$/, '');
  return (shares || []).map((rawShare) => {
    const share = normalizeShare(rawShare);
    return {
      fileName: `${org}-usb-share-${share.index}-of-5.fsmp-share`,
      content: {
        format: 'fsmp-org-shamir-share-v1',
        org,
        relayUrl: cleanRelay,
        shareIndex: share.index,
        threshold: share.threshold,
        total: share.total,
        share,
      },
    };
  });
}

export function extractOrgShamirShare(obj) {
  if (!obj || typeof obj !== 'object') {
    throw new Error('Invalid .fsmp-share file');
  }
  if (obj.format === 'fsmp-org-shamir-share-v1' && obj.share) {
    return {
      org: obj.org || null,
      relayUrl: obj.relayUrl || null,
      share: normalizeShare(obj.share),
    };
  }
  if (typeof obj.index === 'number' && (obj.dataHex || obj.data)) {
    return {
      org: null,
      relayUrl: null,
      share: normalizeShare(obj),
    };
  }
  throw new Error('Unrecognized Shamir USB share file');
}

export { bytesToHex, randomBytes };
