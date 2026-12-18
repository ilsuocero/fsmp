import { blake3 } from '@noble/hashes/blake3';
import { argon2id } from '@noble/hashes/argon2';
import { ed25519, x25519 } from '@noble/curves/ed25519';
import { ml_kem768 } from '@noble/post-quantum/ml-kem';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import {
  bytesToHex,
  concatBytes,
  deriveDomainTag4,
  deriveSovereignDomain,
  hasLeadingZeroBits,
  hexToBytes,
  normalizeAddress,
  normalizeDomainName,
  randomBytes,
  recoverSecret,
  splitSecret,
  utf8,
} from './fsmp-core.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const MIN_CERT_PASSPHRASE_CHARS = 16;
export const ARGON2_M_COST_KIB = 19456;
export const ARGON2_T_COST = 2;
export const ARGON2_P_COST = 1;

export function deriveCertKeyArgon2id(passphrase, saltBytes, m = ARGON2_M_COST_KIB, t = ARGON2_T_COST, p = ARGON2_P_COST) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('Certificate passphrase cannot be empty');
  }
  if (m < 1024 || m > 262144 || t < 1 || t > 10 || p < 1 || p > 4) {
    throw new Error('Argon2id parameters out of safe bounds');
  }
  const salt = saltBytes instanceof Uint8Array ? saltBytes : hexToBytes(saltBytes);
  if (salt.length !== 16) throw new Error('Salt must be 16 bytes');
  return argon2id(utf8(passphrase), salt, { m, t, p, dkLen: 32 });
}

export function deriveCertKeyBlake3(passphrase, saltBytes) {
  if (typeof passphrase !== 'string' || passphrase.length === 0) {
    throw new Error('Certificate passphrase cannot be empty');
  }
  const salt = saltBytes instanceof Uint8Array ? saltBytes : hexToBytes(saltBytes);
  if (salt.length !== 16) throw new Error('Salt must be 16 bytes');
  let state = blake3(concatBytes([utf8('FSMP-CERT-KDF-v1'), salt, utf8(passphrase)]));
  const block = new Uint8Array(52);
  block.set(salt, 32);
  const view = new DataView(block.buffer);
  for (let i = 0; i < 65536; i++) {
    block.set(state, 0);
    view.setUint32(48, i, false);
    state = blake3(block);
  }
  return state;
}

export const deriveCertKey = deriveCertKeyArgon2id;

function certV2Aad(certKind, hint) {
  return utf8(`FSMP-CERT-v2|${certKind}|${hint}`);
}

export function encryptSovereignCert(certKind, hint, passphrase, payload) {
  if (typeof passphrase !== 'string' || [...passphrase].length < MIN_CERT_PASSPHRASE_CHARS) {
    throw new Error(`Certificate passphrase must be at least ${MIN_CERT_PASSPHRASE_CHARS} characters`);
  }
  const salt = randomBytes(16);
  const nonce = randomBytes(24);
  const key = deriveCertKeyArgon2id(passphrase, salt, ARGON2_M_COST_KIB, ARGON2_T_COST, ARGON2_P_COST);
  const plainBytes = encoder.encode(JSON.stringify(payload));
  const aad = certV2Aad(certKind, hint);
  const ct = xchacha20poly1305(key, nonce, aad).encrypt(plainBytes);
  return {
    format: 'fsmp-encrypted-cert-v2',
    certKind,
    hint,
    kdf: `argon2id-m${ARGON2_M_COST_KIB}-t${ARGON2_T_COST}-p${ARGON2_P_COST}`,
    cipher: 'xchacha20-poly1305',
    saltHex: bytesToHex(salt),
    nonceHex: bytesToHex(nonce),
    ciphertextHex: bytesToHex(ct),
  };
}

function parseArgon2idLabel(kdf) {
  const m = /^argon2id-m(\d+)-t(\d+)-p(\d+)$/.exec(kdf || '');
  if (!m) throw new Error('Unsupported Argon2id KDF label');
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function decryptSovereignCert(env, passphrase) {
  if (!env) {
    throw new Error('Invalid FSMP certificate envelope');
  }
  const salt = hexToBytes(env.saltHex);
  const nonce = hexToBytes(env.nonceHex);
  const ct = hexToBytes(env.ciphertextHex);

  let plainBytes;
  if (env.format === 'fsmp-encrypted-cert-v2') {
    const [m, t, p] = parseArgon2idLabel(env.kdf);
    const key = deriveCertKeyArgon2id(passphrase, salt, m, t, p);
    const aad = certV2Aad(env.certKind || '', env.hint || '');
    plainBytes = xchacha20poly1305(key, nonce, aad).decrypt(ct);
  } else if (env.format === 'fsmp-encrypted-cert-v1') {
    let key = deriveCertKeyBlake3(passphrase, salt);
    try {
      plainBytes = xchacha20poly1305(key, nonce).decrypt(ct);
    } catch {
      // Compatibility with older pure-JS v1 salt layout before v2 migration
      let state = blake3(concatBytes([utf8('FSMP-CERT-KDF-v1|'), salt, utf8('|'), utf8(passphrase)]));
      const block = new Uint8Array(52);
      block.set(salt, 32);
      const view = new DataView(block.buffer);
      for (let i = 0; i < 65536; i++) {
        block.set(state, 0);
        view.setUint32(48, i, true);
        state = blake3(block);
      }
      plainBytes = xchacha20poly1305(state, nonce).decrypt(ct);
    }
  } else {
    throw new Error('Invalid FSMP certificate envelope');
  }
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

export function deriveDomainRootInfo(baseOrFqdn, orgRootSeedHex) {
  const rootSk = deriveOrgRootSkFromSeedHex(orgRootSeedHex);
  const domainPkHex = bytesToHex(ed25519.getPublicKey(rootSk));
  const clean = String(baseOrFqdn || '').trim().toLowerCase().replace(/\.fsmp$/, '');
  const domain = clean.includes('.')
    ? normalizeDomainName(clean)
    : deriveSovereignDomain(clean, hexToBytes(domainPkHex));
  return { domain, domainPkHex, tag4: deriveDomainTag4(hexToBytes(domainPkHex)) };
}

export function deriveOrgEscrowPolicyFromSeedHex(orgRootSeedHex, threshold = 3, total = 5) {
  const escrowSeed = blake3(concatBytes([utf8('FSMP-ORG-ESCROW-SEED-v1'), hexToBytes(orgRootSeedHex)]));
  const xSk = blake3(concatBytes([utf8('FSMP-ESCROW-X-v1'), escrowSeed]));
  const xPk = x25519.getPublicKey(xSk);
  const mlD = blake3(concatBytes([utf8('FSMP-ESCROW-MLD-v1'), escrowSeed]));
  const mlZ = blake3(concatBytes([utf8('FSMP-ESCROW-MLZ-v1'), escrowSeed]));
  const mlKem = ml_kem768.keygen(concatBytes([mlD, mlZ]));
  const escrowX25519PkHex = bytesToHex(xPk);
  const escrowMlkem768PkHex = bytesToHex(mlKem.publicKey);
  return {
    escrowSeedHex: bytesToHex(escrowSeed),
    escrowX25519PkHex,
    escrowMlkem768PkHex,
    policyTag: `model-b:${threshold}-of-${total}:${escrowX25519PkHex}:${escrowMlkem768PkHex}`,
  };
}

export function normalizeOrgLabel(rawOrg) {
  return normalizeDomainName(rawOrg);
}

function normalizeLocalHandle(rawLocal) {
  const h = String(rawLocal || '').trim().toLowerCase();
  if (!h || h.length > 64 || !/^[a-z0-9._-]+$/.test(h) || h.startsWith('.') || h.endsWith('.') || h.includes('..')) {
    throw new Error('Invalid local handle (use lowercase letters, digits, -, _, .)');
  }
  return h;
}

export function mineOrgRootClaim(
  baseOrFqdn,
  orgRootSeedHex,
  powBits = 16,
  defaultPolicyTag = 'model-a',
  { originRelayPkHex = '', mode = 'org', createdAtMs = Date.now() } = {},
) {
  const rootSk = deriveOrgRootSkFromSeedHex(orgRootSeedHex);
  const domainPkHex = bytesToHex(ed25519.getPublicKey(rootSk));
  const clean = String(baseOrFqdn || '').trim().toLowerCase().replace(/\.fsmp$/, '');
  const cleanMode = String(mode || 'org').trim().toLowerCase();
  if (cleanMode === 'org' && !clean.includes('.')) {
    throw new Error(
      'Organizational domains (mode=org) MUST use an official DNS domain FQDN (e.g. casadelcuscinetto.it or acme.example)',
    );
  }
  if (cleanMode === 'open' && clean.includes('.')) {
    throw new Error('DNS-anchored <fqdn>.fsmp domains are strictly reserved for organizational mode (mode=org)');
  }
  const domain = clean.includes('.')
    ? normalizeDomainName(clean)
    : clean.includes('-') && /^[a-z2-7]{4}$/.test(clean.split('-').pop()) && clean.split('-').pop() === deriveDomainTag4(hexToBytes(domainPkHex))
      ? normalizeDomainName(clean)
      : deriveSovereignDomain(clean, hexToBytes(domainPkHex));
  const resolvedPolicyTag =
    cleanMode === 'open'
      ? 'model-a'
      : defaultPolicyTag === 'model-b'
        ? deriveOrgEscrowPolicyFromSeedHex(orgRootSeedHex, 3, 5).policyTag
        : defaultPolicyTag;
  const originPk = String(originRelayPkHex || '').trim().toLowerCase() || domainPkHex;
  const prefix = `FSMP-DOMAIN-ROOT-v2|${domain}|${domainPkHex}|${cleanMode}|${resolvedPolicyTag}|${originPk}|1|${createdAtMs}|`;
  for (let nonce = 0; ; nonce++) {
    const hash = blake3(utf8(`${prefix}${nonce}`));
    if (hasLeadingZeroBits(hash, powBits)) {
      const sigHex = bytesToHex(ed25519.sign(hash, rootSk));
      return {
        domain,
        domainPkHex,
        orgRootPkHex: domainPkHex,
        domainClaim: {
          domain,
          domainPkHex,
          mode: cleanMode,
          defaultPolicyTag: resolvedPolicyTag,
          originRelayPkHex: originPk,
          epoch: 1,
          createdAtMs,
          powNonce: nonce,
          sigHex,
        },
      };
    }
  }
}

export function signDomainDnsProof(fqdn, orgRootSeedHex, mode = 'org') {
  const clean = normalizeDomainName(fqdn);
  const rootSk = deriveOrgRootSkFromSeedHex(orgRootSeedHex);
  const domainPkHex = bytesToHex(ed25519.getPublicKey(rootSk));
  const digest = blake3(utf8(`FSMP-DOM-DNS-v2|${clean}|${domainPkHex}|${mode}`));
  return bytesToHex(ed25519.sign(digest, rootSk));
}

export function formatDomainDnsTxtRecord(fqdn, orgRootSeedHex, mode = 'org') {
  const clean = normalizeDomainName(fqdn);
  if (!clean.includes('.')) {
    throw new Error('DNS TXT record requires an official FQDN (e.g. company.it or acme.example)');
  }
  const rootSk = deriveOrgRootSkFromSeedHex(orgRootSeedHex);
  const domainPkHex = bytesToHex(ed25519.getPublicKey(rootSk));
  const sigHex = signDomainDnsProof(clean, orgRootSeedHex, mode);
  return {
    domain: clean,
    host: `_fsmp.${clean}`,
    value: `v=fsmp1; domain=${clean}; mode=${mode}; pk=${domainPkHex}; sig=${sigHex}`,
    domainPkHex,
    sigHex,
  };
}

export function buildOrgRootVaultPayload(domainName, relayUrl, orgRootSeedHex, domainClaim, defaultPolicyTag = 'model-a') {
  const domain = normalizeDomainName(domainName);
  const claimMode = String(domainClaim?.mode || 'org').trim().toLowerCase();
  if (claimMode === 'org' && !domain.includes('.')) {
    throw new Error('Organizational vaults (mode=org) require a DNS-anchored <fqdn>.fsmp domain');
  }
  const pol = domainClaim?.defaultPolicyTag || defaultPolicyTag;
  const escrowInfo = pol.startsWith('model-b:') ? deriveOrgEscrowPolicyFromSeedHex(orgRootSeedHex, 3, 5) : null;
  const domainPkHex = (domainClaim.domainPkHex || domainClaim.orgRootPkHex).toLowerCase();
  return {
    version: 3,
    domain,
    org: domain,
    relayUrl: String(relayUrl || '').trim().replace(/\/+$/, ''),
    defaultPolicyTag: pol,
    orgRootSeedHex: orgRootSeedHex.toLowerCase(),
    domainPkHex,
    orgRootPkHex: domainPkHex,
    shamirShares: splitShamir3of5(orgRootSeedHex),
    ...(escrowInfo ? { escrowShamirShares: splitShamir3of5(escrowInfo.escrowSeedHex) } : {}),
    domainClaim,
  };
}

export function issueCollaboratorInvite(
  vaultPayload,
  handle,
  { policyTag, validHours = 72, maxEpoch = 1 } = {},
) {
  const cleanHandle = normalizeLocalHandle(handle);
  const domain = normalizeDomainName(vaultPayload.domain || vaultPayload.org);
  const address = normalizeAddress(`${cleanHandle}@${domain}.fsmp`);
  const pol =
    policyTag === 'model-b'
      ? vaultPayload.defaultPolicyTag?.startsWith('model-b:')
        ? vaultPayload.defaultPolicyTag
        : deriveOrgEscrowPolicyFromSeedHex(vaultPayload.orgRootSeedHex, 3, 5).policyTag
      : policyTag || vaultPayload.defaultPolicyTag || 'model-a';
  const boundedEpoch = Math.max(1, Number(maxEpoch) || 1);
  const expiresAtMs = Date.now() + Math.max(1, Number(validHours)) * 3600 * 1000;

  const rootSk = deriveOrgRootSkFromSeedHex(vaultPayload.orgRootSeedHex);
  const orgRootPkHex = bytesToHex(ed25519.getPublicKey(rootSk));
  const inviteSk = randomBytes(32);
  const invitePkHex = bytesToHex(ed25519.getPublicKey(inviteSk));

  const digest = blake3(
    utf8(
      `FSMP-ORG-INVITE-v2|${address}|${invitePkHex}|${orgRootPkHex}|${pol}|${boundedEpoch}|${expiresAtMs}`,
    ),
  );
  const grantSigHex = bytesToHex(ed25519.sign(digest, rootSk));

  return {
    format: 'fsmp-org-invite-v2',
    domain,
    org: domain,
    address,
    relayUrl: vaultPayload.relayUrl,
    policyTag: pol,
    maxEpoch: boundedEpoch,
    expiresAtMs,
    orgRootPkHex,
    invitePkHex,
    inviteSkHex: bytesToHex(inviteSk),
    grantSigHex,
  };
}

export function issuePreconfiguredMailbox(
  vaultPayload,
  handle,
  { claimEpoch = 1, maxEpoch = claimEpoch, validDays = 365, policyMode = 'model-a', mailboxSeedHex = null } = {},
) {
  const cleanHandle = normalizeLocalHandle(handle);
  const domain = normalizeDomainName(vaultPayload.domain || vaultPayload.org);
  const address = normalizeAddress(`${cleanHandle}@${domain}.fsmp`);
  const seedHex = (mailboxSeedHex || bytesToHex(randomBytes(32))).toLowerCase();
  const mailboxSk = deriveMasterSkFromSeedHex(seedHex);
  const mailboxPkHex = bytesToHex(ed25519.getPublicKey(mailboxSk));

  const rootSk = deriveOrgRootSkFromSeedHex(vaultPayload.orgRootSeedHex);
  const orgRootPkHex = bytesToHex(ed25519.getPublicKey(rootSk));
  const pol =
    policyMode === 'model-b'
      ? vaultPayload.defaultPolicyTag?.startsWith('model-b:')
        ? vaultPayload.defaultPolicyTag
        : deriveOrgEscrowPolicyFromSeedHex(vaultPayload.orgRootSeedHex, 3, 5).policyTag
      : 'model-a';
  const boundedMaxEpoch = Math.max(Math.max(1, Number(claimEpoch) || 1), Number(maxEpoch) || 1);
  const expiresAtMs =
    Number(validDays) <= 0 ? 0 : Date.now() + Number(validDays) * 86_400_000;
  const digest = blake3(
    utf8(`FSMP-ORG-CERT-v2|${address}|${mailboxPkHex}|${orgRootPkHex}|${pol}|${boundedMaxEpoch}|${expiresAtMs}`),
  );
  const certSigHex = bytesToHex(ed25519.sign(digest, rootSk));
  const cert2 = `cert2:${boundedMaxEpoch}:${expiresAtMs}:${certSigHex}`;

  return {
    version: 3,
    address,
    bridgeEmail: address,
    seedHex,
    relayUrls: [vaultPayload.relayUrl],
    policyMode: pol,
    claimEpoch: Math.max(1, Number(claimEpoch) || 1),
    maxEpoch: boundedMaxEpoch,
    expiresAtMs,
    fsmpOrgCert: `${orgRootPkHex}:${cert2}`,
  };
}

export function redeemCollaboratorInvite(invite, mailboxSeedHex = null) {
  if (!invite || invite.format !== 'fsmp-org-invite-v2') {
    throw new Error('Invalid .fsmp-invite file (v0.9 requires fsmp-org-invite-v2)');
  }
  const address = normalizeAddress(invite.address);
  const seedHex = (mailboxSeedHex || bytesToHex(randomBytes(32))).toLowerCase();
  const mailboxSk = deriveMasterSkFromSeedHex(seedHex);
  const mailboxPkHex = bytesToHex(ed25519.getPublicKey(mailboxSk));
  const inviteSk = hexToBytes(invite.inviteSkHex);
  const invitePkHex = bytesToHex(ed25519.getPublicKey(inviteSk));

  const maxEpoch = Math.max(1, Number(invite.maxEpoch) || 1);
  const digest = blake3(
    utf8(
      `FSMP-INVITE-BIND-v2|${address}|${mailboxPkHex}|${invitePkHex}|${maxEpoch}|${invite.expiresAtMs}`,
    ),
  );
  const bindSigHex = bytesToHex(ed25519.sign(digest, inviteSk));
  const chained = `invite2:${invitePkHex}:${maxEpoch}:${invite.expiresAtMs}:${invite.grantSigHex.toLowerCase()}:${bindSigHex}`;

  return {
    address,
    seedHex,
    relayUrl: invite.relayUrl,
    policyTag: invite.policyTag || 'model-a',
    policyMode: String(invite.policyTag || 'model-a').startsWith('model-b') ? 'model-b' : 'model-a',
    fsmpOrgCert: `${invite.orgRootPkHex.toLowerCase()}:${chained}`,
  };
}

export function signOrgMailboxRevocation(
  vaultPayload,
  handle,
  { minValidEpoch = 2, revokedEd25519PkHex = '*' } = {},
) {
  const cleanHandle = normalizeLocalHandle(handle);
  const domain = normalizeDomainName(vaultPayload.domain || vaultPayload.org);
  const address = normalizeAddress(`${cleanHandle}@${domain}.fsmp`);
  const rootSk = deriveOrgRootSkFromSeedHex(vaultPayload.orgRootSeedHex);
  const domainPkHex = bytesToHex(ed25519.getPublicKey(rootSk));
  const minEp = Math.max(2, Number(minValidEpoch) || 2);
  const timestampMs = Date.now();
  const revokedNorm =
    revokedEd25519PkHex && revokedEd25519PkHex.trim() !== '*'
      ? revokedEd25519PkHex.trim().toLowerCase()
      : '*';
  const digest = blake3(
    utf8(`FSMP-ORG-REVOKE-v1|${address}|${domainPkHex}|${minEp}|${revokedNorm}|${timestampMs}`),
  );
  const sigHex = bytesToHex(ed25519.sign(digest, rootSk));
  return {
    address,
    domainPkHex,
    minValidEpoch: minEp,
    ...(revokedNorm !== '*' ? { revokedEd25519PkHex: revokedNorm } : {}),
    timestampMs,
    sigHex,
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

export function buildSovereignShamirShareFiles({
  scope = 'personal',
  target,
  relayUrls = [],
  seedHex,
  threshold = 3,
  total = 5,
}) {
  const cleanScope = String(scope || 'personal').trim().toLowerCase();
  if (!['personal', 'org-root', 'org-mailbox'].includes(cleanScope)) {
    throw new Error(`Unsupported share scope: ${scope}`);
  }
  const cleanTarget = String(target || '').trim().toLowerCase();
  if (!cleanTarget) throw new Error('Target address or org name is required');
  const seed = hexToBytes(seedHex);
  if (seed.length !== 32) throw new Error('Master seed must be 32 bytes (64 hex chars)');
  const cleanRelays = (Array.isArray(relayUrls) ? relayUrls : [relayUrls])
    .map((u) => String(u || '').trim().replace(/\/+$/, ''))
    .filter(Boolean);
  const shares = splitSecret(seed, threshold, total);
  const prefix =
    cleanTarget
      .replace(/^p:/, '')
      .replace(/^o:/, '')
      .replace(/[^a-z0-9._-]+/g, '_') || 'sovereign';

  return shares.map((rawShare) => {
    const share = normalizeShare(rawShare);
    return {
      fileName: `${prefix}-share-${share.index}-of-${total}.fsmp-share`,
      content: {
        format: 'fsmp-shamir-share-v2',
        scope: cleanScope,
        target: cleanTarget,
        relayUrls: cleanRelays,
        shareIndex: share.index,
        threshold: share.threshold,
        total: share.total,
        share,
      },
    };
  });
}

export function extractAnyShamirShare(obj) {
  if (!obj || typeof obj !== 'object') {
    throw new Error('Invalid .fsmp-share file');
  }
  if (obj.format === 'fsmp-shamir-share-v2' && obj.share) {
    return {
      format: 'fsmp-shamir-share-v2',
      scope: String(obj.scope || 'personal').toLowerCase(),
      target: String(obj.target || '').toLowerCase(),
      relayUrls: Array.isArray(obj.relayUrls) ? obj.relayUrls : [],
      share: normalizeShare(obj.share),
    };
  }
  if (obj.format === 'fsmp-org-shamir-share-v1' && obj.share) {
    const relay = String(obj.relayUrl || '').trim().replace(/\/+$/, '');
    return {
      format: 'fsmp-org-shamir-share-v1',
      scope: 'org-root',
      target: String(obj.org || '').toLowerCase(),
      relayUrls: relay ? [relay] : [],
      share: normalizeShare(obj.share),
    };
  }
  if (typeof obj.index === 'number' && (obj.dataHex || obj.data)) {
    return {
      format: 'raw-share',
      scope: 'unknown',
      target: '',
      relayUrls: [],
      share: normalizeShare(obj),
    };
  }
  throw new Error('Unrecognized Shamir share file');
}

export function recoverFromShamirShareFiles(objs) {
  const parsed = (objs || []).map(extractAnyShamirShare);
  if (parsed.length === 0) throw new Error('At least one .fsmp-share file is required');
  const target = parsed[0].target;
  const scope = parsed[0].scope;
  const relays = [];
  for (const item of parsed) {
    if (target && item.target && item.target !== target) {
      throw new Error(`Mismatched share target: ${item.target} vs ${target}`);
    }
    if (scope && item.scope && item.scope !== scope) {
      throw new Error(`Mismatched share scope: ${item.scope} vs ${scope}`);
    }
    for (const r of item.relayUrls || []) {
      if (r && !relays.includes(r)) relays.push(r);
    }
  }
  const seedHex = bytesToHex(recoverSecret(parsed.map((p) => p.share)));
  return { scope, target, relayUrls: relays, seedHex };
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
  if (obj.format === 'fsmp-shamir-share-v2' && obj.share) {
    return {
      org: obj.target || null,
      relayUrl: (obj.relayUrls && obj.relayUrls[0]) || null,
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
