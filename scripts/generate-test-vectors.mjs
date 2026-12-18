#!/usr/bin/env node
/**
 * Deterministic cross-language canonical test-vector generator for FSMP v0.9.0.
 * Produces tests/vectors/fsmp-v0.9-vectors.json with zero wall-clock or CSPRNG variance.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { blake3 } from '../server-node/node_modules/@noble/hashes/blake3.js';
import { ed25519, x25519 } from '../server-node/node_modules/@noble/curves/ed25519.js';
import { sha3_256 } from '../android-app/web/node_modules/@noble/hashes/sha3.js';
import { xchacha20poly1305 } from '../android-app/web/node_modules/@noble/ciphers/chacha.js';
import { ml_kem768 } from '../android-app/web/node_modules/@noble/post-quantum/ml-kem.js';
import {
  buildRelayAuthHeaders,
  bytesToBase64,
  bytesToHex,
  computeCdsBindDigest,
  computeClaimHash,
  computeContentDigest,
  computePrekeyHint,
  confusableAddressSkeleton,
  deriveDomainTag4,
  deriveIdentityFromSeed,
  deriveSovereignDomain,
  FRAME_MAGIC,
  FRAME_SIZE,
  HEADER_AAD_LEN,
  hexToBytes,
  labelSkeleton,
  mineAndSignClaim,
  MODEL_A_PLAINTEXT_SIZE,
  MODEL_B_PLAINTEXT_SIZE,
  openAsymmetricFrame,
  prefixBucketHex,
  reservedSkeletonsBlake3Hex,
  reservedSkeletonsCount,
  signCdsGenesisBind,
  signDeliveryReceipt,
  signPrekeyRecord,
  utf8,
  XWING_LABEL,
} from '../android-app/web/src/fsmp-core.js';
import {
  decryptSovereignCert,
  deriveCertKeyArgon2id,
  deriveOrgEscrowPolicyFromSeedHex,
  deriveOrgRootSkFromSeedHex,
  issuePreconfiguredMailbox,
  redeemCollaboratorInvite,
  signDomainDnsProof,
} from '../android-app/web/src/cert-crypto.js';
import {
  buildKtConsistencyProof,
  buildKtInclusionProof,
  computeDomainCommitHash,
  computeDomainRootCanonical,
  computeDomainRootHash,
  computeFrameStampHash,
  computeKtLeafHash,
  computeKtTreeRoot,
  hasLeadingZeroBits,
  hrwRankRelays,
  ipSubnetKey,
  ktParentHash,
  signKtSth,
} from '../server-node/src/crypto.js';

const FIXED_NOW_MS = 1_797_600_000_000; // 2026-12-18T10:40:00Z
const FIXED_NOW_ISO = new Date(FIXED_NOW_MS).toISOString();

function concatBytesLocal(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const res = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    res.set(p, off);
    off += p.length;
  }
  return res;
}

function deterministicBytes(label, len) {
  const out = new Uint8Array(len);
  let offset = 0;
  let counter = 0;
  while (offset < len) {
    const blk = blake3(utf8(`FSMP-VEC-DET-v1|${label}|${counter++}`));
    const take = Math.min(blk.length, len - offset);
    out.set(blk.subarray(0, take), offset);
    offset += take;
  }
  return out;
}

function xwingEncapsulateDet(recipientX25519Pk, recipientMlkemEk, label) {
  const ephemSk = deterministicBytes(`${label}|ephem_sk`, 32);
  const ephemPk = x25519.getPublicKey(ephemSk);
  const xSs = x25519.getSharedSecret(ephemSk, recipientX25519Pk);
  const mlSeed = deterministicBytes(`${label}|ml_seed`, 32);
  const ml = ml_kem768.encapsulate(recipientMlkemEk, mlSeed);
  const sharedSecret = sha3_256(
    concatBytesLocal([ml.sharedSecret, xSs, ephemPk, recipientX25519Pk, XWING_LABEL]),
  );
  return { ephemPk, mlkemCt: ml.cipherText, sharedSecret };
}

function sealDeterministicFrame({
  label,
  senderIdentity,
  recipientClaim,
  msgId,
  threadId,
  subject,
  bodyMarkdown,
  authMode = 'SignedNonRepudiable',
  requestDeliveryReceipt = false,
  complianceAudited = false,
  complianceNotice = null,
  stampPowBits = 8,
  ttlDays = 14,
}) {
  const recipX = hexToBytes(recipientClaim.x25519PkHex);
  const recipMl = hexToBytes(recipientClaim.mlkem768PkHex);
  const { ephemPk, mlkemCt, sharedSecret } = xwingEncapsulateDet(recipX, recipMl, label);
  const isModelB = String(recipientClaim.policyTag || '').startsWith('model-b:');

  const content = {
    msgId,
    threadId,
    inReplyTo: null,
    sentAtUtc: FIXED_NOW_ISO,
    senderAddress: senderIdentity.address,
    senderEd25519PkHex: bytesToHex(senderIdentity.masterPk),
    senderX25519PkHex: bytesToHex(senderIdentity.x25519Pk),
    recipientAddress: recipientClaim.address,
    subject,
    bodyMarkdown,
    replyPassTokenHex: null,
    attachments: [],
    requestDeliveryReceipt,
    deliveryReceipt: null,
    identityAttestation: null,
    complianceAudited: isModelB || complianceAudited,
    complianceNotice: isModelB ? (complianceNotice || 'Model B enterprise escrow policy active') : complianceNotice,
  };
  const digest = computeContentDigest(content);
  let authProof;
  if (authMode === 'DeniableConfidential') {
    const staticDh = x25519.getSharedSecret(senderIdentity.x25519Sk, recipX);
    const macKey = blake3(
      concatBytesLocal([utf8('FSMP-DENIABLE-2DH-v2'), sharedSecret, staticDh, senderIdentity.x25519Pk, recipX]),
    );
    authProof = blake3(digest, { key: macKey });
  } else {
    authProof = ed25519.sign(digest, senderIdentity.masterSk);
  }
  const jsonBytes = utf8(JSON.stringify({ content, authMode, authProofHex: bytesToHex(authProof) }));

  let escrow = null;
  if (isModelB) {
    const parts = recipientClaim.policyTag.split(':');
    escrow = { exPk: hexToBytes(parts[2]), emPk: hexToBytes(parts[3]) };
  }
  const plaintextTotal = escrow ? MODEL_B_PLAINTEXT_SIZE : MODEL_A_PLAINTEXT_SIZE;
  assert.ok(jsonBytes.length <= plaintextTotal - 3);

  const frame = new Uint8Array(FRAME_SIZE);
  frame.set(FRAME_MAGIC, 0);
  frame.set(hexToBytes(recipientClaim.mailboxTagHex), 6);
  const view = new DataView(frame.buffer);
  const coarseTtlDay = Math.floor(FIXED_NOW_MS / 86_400_000) + ttlDays;
  view.setUint16(38, coarseTtlDay, false);

  const contentKey = deterministicBytes(`${label}|content_key`, 32);
  const keyNonce = deterministicBytes(`${label}|key_nonce`, 24);
  keyNonce.set(computePrekeyHint(ephemPk, recipX), 0);
  const contentNonce = deterministicBytes(`${label}|content_nonce`, 24);
  const wrappedKey = xchacha20poly1305(sharedSecret, keyNonce, utf8('FSMP02-KEYWRAP')).encrypt(contentKey);

  const plaintext = deterministicBytes(`${label}|pad`, plaintextTotal);
  plaintext[0] = 0x01;
  new DataView(plaintext.buffer).setUint16(1, jsonBytes.length, false);
  plaintext.set(jsonBytes, 3);

  if (escrow) {
    const esc = xwingEncapsulateDet(escrow.exPk, escrow.emPk, `${label}|esc`);
    const eNonce = deterministicBytes(`${label}|esc_nonce`, 24);
    const eWrapped = xchacha20poly1305(esc.sharedSecret, eNonce, utf8('FSMP02-ESCROW-KEYWRAP')).encrypt(contentKey);
    frame.set(esc.ephemPk, 2904);
    frame.set(esc.mlkemCt, 2936);
    frame.set(eNonce, 4024);
    frame.set(eWrapped, 4048);
  }

  const headerAad = escrow
    ? concatBytesLocal([frame.subarray(0, HEADER_AAD_LEN), blake3(frame.subarray(2904, FRAME_SIZE))])
    : frame.subarray(0, HEADER_AAD_LEN);
  const ciphertext = xchacha20poly1305(contentKey, contentNonce, headerAad).encrypt(plaintext);

  frame.set(ephemPk, 80);
  frame.set(mlkemCt, 112);
  frame.set(keyNonce, 1200);
  frame.set(wrappedKey, 1224);
  frame.set(contentNonce, 1272);
  frame.set(ciphertext, 1296);

  if (stampPowBits > 0) {
    for (let n = 0n; ; n++) {
      view.setBigUint64(40, n, false);
      if (hasLeadingZeroBits(computeFrameStampHash(frame), stampPowBits)) break;
    }
  }
  return { frame, content };
}

// 1. Reserved brand & system skeleton blocklist
const reservedSkeletons = {
  count: reservedSkeletonsCount(),
  blake3Hex: reservedSkeletonsBlake3Hex(),
  samples: [
    { input: 'gma1l', skeleton: labelSkeleton('gma1l'), reserved: true },
    { input: 'un1cred1t', skeleton: labelSkeleton('un1cred1t'), reserved: true },
    { input: 'arnanda', skeleton: labelSkeleton('arnanda'), reserved: false },
    { input: 'vv0rld', skeleton: labelSkeleton('vv0rld'), reserved: false },
  ],
};

// 2. Domain tag4 & mailbox addresses
const celesteSeedHex = '44'.repeat(32);
const celesteSk = blake3(concatBytesLocal([utf8('FSMP-DOMAIN-ROOT-SK-v2'), hexToBytes(celesteSeedHex)]));
const celestePkHex = bytesToHex(ed25519.getPublicKey(celesteSk));
const celesteTag4 = deriveDomainTag4(hexToBytes(celestePkHex));
const celesteDomain = deriveSovereignDomain('celeste', hexToBytes(celestePkHex));

const acmeRootSeedHex = '33'.repeat(32);
const acmeRootSk = deriveOrgRootSkFromSeedHex(acmeRootSeedHex);
const acmePkHex = bytesToHex(ed25519.getPublicKey(acmeRootSk));
const acmeTag4 = deriveDomainTag4(hexToBytes(acmePkHex));
const acmeDomain = 'acme.example';

const linceSeedHex = '55'.repeat(32);
const linceSk = blake3(concatBytesLocal([utf8('FSMP-DOMAIN-ROOT-SK-v2'), hexToBytes(linceSeedHex)]));
const lincePkHex = bytesToHex(ed25519.getPublicKey(linceSk));
const linceDomain = deriveSovereignDomain('lince', hexToBytes(lincePkHex));

const aliceSeedHex = '11'.repeat(32);
const bobSeedHex = '22'.repeat(32);
const aliceNextSeedHex = '12'.repeat(32);
const aliceRedirectSeedHex = '13'.repeat(32);
const carolSeedHex = '66'.repeat(32);

const aliceAddr = `alice@${celesteDomain}.fsmp`;
const bobAddr = `bob@${acmeDomain}.fsmp`;
const carolAddr = `carol@${acmeDomain}.fsmp`;
const aliceRedirectAddr = `alice@${linceDomain}.fsmp`;

const alice = deriveIdentityFromSeed(aliceAddr, hexToBytes(aliceSeedHex));
const aliceNext = deriveIdentityFromSeed(aliceAddr, hexToBytes(aliceNextSeedHex));
const aliceRedirect = deriveIdentityFromSeed(aliceRedirectAddr, hexToBytes(aliceRedirectSeedHex));
const bob = deriveIdentityFromSeed(bobAddr, hexToBytes(bobSeedHex));
const carol = deriveIdentityFromSeed(carolAddr, hexToBytes(carolSeedHex));

const domainTagAndAddresses = {
  celeste: {
    seedHex: celesteSeedHex,
    kdfTag: 'FSMP-DOMAIN-ROOT-SK-v2',
    domainPkHex: celestePkHex,
    tag4: celesteTag4,
    domain: celesteDomain,
  },
  acme: {
    orgRootSeedHex: acmeRootSeedHex,
    kdfTag: 'FSMP-ORG-ROOT-SK-v1',
    domainPkHex: acmePkHex,
    tag4: acmeTag4,
    domain: acmeDomain,
  },
  lince: {
    seedHex: linceSeedHex,
    kdfTag: 'FSMP-DOMAIN-ROOT-SK-v2',
    domainPkHex: lincePkHex,
    domain: linceDomain,
  },
  alice: {
    address: alice.address,
    seedHex: alice.seedHex,
    ed25519PkHex: bytesToHex(alice.masterPk),
    x25519PkHex: bytesToHex(alice.x25519Pk),
    mlkem768PkHex: bytesToHex(alice.mlkemEk),
    mailboxTagHex: alice.mailboxTagHex,
    prefixBucketHex: prefixBucketHex(alice.address),
    confusableSampleInput: `Al1ce.0@${celesteDomain}.fsmp`,
    confusableSampleSkeleton: confusableAddressSkeleton(`Al1ce.0@${celesteDomain}.fsmp`),
  },
  bob: {
    address: bob.address,
    seedHex: bob.seedHex,
    ed25519PkHex: bytesToHex(bob.masterPk),
    x25519PkHex: bytesToHex(bob.x25519Pk),
    mlkem768PkHex: bytesToHex(bob.mlkemEk),
    mailboxTagHex: bob.mailboxTagHex,
    prefixBucketHex: prefixBucketHex(bob.address),
  },
};

// 3. DomainRootClaim + DomainCommit + DNS-v2 proof
const relayPkHex = bytesToHex(ed25519.getPublicKey(blake3(utf8('FSMP-VEC-RELAY|1'))));
let openDomainClaim = null;
for (let nonce = 0; ; nonce++) {
  const cand = {
    domain: celesteDomain,
    domainPkHex: celestePkHex,
    mode: 'open',
    defaultPolicyTag: 'model-a',
    originRelayPkHex: relayPkHex,
    epoch: 1,
    createdAtMs: FIXED_NOW_MS,
    powNonce: nonce,
  };
  const h = computeDomainRootHash(cand);
  if (hasLeadingZeroBits(h, 8)) {
    openDomainClaim = { ...cand, sigHex: bytesToHex(ed25519.sign(h, celesteSk)) };
    break;
  }
}
const openDomainClaimHashHex = bytesToHex(computeDomainRootHash(openDomainClaim));
const commitSaltHex = 'aa'.repeat(32);
const openDomainCommitHex = computeDomainCommitHash(commitSaltHex, celesteDomain, celestePkHex);

const orgEscrowPolicy = deriveOrgEscrowPolicyFromSeedHex(acmeRootSeedHex, 3, 5);
let sovereignOrgClaim = null;
for (let nonce = 0; ; nonce++) {
  const cand = {
    domain: acmeDomain,
    domainPkHex: acmePkHex,
    mode: 'org',
    defaultPolicyTag: orgEscrowPolicy.policyTag,
    originRelayPkHex: acmePkHex,
    epoch: 1,
    createdAtMs: FIXED_NOW_MS,
    powNonce: nonce,
  };
  const h = computeDomainRootHash(cand);
  if (hasLeadingZeroBits(h, 8)) {
    sovereignOrgClaim = { ...cand, sigHex: bytesToHex(ed25519.sign(h, acmeRootSk)) };
    break;
  }
}
const dnsOrgFqdn = 'acme.example';
const dnsProofSigHex = signDomainDnsProof(dnsOrgFqdn, acmeRootSeedHex, 'org');
const dnsTxtRecord = `v=fsmp1; domain=${dnsOrgFqdn}; mode=org; pk=${acmePkHex}; sig=${dnsProofSigHex}`;

const domainRootClaim = {
  openCanonical: computeDomainRootCanonical(openDomainClaim),
  openClaim: openDomainClaim,
  openClaimHashHex: openDomainClaimHashHex,
  commitSaltHex,
  openDomainCommitHex,
  orgEscrowPolicy,
  sovereignOrgClaim,
  sovereignOrgClaimHashHex: bytesToHex(computeDomainRootHash(sovereignOrgClaim)),
  dnsAnchoredProof: {
    fqdn: dnsOrgFqdn,
    domainPkHex: acmePkHex,
    mode: 'org',
    sigHex: dnsProofSigHex,
    txtRecord: dnsTxtRecord,
  },
};

// 4. MailboxClaims, Rotations, Redirects, cert2, invite2, and Revocation
const aliceClaimRaw = mineAndSignClaim(alice, 8);
const aliceCdsBindDigestHex = bytesToHex(computeCdsBindDigest(alice.address, bytesToHex(alice.masterPk)));
const aliceCdsBindSigHex = signCdsGenesisBind(celesteSk, alice.address, bytesToHex(alice.masterPk));
const aliceClaim = {
  ...aliceClaimRaw,
  domainPkHex: celestePkHex,
  cdsBindSigHex: aliceCdsBindSigHex,
};
const aliceClaimHashHex = bytesToHex(computeClaimHash(aliceClaim));

const aliceEpoch2ClaimRaw = mineAndSignClaim(aliceNext, 8, 2, 'model-a', {
  prevPkHex: bytesToHex(alice.masterPk),
  prevSk: alice.masterSk,
});
const aliceEpoch2Claim = {
  ...aliceEpoch2ClaimRaw,
  domainPkHex: celestePkHex,
};
const aliceEpoch2ClaimHashHex = bytesToHex(computeClaimHash(aliceEpoch2Claim));

const redirCanon = `FSMP-REDIRECT-v1|${alice.address}|${aliceRedirect.address}|${bytesToHex(alice.masterPk)}|${bytesToHex(aliceRedirect.masterPk)}|${FIXED_NOW_MS}`;
const redirDigest = blake3(utf8(redirCanon));
const addressRedirect = {
  oldAddress: alice.address,
  newAddress: aliceRedirect.address,
  oldPkHex: bytesToHex(alice.masterPk),
  newPkHex: bytesToHex(aliceRedirect.masterPk),
  timestampMs: FIXED_NOW_MS,
  oldSigHex: bytesToHex(ed25519.sign(redirDigest, alice.masterSk)),
  newSigHex: bytesToHex(ed25519.sign(redirDigest, aliceRedirect.masterSk)),
};

const acmeVault = {
  domain: acmeDomain,
  org: acmeDomain,
  relayUrl: 'https://relay1.example.org',
  orgRootSeedHex: acmeRootSeedHex,
  defaultPolicyTag: orgEscrowPolicy.policyTag,
};
const bobExpiresAtMs = FIXED_NOW_MS + 90 * 86_400_000;
const bobCertDigest = blake3(
  utf8(
    `FSMP-ORG-CERT-v2|${bob.address}|${bytesToHex(bob.masterPk)}|${acmePkHex}|${orgEscrowPolicy.policyTag}|3|${bobExpiresAtMs}`,
  ),
);
const bobCertSuffix = `cert2:3:${bobExpiresAtMs}:${bytesToHex(ed25519.sign(bobCertDigest, acmeRootSk))}`;
const bobCertFull = `${acmePkHex}:${bobCertSuffix}`;
const bobClaimRaw = mineAndSignClaim(bob, 8, 1, orgEscrowPolicy.policyTag);
const bobClaim = {
  ...bobClaimRaw,
  domainPkHex: acmePkHex,
  orgCertSigHex: bobCertSuffix,
};

const inviteSk = blake3(utf8('FSMP-VEC-INVITE|carol'));
const invitePkHex = bytesToHex(ed25519.getPublicKey(inviteSk));
const carolExpiresAtMs = FIXED_NOW_MS + 72 * 3_600_000;
const carolGrantDigest = blake3(
  utf8(
    `FSMP-ORG-INVITE-v2|${carol.address}|${invitePkHex}|${acmePkHex}|${orgEscrowPolicy.policyTag}|2|${carolExpiresAtMs}`,
  ),
);
const carolInvite = {
  format: 'fsmp-org-invite-v2',
  domain: acmeDomain,
  org: acmeDomain,
  address: carol.address,
  relayUrl: acmeVault.relayUrl,
  policyTag: orgEscrowPolicy.policyTag,
  maxEpoch: 2,
  expiresAtMs: carolExpiresAtMs,
  orgRootPkHex: acmePkHex,
  invitePkHex,
  inviteSkHex: bytesToHex(inviteSk),
  grantSigHex: bytesToHex(ed25519.sign(carolGrantDigest, acmeRootSk)),
};
const carolRedeemed = redeemCollaboratorInvite(carolInvite, carolSeedHex);
const carolCertSuffix = carolRedeemed.fsmpOrgCert.slice(acmePkHex.length + 1);
const carolClaimRaw = mineAndSignClaim(carol, 8, 1, orgEscrowPolicy.policyTag);
const carolClaim = {
  ...carolClaimRaw,
  domainPkHex: acmePkHex,
  orgCertSigHex: carolCertSuffix,
};

const bobRevokeDigest = blake3(
  utf8(`FSMP-ORG-REVOKE-v1|${bob.address}|${acmePkHex}|2|${bytesToHex(bob.masterPk)}|${FIXED_NOW_MS}`),
);
const bobRevocation = {
  address: bob.address,
  domainPkHex: acmePkHex,
  minValidEpoch: 2,
  revokedEd25519PkHex: bytesToHex(bob.masterPk),
  timestampMs: FIXED_NOW_MS,
  sigHex: bytesToHex(ed25519.sign(bobRevokeDigest, acmeRootSk)),
};

const mailboxClaimsAndRedirects = {
  aliceGenesisClaim: aliceClaim,
  aliceGenesisClaimHashHex: aliceClaimHashHex,
  aliceCdsBindDigestHex,
  aliceEpoch2Claim,
  aliceEpoch2ClaimHashHex,
  addressRedirect,
  bobOrgCert2: bobCertFull,
  bobOrgClaim: bobClaim,
  bobOrgClaimHashHex: bytesToHex(computeClaimHash(bobClaim)),
  carolInviteFile: carolInvite,
  carolInviteCert2: carolRedeemed.fsmpOrgCert,
  carolOrgClaim: carolClaim,
  bobRevocation,
};

// 5. Key Transparency (3-leaf RFC 6962 log) & HRW ranking with /24 Sybil collapse
const ktRelaySk = blake3(utf8('FSMP-VEC-KT-SIGNER|1'));
const ktRelayPkHex = bytesToHex(ed25519.getPublicKey(ktRelaySk));
const ktEntries = [
  {
    entryType: 'domain-root',
    subject: acmeDomain,
    pkHex: acmePkHex,
    claimHashHex: domainRootClaim.sovereignOrgClaimHashHex,
    epoch: 1,
    timestampMs: FIXED_NOW_MS,
  },
  {
    entryType: 'mailbox',
    subject: bob.address,
    pkHex: bytesToHex(bob.masterPk),
    claimHashHex: mailboxClaimsAndRedirects.bobOrgClaimHashHex,
    epoch: 1,
    timestampMs: FIXED_NOW_MS + 1000,
  },
  {
    entryType: 'mailbox',
    subject: carol.address,
    pkHex: bytesToHex(carol.masterPk),
    claimHashHex: bytesToHex(computeClaimHash(carolClaim)),
    epoch: 1,
    timestampMs: FIXED_NOW_MS + 2000,
  },
];
const ktLeaves = ktEntries.map(computeKtLeafHash);
const root1Hex = bytesToHex(computeKtTreeRoot(ktLeaves.slice(0, 1)));
const root3Hex = bytesToHex(computeKtTreeRoot(ktLeaves));
const sth1 = signKtSth(acmeDomain, 1, root1Hex, FIXED_NOW_MS, ktRelaySk, ktRelayPkHex);
const sth3 = signKtSth(acmeDomain, 3, root3Hex, FIXED_NOW_MS + 2000, ktRelaySk, ktRelayPkHex);
const inclusionLeaf1 = buildKtInclusionProof(1, ktLeaves, ktEntries[1]);
const inclusionLeaf2 = buildKtInclusionProof(2, ktLeaves, ktEntries[2]);
const consistency1To3 = buildKtConsistencyProof(1, 3, ktLeaves);

const samplePublicIps = ['8.8.8.8', '8.8.8.42', '1.1.1.1', '9.9.9.9'];
const hrwMirrorCandidates = [
  { url: 'https://r1.example.org', relayId: 'relay-alpha', subnetKey: ipSubnetKey(samplePublicIps[0]) },
  { url: 'https://r2.example.org', relayId: 'relay-beta', subnetKey: ipSubnetKey(samplePublicIps[1]) },
  { url: 'https://r3.example.org', relayId: 'relay-gamma', subnetKey: ipSubnetKey(samplePublicIps[2]) },
  { url: 'https://r4.example.org', relayId: 'relay-delta', subnetKey: ipSubnetKey(samplePublicIps[3]) },
];
const mirrorRanked = hrwRankRelays('FSMP-MIRROR-v1', acmeDomain, hrwMirrorCandidates, 3, false);
const transportRanked = hrwRankRelays(
  'FSMP-TRANSPORT-v1',
  hexToBytes(bob.mailboxTagHex),
  hrwMirrorCandidates,
  3,
  false,
);

const keyTransparencyAndHrw = {
  entries: ktEntries,
  leafHashesHex: ktLeaves.map(bytesToHex),
  parent01Hex: bytesToHex(ktParentHash(ktLeaves[0], ktLeaves[1])),
  sth1,
  sth3,
  inclusionLeaf1,
  inclusionLeaf2,
  consistency1To3,
  subnetSamples: samplePublicIps.map((ip) => ({ ip, subnetKey: ipSubnetKey(ip) })),
  hrwCandidates: hrwMirrorCandidates,
  mirrorRankedIds: mirrorRanked.map((c) => c.relayId),
  transportRankedIds: transportRanked.map((c) => c.relayId),
};

// 6. Wire & Crypto Primitives
const xwingCombinerInput = {
  mlSsHex: 'a1'.repeat(32),
  xSsHex: 'b2'.repeat(32),
  ephemXPkHex: 'c3'.repeat(32),
  recipXPkHex: 'd4'.repeat(32),
};
const xwingCombinedHex = bytesToHex(
  sha3_256(
    concatBytesLocal([
      hexToBytes(xwingCombinerInput.mlSsHex),
      hexToBytes(xwingCombinerInput.xSsHex),
      hexToBytes(xwingCombinerInput.ephemXPkHex),
      hexToBytes(xwingCombinerInput.recipXPkHex),
      utf8('\\.//^\\'),
    ]),
  ),
);
const prekeyHintHex = bytesToHex(
  computePrekeyHint(hexToBytes(xwingCombinerInput.ephemXPkHex), hexToBytes(xwingCombinerInput.recipXPkHex)),
);

const sampleAttachment = {
  filename: 'contract.pdf',
  mimeType: 'application/pdf',
  realSize: 1024,
  kBlobHex: 'e5'.repeat(32),
  plaintextBlake3Hex: 'f6'.repeat(32),
  locators: ['ab'.repeat(32)],
};
const deliveryReceipt = signDeliveryReceipt({
  msgId: 'msg-vec-rcpt-001',
  contentDigestHex: '99'.repeat(32),
  recipientIdentity: bob,
  deliveredAtUtc: FIXED_NOW_ISO,
});

const sampleContent = {
  msgId: 'msg-vec-001',
  threadId: 'thread-vec-001',
  inReplyTo: null,
  sentAtUtc: FIXED_NOW_ISO,
  senderAddress: alice.address,
  senderEd25519PkHex: bytesToHex(alice.masterPk),
  senderX25519PkHex: bytesToHex(alice.x25519Pk),
  recipientAddress: bob.address,
  subject: 'FSMP v0.9 Canonical Vector',
  bodyMarkdown: 'Hello Bob inside deterministic IETF X-Wing.',
  replyPassTokenHex: '77'.repeat(32),
  attachments: [sampleAttachment],
  requestDeliveryReceipt: true,
  deliveryReceipt,
  identityAttestation: null,
  complianceAudited: false,
  complianceNotice: null,
};
const contentDigestHex = bytesToHex(computeContentDigest(sampleContent));

const relayAuthHeaders = buildRelayAuthHeaders(
  alice,
  'relay_pull',
  alice.mailboxTagHex,
  '0',
  FIXED_NOW_MS,
);

const signedModelA = sealDeterministicFrame({
  label: 'signed-model-a',
  senderIdentity: bob,
  recipientClaim: aliceClaim,
  msgId: 'msg-vec-signed-a',
  threadId: 'thread-vec-a',
  subject: 'Signed Model A Vector',
  bodyMarkdown: 'Canonical SignedNonRepudiable FSMP02 body.',
  authMode: 'SignedNonRepudiable',
  requestDeliveryReceipt: true,
  stampPowBits: 8,
});
assert.equal(openAsymmetricFrame(signedModelA.frame, alice).content.subject, 'Signed Model A Vector');

const deniableModelA = sealDeterministicFrame({
  label: 'deniable-model-a',
  senderIdentity: bob,
  recipientClaim: aliceClaim,
  msgId: 'msg-vec-deniable-a',
  threadId: 'thread-vec-d',
  subject: 'Deniable 2-DH Vector',
  bodyMarkdown: 'Canonical DeniableConfidential FSMP02 body.',
  authMode: 'DeniableConfidential',
  stampPowBits: 8,
});
assert.equal(openAsymmetricFrame(deniableModelA.frame, alice).content.subject, 'Deniable 2-DH Vector');

const signedModelB = sealDeterministicFrame({
  label: 'signed-model-b',
  senderIdentity: alice,
  recipientClaim: bobClaim,
  msgId: 'msg-vec-signed-b',
  threadId: 'thread-vec-b',
  subject: 'Escrowed Model B Vector',
  bodyMarkdown: 'Canonical Model B 3-of-5 X-Wing escrow body.',
  authMode: 'SignedNonRepudiable',
  complianceAudited: true,
  complianceNotice: 'Archival policy active',
  stampPowBits: 8,
});
assert.equal(openAsymmetricFrame(signedModelB.frame, bob).content.subject, 'Escrowed Model B Vector');

const prekeyRecord = signPrekeyRecord({
  identity: bob,
  prekeyId: 7,
  kind: 'one-time',
  keypair: aliceNext,
  createdAtMs: FIXED_NOW_MS,
  expiresAtMs: FIXED_NOW_MS + 3_600_000,
});

const argon2Passphrase = 'test-passphrase-16chars';
const argon2SaltHex = '07'.repeat(16);
const argon2NonceHex = '08'.repeat(24);
const argon2Key = deriveCertKeyArgon2id(argon2Passphrase, hexToBytes(argon2SaltHex));
const certPlain = utf8(JSON.stringify({ address: alice.address, seedHex: alice.seedHex }));
const certCt = xchacha20poly1305(
  argon2Key,
  hexToBytes(argon2NonceHex),
  utf8(`FSMP-CERT-v2|personal|${alice.address}`),
).encrypt(certPlain);
const encryptedCertV2 = {
  format: 'fsmp-encrypted-cert-v2',
  certKind: 'personal',
  hint: alice.address,
  kdf: 'argon2id-m19456-t2-p1',
  cipher: 'xchacha20-poly1305',
  saltHex: argon2SaltHex,
  nonceHex: argon2NonceHex,
  ciphertextHex: bytesToHex(certCt),
};
assert.equal(decryptSovereignCert(encryptedCertV2, argon2Passphrase).seedHex, alice.seedHex);

const wireAndCrypto = {
  xwingCombiner: {
    ...xwingCombinerInput,
    combinedHex: xwingCombinedHex,
    prekeyHintHex,
  },
  prekeyRecord,
  contentDigest: {
    content: sampleContent,
    digestHex: contentDigestHex,
  },
  deliveryReceipt,
  relayAuth: {
    action: 'relay_pull',
    mailboxTagHex: alice.mailboxTagHex,
    scope: '0',
    headers: relayAuthHeaders,
  },
  frames: {
    signedModelABase64: bytesToBase64(signedModelA.frame),
    signedModelAStampHex: bytesToHex(computeFrameStampHash(signedModelA.frame)),
    deniableModelABase64: bytesToBase64(deniableModelA.frame),
    deniableModelAStampHex: bytesToHex(computeFrameStampHash(deniableModelA.frame)),
    signedModelBBase64: bytesToBase64(signedModelB.frame),
    signedModelBStampHex: bytesToHex(computeFrameStampHash(signedModelB.frame)),
  },
  argon2id: {
    passphrase: argon2Passphrase,
    saltHex: argon2SaltHex,
    mCostKib: 19456,
    tCost: 2,
    pCost: 1,
    derivedKeyHex: bytesToHex(argon2Key),
  },
  encryptedCertV2,
};

const out = {
  version: '0.9.0',
  generatedAtUtc: FIXED_NOW_ISO,
  fixedTimestampMs: FIXED_NOW_MS,
  reservedSkeletons,
  domainTagAndAddresses,
  domainRootClaim,
  mailboxClaimsAndRedirects,
  keyTransparencyAndHrw,
  wireAndCrypto,
};

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outPath = path.join(repoRoot, 'tests', 'vectors', 'fsmp-v0.9-vectors.json');
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, `${JSON.stringify(out, null, 2)}\n`, 'utf8');
console.log(`Generated deterministic FSMP v0.9.0 test vectors at ${outPath}`);
