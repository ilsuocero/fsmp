import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  base64ToBytes,
  buildRelayAuthHeaders,
  bytesToHex,
  computeClaimHash,
  computeContentDigest,
  computePrekeyHint,
  confusableAddressSkeleton,
  deriveDomainTag4,
  deriveIdentityFromSeed,
  deriveSovereignDomain,
  hexToBytes,
  labelSkeleton,
  mineAndSignClaim,
  normalizeAddress,
  openAsymmetricFrame,
  prefixBucketHex,
  randomBytes,
  recoverSecret,
  reservedSkeletonsBlake3Hex,
  reservedSkeletonsCount,
  sealEnvelopeFrame,
  signCdsGenesisBind,
  signDeliveryReceipt,
  signPrekeyRecord,
  splitSecret,
  verifyClaimAndProof,
  verifyDeliveryReceipt,
  verifyKtConsistencyProof,
  verifyKtInclusionProof,
  verifyKtSth,
  verifyPrekeyRecord,
  verifySenderClaimBinding,
} from '../src/fsmp-core.js';
import {
  decryptSovereignCert,
  deriveCertKeyArgon2id,
  deriveOrgEscrowPolicyFromSeedHex,
  encryptSovereignCert,
  issueCollaboratorInvite,
  issuePreconfiguredMailbox,
  redeemCollaboratorInvite,
} from '../src/cert-crypto.js';

const RELAY_URL = process.env.FSMP_RELAY_URL || 'http://127.0.0.1:7700';
const ALICE_HTTP = process.env.ALICE_HTTP_URL || 'http://127.0.0.1:7780';
const ALICE_ADMIN_TOKEN =
  process.env.FSMP_ADMIN_TOKEN || 'lab-admin-token-alice-0123456789abcdef';
const LAB_ALICE_ADDR = process.env.LAB_ALICE_ADDR || 'alice@celeste-mja2.fsmp';

function aliceHeaders(extra = {}) {
  return {
    Authorization: `Bearer ${ALICE_ADMIN_TOKEN}`,
    ...extra,
  };
}

test('Android Core Unit: v0.9 .fsmp domains, IETF X-Wing PQ, FSMP02 frames, 2-DH Deniable & Argon2id', () => {
  const seed = randomBytes(32);
  const alice = deriveIdentityFromSeed('alice@celeste-aaaa.fsmp', seed);
  const bob = deriveIdentityFromSeed('unit@acme-bbbb.fsmp', randomBytes(32));
  const eve = deriveIdentityFromSeed('alice@celeste-aaaa.fsmp', randomBytes(32));
  const aliceClaim = mineAndSignClaim(alice, 10);
  const bobClaim = mineAndSignClaim(bob, 10);

  // Domain tag4 + reserved brand skeleton blocklist parity
  assert.ok(reservedSkeletonsCount() >= 1000);
  assert.equal(reservedSkeletonsBlake3Hex().length, 64);
  const domTag = deriveDomainTag4(new Uint8Array(32).fill(0x44));
  assert.match(domTag, /^[a-z2-7]{4}$/);
  assert.throws(() => deriveSovereignDomain('gmail', new Uint8Array(32).fill(0x44)));
  assert.throws(() => deriveSovereignDomain('un1cred1t', new Uint8Array(32).fill(0x44)));
  assert.throws(() => normalizeAddress('p:alice'));
  assert.throws(() => normalizeAddress('bad@gmail-aaaa.fsmp'));
  assert.equal(normalizeAddress('Info@UniCredit.IT.fsmp'), 'info@unicredit.it.fsmp');

  const receipt = signDeliveryReceipt({
    msgId: 'msg-rcpt-unit',
    contentDigestHex: 'aa'.repeat(32),
    recipientIdentity: bob,
    deliveredAtUtc: '2026-12-17T10:00:00Z',
  });
  assert.equal(verifyDeliveryReceipt(receipt), true);

  const { frame } = sealEnvelopeFrame({
    senderIdentity: alice,
    recipientClaim: bobClaim,
    subject: 'Unit PQ Test',
    bodyMarkdown: 'Hello ML-KEM-768 + X25519!',
    authMode: 'DeniableConfidential',
    requestDeliveryReceipt: true,
    deliveryReceipt: receipt,
    stampPowBits: 10,
  });
  assert.equal(frame.length, 4096);
  const opened = openAsymmetricFrame(frame, bob);
  assert.equal(opened.content.subject, 'Unit PQ Test');
  assert.equal(verifySenderClaimBinding(opened.content, aliceClaim), true);

  // Adversarial spoofing test: Eve claims p:unit.alice using Eve's static key -> fails NameClaim binding
  const { frame: spoofFrame1 } = sealEnvelopeFrame({
    senderIdentity: eve,
    recipientClaim: bobClaim,
    subject: 'Spoofed Own Key',
    bodyMarkdown: 'Forged',
    authMode: 'DeniableConfidential',
    stampPowBits: 0,
  });
  const openedSpoof1 = openAsymmetricFrame(spoofFrame1, bob);
  assert.throws(() => verifySenderClaimBinding(openedSpoof1.content, aliceClaim));

  // Adversarial spoofing test: Eve injects Alice's public X25519 key in content -> fails 2-DH MAC verification
  const { frame: spoofFrame2 } = sealEnvelopeFrame({
    senderIdentity: eve,
    recipientClaim: bobClaim,
    subject: 'Spoofed Substituted Key',
    bodyMarkdown: 'Forged',
    authMode: 'DeniableConfidential',
    stampPowBits: 0,
    overrideContentKeys: {
      ed25519PkHex: bytesToHex(alice.masterPk),
      x25519PkHex: bytesToHex(alice.x25519Pk),
    },
  });
  assert.throws(() => openAsymmetricFrame(spoofFrame2, bob));

  // Cross-language Argon2id test vector + v2 cert encryption roundtrip
  const vec = deriveCertKeyArgon2id('test-passphrase-16chars', new Uint8Array(16).fill(7));
  assert.ok(bytesToHex(vec).startsWith('eaa4cd980195a006'));
  const certEnv = encryptSovereignCert('personal', 'alice@celeste-aaaa.fsmp', 'test-passphrase-16chars', {
    address: 'alice@celeste-aaaa.fsmp',
    seedHex: bytesToHex(seed),
  });
  assert.equal(certEnv.format, 'fsmp-encrypted-cert-v2');
  const certDec = decryptSovereignCert(certEnv, 'test-passphrase-16chars');
  assert.equal(certDec.address, 'alice@celeste-aaaa.fsmp');

  const shares = splitSecret(seed, 3, 5);
  const rec = recoverSecret([shares[0], shares[2], shares[4]]);
  assert.equal(Buffer.compare(seed, rec), 0);

  // Milestone 4: PQXDH prekey hint + forward secrecy, org Model B escrow, and cert2/invite2
  const otkId = deriveIdentityFromSeed('unit@acme-bbbb.fsmp', randomBytes(32));
  const otkRec = {
    ...signPrekeyRecord({
      identity: bob,
      prekeyId: 7,
      kind: 'one-time',
      keypair: otkId,
      expiresAtMs: Date.now() + 3_600_000,
    }),
    prekeyId: 7,
  };
  verifyPrekeyRecord(otkRec, bob.mailboxTagHex, bytesToHex(bob.masterPk));
  const { frame: pqFrame } = sealEnvelopeFrame({
    senderIdentity: alice,
    recipientClaim: bobClaim,
    subject: 'PQXDH Forward Secret',
    bodyMarkdown: 'Encrypted under one-time prekey',
    authMode: 'DeniableConfidential',
    recipientPrekey: otkRec,
    stampPowBits: 0,
  });
  const otkCand = { ...otkId, prekeyId: 7 };
  const openedPq = openAsymmetricFrame(pqFrame, bob, [otkCand]);
  assert.equal(openedPq.matchedPrekeyId, 7);
  assert.equal(openedPq.content.subject, 'PQXDH Forward Secret');
  // Destroying OTK makes decryption impossible even with Bob's static identity key
  assert.throws(() => openAsymmetricFrame(pqFrame, bob, []));

  const orgRootSeedHex = '33'.repeat(32);
  const escPol = deriveOrgEscrowPolicyFromSeedHex(orgRootSeedHex, 3, 5);
  assert.ok(escPol.policyTag.startsWith('model-b:3-of-5:'));
  const vault = { domain: 'unitcorp.example', org: 'unitcorp.example', relayUrl: 'https://fsmp.invalid', orgRootSeedHex, defaultPolicyTag: escPol.policyTag };
  const inv2 = issueCollaboratorInvite(vault, 'carol', { maxEpoch: 2 });
  assert.equal(inv2.format, 'fsmp-org-invite-v2');
  assert.equal(inv2.address, 'carol@unitcorp.example.fsmp');
  const red2 = redeemCollaboratorInvite(inv2);
  assert.ok(red2.fsmpOrgCert.includes(':invite2:'));
  const pre2 = issuePreconfiguredMailbox(vault, 'dave', { claimEpoch: 2, policyMode: 'model-b' });
  assert.ok(pre2.fsmpOrgCert.includes(':cert2:2:'));
  assert.equal(pre2.bridgeEmail, 'dave@unitcorp.example.fsmp');

  // Audit v0.8.1 Phase 3: M-01 Model B AAD tamper, M-05 Shamir validation, H-04 homoglyphs, C-01 tag mismatch
  const escrowFrame = sealEnvelopeFrame({
    senderIdentity: alice,
    recipientClaim: {
      ...bobClaim,
      policyTag: escPol.policyTag,
    },
    subject: 'Model B Escrowed',
    bodyMarkdown: 'Audited body',
    stampPowBits: 0,
  }).frame;
  const tamperedEscrow = new Uint8Array(escrowFrame);
  tamperedEscrow[2905] ^= 0xff;
  assert.throws(() => openAsymmetricFrame(tamperedEscrow, bob));

  assert.throws(() => splitSecret(randomBytes(32), 1, 3));
  const validShares = splitSecret(randomBytes(32), 2, 3);
  assert.throws(() => recoverSecret([validShares[0], validShares[0]]));
  assert.throws(() => recoverSecret([validShares[0], { ...validShares[1], index: 0 }]));

  assert.equal(labelSkeleton('al1ce0'), labelSkeleton('allceo'));
  assert.equal(labelSkeleton('arnanda'), labelSkeleton('amanda'));
  assert.throws(() => normalizeAddress('bad@a..b.fsmp'));
  assert.throws(() => verifyClaimAndProof({ ...aliceClaim, mailboxTagHex: 'aa'.repeat(32) }, '00'.repeat(32), { siblings: [], rootHex: '00'.repeat(32) }, 0));
});

test('Cross-language v0.9.0 test vectors parity (tests/vectors/fsmp-v0.9-vectors.json)', () => {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const vec = JSON.parse(
    fs.readFileSync(path.resolve(here, '../../../tests/vectors/fsmp-v0.9-vectors.json'), 'utf8'),
  );
  const dt = vec.domainTagAndAddresses;
  const alice = deriveIdentityFromSeed(dt.alice.address, hexToBytes(dt.alice.seedHex));
  const bob = deriveIdentityFromSeed(dt.bob.address, hexToBytes(dt.bob.seedHex));

  assert.equal(reservedSkeletonsCount(), vec.reservedSkeletons.count);
  assert.equal(reservedSkeletonsBlake3Hex(), vec.reservedSkeletons.blake3Hex);
  assert.equal(deriveDomainTag4(hexToBytes(dt.celeste.domainPkHex)), dt.celeste.tag4);
  assert.equal(deriveSovereignDomain('celeste', hexToBytes(dt.celeste.domainPkHex)), dt.celeste.domain);
  assert.equal(alice.mailboxTagHex, dt.alice.mailboxTagHex);
  assert.equal(bytesToHex(alice.mlkemEk), dt.alice.mlkem768PkHex);
  assert.equal(bob.mailboxTagHex, dt.bob.mailboxTagHex);
  assert.equal(prefixBucketHex(alice.address), dt.alice.prefixBucketHex);
  assert.equal(confusableAddressSkeleton(dt.alice.confusableSampleInput), dt.alice.confusableSampleSkeleton);

  const mc = vec.mailboxClaimsAndRedirects;
  assert.equal(bytesToHex(computeClaimHash(mc.aliceGenesisClaim)), mc.aliceGenesisClaimHashHex);
  assert.equal(bytesToHex(computeClaimHash(mc.aliceEpoch2Claim)), mc.aliceEpoch2ClaimHashHex);
  assert.equal(bytesToHex(computeClaimHash(mc.bobOrgClaim)), mc.bobOrgClaimHashHex);

  const kt = vec.keyTransparencyAndHrw;
  verifyKtSth(kt.sth1);
  verifyKtSth(kt.sth3);
  verifyKtInclusionProof(kt.inclusionLeaf1, kt.sth3);
  verifyKtInclusionProof(kt.inclusionLeaf2, kt.sth3);
  verifyKtConsistencyProof(1, 3, kt.sth1.rootHex, kt.sth3.rootHex, kt.consistency1To3);

  const wc = vec.wireAndCrypto;
  verifyPrekeyRecord(wc.prekeyRecord, dt.bob.mailboxTagHex, dt.bob.ed25519PkHex, vec.fixedTimestampMs);
  assert.equal(
    bytesToHex(computePrekeyHint(hexToBytes(wc.xwingCombiner.ephemXPkHex), hexToBytes(wc.xwingCombiner.recipXPkHex))),
    wc.xwingCombiner.prekeyHintHex,
  );
  verifyDeliveryReceipt(wc.deliveryReceipt);
  assert.equal(bytesToHex(computeContentDigest(wc.contentDigest.content)), wc.contentDigest.digestHex);

  const openedSa = openAsymmetricFrame(base64ToBytes(wc.frames.signedModelABase64), alice);
  assert.equal(openedSa.authVerified, true);
  verifySenderClaimBinding(openedSa.content, mc.bobOrgClaim);

  const openedDa = openAsymmetricFrame(base64ToBytes(wc.frames.deniableModelABase64), alice);
  assert.equal(openedDa.authVerified, true);
  verifySenderClaimBinding(openedDa.content, mc.bobOrgClaim);

  const openedSb = openAsymmetricFrame(base64ToBytes(wc.frames.signedModelBBase64), bob);
  assert.equal(openedSb.authVerified, true);
  verifySenderClaimBinding(openedSb.content, mc.aliceGenesisClaim);

  const a2 = wc.argon2id;
  assert.equal(
    bytesToHex(deriveCertKeyArgon2id(a2.passphrase, hexToBytes(a2.saltHex), a2.mCostKib, a2.tCost, a2.pCost)),
    a2.derivedKeyHex,
  );
  const decCert = decryptSovereignCert(wc.encryptedCertV2, a2.passphrase);
  assert.equal(decCert.seedHex, dt.alice.seedHex);
});

test(
  'LIVE Interop: Android JS Core <-> Relay <-> Rust alice-pc',
  { skip: process.env.FSMP_LIVE_INTEROP !== '1' },
  async () => {
  const labDom = LAB_ALICE_ADDR.split('@')[1].replace(/\.fsmp$/, '');
  const mobileAddr = `android.test.${Math.floor(Math.random() * 100000)}@${labDom}.fsmp`;
  const mobile = deriveIdentityFromSeed(mobileAddr, randomBytes(32));
  const claim = mineAndSignClaim(mobile, 14);

  const claimRes = await fetch(`${RELAY_URL}/api/v1/cds/claim`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(claim),
  });
  assert.equal(claimRes.status, 200);
  const claimBody = await claimRes.json();
  verifyClaimAndProof(claimBody.claim || claim, claimBody.claimHashHex, claimBody.proof, 14);
  if (claimBody.sth) verifyKtSth(claimBody.sth);
  if (claimBody.sth && claimBody.ktProof) verifyKtInclusionProof(claimBody.ktProof, claimBody.sth);

  // 1. Resolve Rust alice-pc via 16-bit k-anonymous domain bucket
  const prefix = prefixBucketHex(LAB_ALICE_ADDR);
  const bucketRes = await fetch(`${RELAY_URL}/api/v1/cds/domain/${encodeURIComponent(labDom)}/bucket/${prefix}`);
  assert.equal(bucketRes.status, 200);
  const bucket = await bucketRes.json();
  const aliceEntry = bucket.entries.find((e) => e.claim.address === LAB_ALICE_ADDR);
  assert.ok(aliceEntry, `${LAB_ALICE_ADDR} must be registered on ${RELAY_URL}`);
  verifyClaimAndProof(aliceEntry.claim, aliceEntry.claimHashHex, aliceEntry.proof, 14);

  // 2. Seal & send 4096B Post-Quantum FSMP02 X-Wing message from Android JS -> Rust alice-pc
  const secretMarker = `ANDROID_TO_RUST_PQ_${Date.now()}`;
  const { frame } = sealEnvelopeFrame({
    senderIdentity: mobile,
    recipientClaim: aliceEntry.claim,
    subject: 'Cross-Language PQ Interop',
    bodyMarkdown: secretMarker,
    authMode: 'SignedNonRepudiable',
    stampPowBits: 12,
  });
  assert.equal(frame.length, 4096);
  const postRes = await fetch(`${RELAY_URL}/api/v1/relay/frame`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: frame,
  });
  assert.ok(
    postRes.status === 200 || postRes.status === 202,
    `Expected 200 (live-cut-through) or 202 (parked), got ${postRes.status}`,
  );

  // 3. Verify Rust alice-pc decrypted & authenticated Android JS's X-Wing message
  let rustFound = null;
  for (let i = 0; i < 20; i++) {
    const msgs = await (
      await fetch(`${ALICE_HTTP}/api/messages`, { headers: aliceHeaders() })
    ).json();
    rustFound = msgs.find((m) => m.body_markdown === secretMarker);
    if (rustFound) break;
    await new Promise((r) => setTimeout(r, 800));
  }
  assert.ok(rustFound, 'Rust alice-pc should decrypt message sent by Android JS core');
  assert.equal(rustFound.from, mobileAddr);
  assert.equal(rustFound.auth_mode, 'SignedNonRepudiable');

  // 4. Send reply from Rust alice-pc -> Android JS mobile identity via http://fsmp.lan
  const replyMarker = `RUST_TO_ANDROID_PQ_${Date.now()}`;
  const sendRes = await fetch(`${ALICE_HTTP}/api/send`, {
    method: 'POST',
    headers: aliceHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({
      to: mobileAddr,
      subject: 'Reply from Rust',
      body: replyMarker,
      authMode: 'deniable',
    }),
  });
  assert.equal(sendRes.status, 200);

  // 5. Verify unauthenticated pull is rejected (401), then signed pull + Delete-on-ACK
  const unauthRes = await fetch(`${RELAY_URL}/api/v1/relay/pull/${mobile.mailboxTagHex}`);
  assert.equal(unauthRes.status, 401);

  let openedReply = null;
  let pulledSeqs = [];
  for (let i = 0; i < 15; i++) {
    const pullHdrs = buildRelayAuthHeaders(mobile, 'relay_pull', mobile.mailboxTagHex, '0');
    const pullRes = await fetch(`${RELAY_URL}/api/v1/relay/pull/${mobile.mailboxTagHex}?after=0`, {
      headers: pullHdrs,
    });
    assert.equal(pullRes.status, 200);
    const pull = await pullRes.json();
    if (pull.frames.length > 0) {
      pulledSeqs = pull.frames.map((f) => f.seq).filter((n) => Number.isInteger(n) && n > 0);
      const raw = Uint8Array.from(Buffer.from(pull.frames[0].dataBase64, 'base64'));
      openedReply = openAsymmetricFrame(raw, mobile);
      verifySenderClaimBinding(openedReply.content, aliceEntry.claim);
      break;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  assert.ok(openedReply, 'Android JS core should receive Rust reply frame');
  assert.equal(openedReply.content.bodyMarkdown, replyMarker);
  assert.equal(openedReply.content.senderAddress, LAB_ALICE_ADDR);
  assert.equal(openedReply.authMode, 'DeniableConfidential');

  // 6. Send signed Delete-on-ACK and confirm relay deleted parked frame
  if (pulledSeqs.length > 0) {
    const sorted = [...new Set(pulledSeqs)].sort((a, b) => a - b);
    const ackRes = await fetch(`${RELAY_URL}/api/v1/relay/ack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...buildRelayAuthHeaders(mobile, 'relay_ack', mobile.mailboxTagHex, `${sorted.join(',')}|`),
      },
      body: JSON.stringify({ mailboxTagHex: mobile.mailboxTagHex, seqs: sorted, liveTokens: [] }),
    });
    assert.equal(ackRes.status, 200);
    const pullAfterAck = await (
      await fetch(`${RELAY_URL}/api/v1/relay/pull/${mobile.mailboxTagHex}?after=0`, {
        headers: buildRelayAuthHeaders(mobile, 'relay_pull', mobile.mailboxTagHex, '0'),
      })
    ).json();
    assert.equal(pullAfterAck.frames.length, 0);
  }
});
