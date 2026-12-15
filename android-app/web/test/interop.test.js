import assert from 'node:assert/strict';
import test from 'node:test';
import {
  deriveIdentityFromSeed,
  hexToBytes,
  mineAndSignClaim,
  openEnvelope,
  packFixedFrame,
  prefixBucketHex,
  randomBytes,
  recoverSecret,
  sealEnvelope,
  splitSecret,
  unpackFixedFrame,
  verifyClaimAndProof,
} from '../src/fsmp-core.js';

const RELAY_URL = process.env.FSMP_RELAY_URL || 'http://fsmp.lan';
const ALICE_HTTP = process.env.ALICE_HTTP_URL || 'http://127.0.0.1:7780';

test('Android Core Unit: X-Wing PQ, 4096B FSMP01 frames & Shamir 3-of-5', () => {
  const seed = randomBytes(32);
  const alice = deriveIdentityFromSeed('p:unit.alice', seed);
  const bob = deriveIdentityFromSeed('o:unit@acme', randomBytes(32));
  const bobClaim = mineAndSignClaim(bob, 10);

  const { compact } = sealEnvelope({
    senderIdentity: alice,
    recipientClaim: bobClaim,
    subject: 'Unit PQ Test',
    bodyMarkdown: 'Hello ML-KEM-768 + X25519!',
    authMode: 'SignedPecGrade',
  });
  const frame = packFixedFrame({
    kind: 0x01,
    mailboxTag: bob.mailboxTag,
    payload: compact,
    stampPowBits: 10,
  });
  assert.equal(frame.length, 4096);
  const { payload } = unpackFixedFrame(frame);
  const opened = openEnvelope(payload, bob);
  assert.equal(opened.content.subject, 'Unit PQ Test');

  const shares = splitSecret(seed, 3, 5);
  const rec = recoverSecret([shares[0], shares[2], shares[4]]);
  assert.equal(Buffer.compare(seed, rec), 0);
});

test('LIVE Interop: Android JS Core <-> Raspberry Pi (http://fsmp.lan) <-> Rust alice-pc', async () => {
  const mobileAddr = `p:android.test.${Math.floor(Math.random() * 100000)}`;
  const mobile = deriveIdentityFromSeed(mobileAddr, randomBytes(32));
  const claim = mineAndSignClaim(mobile, 14);

  const claimRes = await fetch(`${RELAY_URL}/api/v1/ledger/claim`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(claim),
  });
  assert.equal(claimRes.status, 200);
  const claimBody = await claimRes.json();
  verifyClaimAndProof(claim, claimBody.claimHashHex, claimBody.proof, 14);

  // 1. Resolve Rust alice-pc (p:alice) via 16-bit k-anonymous bucket on http://fsmp.lan
  const prefix = prefixBucketHex('p:alice');
  const bucketRes = await fetch(`${RELAY_URL}/api/v1/ledger/bucket/${prefix}`);
  assert.equal(bucketRes.status, 200);
  const bucket = await bucketRes.json();
  const aliceEntry = bucket.entries.find((e) => e.claim.address === 'p:alice');
  assert.ok(aliceEntry, 'p:alice must be registered on http://fsmp.lan');
  verifyClaimAndProof(aliceEntry.claim, aliceEntry.claimHashHex, aliceEntry.proof, 14);

  // 2. Seal & send 4096B Post-Quantum X-Wing message from Android JS -> Rust alice-pc
  const secretMarker = `ANDROID_TO_RUST_PQ_${Date.now()}`;
  const { compact } = sealEnvelope({
    senderIdentity: mobile,
    recipientClaim: aliceEntry.claim,
    subject: 'Cross-Language PQ Interop',
    bodyMarkdown: secretMarker,
    authMode: 'SignedPecGrade',
  });
  const frame = packFixedFrame({
    kind: 0x01,
    mailboxTag: hexToBytes(aliceEntry.claim.mailboxTagHex),
    payload: compact,
    stampPowBits: 12,
  });
  assert.equal(frame.length, 4096);
  const postRes = await fetch(`${RELAY_URL}/api/v1/relay/frame`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/octet-stream' },
    body: frame,
  });
  assert.equal(postRes.status, 202);

  // 3. Verify Rust alice-pc decrypted & authenticated Android JS's X-Wing message
  let rustFound = null;
  for (let i = 0; i < 20; i++) {
    const msgs = await (await fetch(`${ALICE_HTTP}/api/messages`)).json();
    rustFound = msgs.find((m) => m.body_markdown === secretMarker);
    if (rustFound) break;
    await new Promise((r) => setTimeout(r, 800));
  }
  assert.ok(rustFound, 'Rust alice-pc should decrypt message sent by Android JS core');
  assert.equal(rustFound.from, mobileAddr);
  assert.equal(rustFound.auth_mode, 'SignedPecGrade');

  // 4. Send reply from Rust alice-pc -> Android JS mobile identity via http://fsmp.lan
  const replyMarker = `RUST_TO_ANDROID_PQ_${Date.now()}`;
  const sendRes = await fetch(`${ALICE_HTTP}/api/send`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      to: mobileAddr,
      subject: 'Reply from Rust',
      body: replyMarker,
      authMode: 'deniable',
    }),
  });
  assert.equal(sendRes.status, 200);

  // 5. Pull 4096B frame from http://fsmp.lan and decrypt in Android JS core
  let openedReply = null;
  for (let i = 0; i < 15; i++) {
    const pull = await (
      await fetch(`${RELAY_URL}/api/v1/relay/pull/${mobile.mailboxTagHex}`)
    ).json();
    if (pull.frames.length > 0) {
      const raw = Uint8Array.from(Buffer.from(pull.frames[0].dataBase64, 'base64'));
      const { payload } = unpackFixedFrame(raw);
      openedReply = openEnvelope(payload, mobile);
      break;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
  assert.ok(openedReply, 'Android JS core should receive Rust reply frame');
  assert.equal(openedReply.content.bodyMarkdown, replyMarker);
  assert.equal(openedReply.content.senderAddress, 'p:alice');
  assert.equal(openedReply.authMode, 'DeniableConfidential');
});
