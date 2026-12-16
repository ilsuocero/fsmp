import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519';
import {
  BLOB_CHUNK_SIZE,
  FRAME_MAGIC,
  FRAME_SIZE,
  blake3,
  bytesToHex,
  computeBlobStampHash,
  computeClaimHash,
  computeFrameStampHash,
  computeInviteBindCanonical,
  computeOrgCertCanonical,
  computeOrgInviteCanonical,
  computeOrgRootHash,
  hasLeadingZeroBits,
  utf8,
  verifyMerkleProof,
} from '../src/crypto.js';
import { createFsmpRelayServer } from '../src/server.js';

function mineOrgClaim(org, powBits, defaultPolicyTag = 'model-a') {
  const priv = ed25519.utils.randomPrivateKey();
  const orgRootPkHex = bytesToHex(ed25519.getPublicKey(priv));
  const base = {
    org,
    orgRootPkHex,
    defaultPolicyTag,
    epoch: 1,
    powNonce: 0,
  };
  for (let nonce = 0; ; nonce++) {
    const candidate = { ...base, powNonce: nonce };
    const hash = computeOrgRootHash(candidate);
    if (hasLeadingZeroBits(hash, powBits)) {
      const sig = ed25519.sign(hash, priv);
      return {
        priv,
        orgRootPkHex,
        orgClaim: { ...candidate, sigHex: bytesToHex(sig) },
      };
    }
  }
}

function mineClaim(address, powBits, orgSigner = null) {
  const priv = ed25519.utils.randomPrivateKey();
  const edPk = ed25519.getPublicKey(priv);
  const ed25519PkHex = bytesToHex(edPk);
  const xPk = crypto.randomBytes(32);
  const mlPk = crypto.randomBytes(1184);
  const mailboxTag = blake3(utf8(`box:${address}`));

  const base = {
    address,
    ed25519PkHex,
    x25519PkHex: bytesToHex(xPk),
    mlkem768PkHex: bytesToHex(mlPk),
    mailboxTagHex: bytesToHex(mailboxTag),
    policyTag: 'model-a',
    epoch: 1,
    powNonce: 0,
  };

  for (let nonce = 0; ; nonce++) {
    const candidate = { ...base, powNonce: nonce };
    const hash = computeClaimHash(candidate);
    if (hasLeadingZeroBits(hash, powBits)) {
      const sig = ed25519.sign(hash, priv);
      const claim = { ...candidate, sigHex: bytesToHex(sig) };
      if (orgSigner) {
        const certDigest = blake3(
          utf8(
            computeOrgCertCanonical(
              address,
              ed25519PkHex,
              orgSigner.orgRootPkHex,
              claim.policyTag,
            ),
          ),
        );
        claim.orgRootPkHex = orgSigner.orgRootPkHex;
        claim.orgCertSigHex = bytesToHex(ed25519.sign(certDigest, orgSigner.priv));
      }
      return {
        priv,
        mailboxTag,
        claim,
      };
    }
  }
}

function buildFrame({ kind, mailboxTag, blindPass, payloadText, stampBits }) {
  const frame = new Uint8Array(FRAME_SIZE);
  frame.set(FRAME_MAGIC, 0);
  frame[6] = kind;
  frame.set(mailboxTag, 7);
  const view = new DataView(frame.buffer);
  view.setUint16(39, Math.floor(Date.now() / 86_400_000) + 14, false);
  if (blindPass) {
    frame.set(blindPass, 49);
  }
  const secretBytes = utf8(payloadText);
  // Fill payload with random noise + embedded test ciphertext bytes
  frame.set(crypto.randomBytes(FRAME_SIZE - 81), 81);
  view.setUint16(81, secretBytes.length, false);
  frame.set(secretBytes, 83);

  if (stampBits > 0) {
    for (let nonce = 0n; ; nonce++) {
      view.setBigUint64(41, nonce, false);
      const stamp = computeFrameStampHash(frame);
      if (hasLeadingZeroBits(stamp, stampBits)) break;
    }
  }
  return frame;
}

test('FSMP Relay: PoW claim, Merkle proof, 16-bit bucket, 4096B frames, blind pass, 256KiB blob & ZK', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-relay-test-'));
  const { server } = createFsmpRelayServer({
    dataDir: tmpDir,
    claimPowBits: 10,
    stampPowBits: 10,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addrInfo = server.address();
  const baseUrl = `http://127.0.0.1:${addrInfo.port}`;

  try {
    // 1. Register acme org root authority & claim personal + authorized organizational identities
    const acmeOrg = mineOrgClaim('acme', 12);
    const orgRes = await fetch(`${baseUrl}/api/v1/ledger/org-claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(acmeOrg.orgClaim),
    });
    assert.equal(orgRes.status, 200);

    const unauthorized = mineClaim('o:hacker@acme', 10);
    const unauthRes = await fetch(`${baseUrl}/api/v1/ledger/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(unauthorized.claim),
    });
    assert.equal(unauthRes.status, 403);

    const alice = mineClaim('p:alice', 10);
    const bob = mineClaim('o:bob@acme', 10, acmeOrg);

    // 1b. Verify /org portal + two-actor .fsmp-invite voucher & expired invite 403
    const portalRes = await fetch(`${baseUrl}/org`);
    assert.equal(portalRes.status, 200);
    assert.ok((await portalRes.text()).includes('FSMP Zero-Knowledge Organization Portal'));
    const portalJs = await fetch(`${baseUrl}/org/portal.js`);
    assert.equal(portalJs.status, 200);

    const invPriv = ed25519.utils.randomPrivateKey();
    const invPkHex = bytesToHex(ed25519.getPublicKey(invPriv));
    const laura = mineClaim('o:laura@acme', 10);
    const validExp = Date.now() + 3_600_000;
    const grantDigest = blake3(
      utf8(computeOrgInviteCanonical('o:laura@acme', invPkHex, acmeOrg.orgRootPkHex, 'model-a', validExp)),
    );
    const grantSigHex = bytesToHex(ed25519.sign(grantDigest, acmeOrg.priv));
    const bindDigest = blake3(
      utf8(computeInviteBindCanonical('o:laura@acme', laura.claim.ed25519PkHex, invPkHex)),
    );
    const bindSigHex = bytesToHex(ed25519.sign(bindDigest, invPriv));
    laura.claim.orgRootPkHex = acmeOrg.orgRootPkHex;
    laura.claim.orgCertSigHex = `invite1:${invPkHex}:${validExp}:${grantSigHex}:${bindSigHex}`;
    const resLaura = await fetch(`${baseUrl}/api/v1/ledger/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(laura.claim),
    });
    assert.equal(resLaura.status, 200);

    const expiredExp = Date.now() - 10_000;
    const oldGuy = mineClaim('o:expired@acme', 10);
    const expGrant = bytesToHex(
      ed25519.sign(
        blake3(utf8(computeOrgInviteCanonical('o:expired@acme', invPkHex, acmeOrg.orgRootPkHex, 'model-a', expiredExp))),
        acmeOrg.priv,
      ),
    );
    const expBind = bytesToHex(
      ed25519.sign(blake3(utf8(computeInviteBindCanonical('o:expired@acme', oldGuy.claim.ed25519PkHex, invPkHex))), invPriv),
    );
    oldGuy.claim.orgRootPkHex = acmeOrg.orgRootPkHex;
    oldGuy.claim.orgCertSigHex = `invite1:${invPkHex}:${expiredExp}:${expGrant}:${expBind}`;
    const resExpired = await fetch(`${baseUrl}/api/v1/ledger/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(oldGuy.claim),
    });
    assert.equal(resExpired.status, 403);

    const resA = await fetch(`${baseUrl}/api/v1/ledger/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(alice.claim),
    });
    assert.equal(resA.status, 200);
    const bodyA = await resA.json();
    assert.equal(verifyMerkleProof('p:alice', bodyA.claimHashHex, bodyA.proof), true);

    const resB = await fetch(`${baseUrl}/api/v1/ledger/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(bob.claim),
    });
    assert.equal(resB.status, 200);

    // 2. 16-bit k-anonymous prefix bucket lookup for Bob
    const bobPrefix4 = bytesToHex(blake3(utf8('o:bob@acme'))).slice(0, 4);
    const bucketRes = await fetch(`${baseUrl}/api/v1/ledger/bucket/${bobPrefix4}`);
    assert.equal(bucketRes.status, 200);
    const bucket = await bucketRes.json();
    const bobEntry = bucket.entries.find((e) => e.claim.address === 'o:bob@acme');
    assert.ok(bobEntry);
    assert.equal(verifyMerkleProof('o:bob@acme', bobEntry.claimHashHex, bobEntry.proof), true);

    // 3. Reject non-4096-byte frame
    const badSizeRes = await fetch(`${baseUrl}/api/v1/relay/frame`, {
      method: 'POST',
      body: new Uint8Array(123),
    });
    assert.equal(badSizeRes.status, 400);

    // 4. Reject 4096-byte frame without PoW or Blind Pass
    const badPowFrame = buildFrame({
      kind: 0x01,
      mailboxTag: bob.mailboxTag,
      payloadText: 'ciphertext-only',
      stampBits: 0,
    });
    const badPowRes = await fetch(`${baseUrl}/api/v1/relay/frame`, {
      method: 'POST',
      body: badPowFrame,
    });
    assert.equal(badPowRes.status, 402);

    // 5. Accept 4096-byte frame with valid Micro-PoW
    const goodFrame = buildFrame({
      kind: 0x01,
      mailboxTag: bob.mailboxTag,
      payloadText: 'opaque-sealed-payload',
      stampBits: 10,
    });
    const goodRes = await fetch(`${baseUrl}/api/v1/relay/frame`, {
      method: 'POST',
      body: goodFrame,
    });
    assert.equal(goodRes.status, 202);

    // 6. Cover traffic 0xFF passes PoW but is not queued in mailbox
    const coverFrame = buildFrame({
      kind: 0xff,
      mailboxTag: bob.mailboxTag,
      payloadText: 'dummy-cover',
      stampBits: 10,
    });
    const coverRes = await fetch(`${baseUrl}/api/v1/relay/frame`, {
      method: 'POST',
      body: coverFrame,
    });
    assert.equal(coverRes.status, 202);
    const coverJson = await coverRes.json();
    assert.equal(coverJson.coverTraffic, true);

    // 7. Single-use Blind Contact Pass bypasses PoW once, then fails on replay
    const passToken = crypto.randomBytes(32);
    const passCommitHex = bytesToHex(blake3(passToken));
    const regPass = await fetch(`${baseUrl}/api/v1/passes/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mailboxTagHex: bytesToHex(bob.mailboxTag),
        commitmentsHex: [passCommitHex],
      }),
    });
    assert.equal(regPass.status, 200);

    const passFrame = buildFrame({
      kind: 0x01,
      mailboxTag: bob.mailboxTag,
      blindPass: passToken,
      payloadText: 'instant-pass-delivery',
      stampBits: 0,
    });
    const passOk = await fetch(`${baseUrl}/api/v1/relay/frame`, {
      method: 'POST',
      body: passFrame,
    });
    assert.equal(passOk.status, 202);

    const passReplay = await fetch(`${baseUrl}/api/v1/relay/frame`, {
      method: 'POST',
      body: passFrame,
    });
    assert.equal(passReplay.status, 402);

    // 8. Pull mailbox confirms exactly 2 real frames queued (cover traffic discarded)
    const pullRes = await fetch(`${baseUrl}/api/v1/relay/pull/${bytesToHex(bob.mailboxTag)}`);
    const pullJson = await pullRes.json();
    assert.equal(pullJson.frames.length, 2);

    // 9. Uniform 256 KiB blob upload & retrieval
    const blob = crypto.randomBytes(BLOB_CHUNK_SIZE);
    const locator = blake3(blob);
    let blobNonce = 0n;
    while (!hasLeadingZeroBits(computeBlobStampHash(locator, blobNonce), 10)) {
      blobNonce++;
    }
    const blobUp = await fetch(`${baseUrl}/api/v1/blobs`, {
      method: 'POST',
      headers: { 'X-FSMP-Blob-Nonce': blobNonce.toString() },
      body: blob,
    });
    assert.equal(blobUp.status, 201);
    const blobMeta = await blobUp.json();
    const blobGet = await fetch(`${baseUrl}/api/v1/blobs/${blobMeta.locatorId}`);
    assert.equal(blobGet.status, 200);
    const downloaded = new Uint8Array(await blobGet.arrayBuffer());
    assert.equal(downloaded.length, BLOB_CHUNK_SIZE);
    assert.equal(Buffer.compare(blob, downloaded), 0);

    // 10. Verify Zero-Knowledge invariant in storage state.json
    const stateRaw = fs.readFileSync(path.join(tmpDir, 'state.json'), 'utf8');
    assert.equal(stateRaw.includes('opaque-sealed-payload'), false);
    assert.equal(stateRaw.includes('instant-pass-delivery'), false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FSMP Relay Federation: multi-relay ledger gossip & TTL/quota garbage collection', async () => {
  const dirA = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-relay-a-'));
  const dirB = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-relay-b-'));

  const relayA = createFsmpRelayServer({
    dataDir: dirA,
    claimPowBits: 10,
    stampPowBits: 10,
    maxFramesPerMailbox: 2,
  });
  await new Promise((resolve) => relayA.server.listen(0, '127.0.0.1', resolve));
  const urlA = `http://127.0.0.1:${relayA.server.address().port}`;

  const relayB = createFsmpRelayServer({
    dataDir: dirB,
    claimPowBits: 10,
    stampPowBits: 10,
    peers: [urlA],
  });
  await new Promise((resolve) => relayB.server.listen(0, '127.0.0.1', resolve));
  const urlB = `http://127.0.0.1:${relayB.server.address().port}`;

  try {
    // Announce relayB to relayA -> bidirectional gossip active
    const annRes = await fetch(`${urlA}/api/v1/peers/announce`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: urlB }),
    });
    assert.equal(annRes.status, 200);

    // Register a claim only on relayA
    const carol = mineClaim('p:carol', 10);
    const claimRes = await fetch(`${urlA}/api/v1/ledger/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(carol.claim),
    });
    assert.equal(claimRes.status, 200);
    const claimJson = await claimRes.json();

    // Sync relayB from relayA and verify identical Merkle root & proof
    await relayB.syncWithPeersOnce();
    const resolveB = await fetch(`${urlB}/api/v1/ledger/resolve/p:carol`);
    assert.equal(resolveB.status, 200);
    const resolveJson = await resolveB.json();
    assert.equal(resolveJson.merkleRoot, claimJson.merkleRoot);
    assert.equal(verifyMerkleProof('p:carol', resolveJson.claimHashHex, resolveJson.proof), true);

    // Verify maxFramesPerMailbox=2 caps queue and deletes evicted .bin file
    for (let i = 1; i <= 3; i++) {
      const f = buildFrame({
        kind: 0x01,
        mailboxTag: carol.mailboxTag,
        payloadText: `msg-${i}`,
        stampBits: 10,
      });
      const r = await fetch(`${urlA}/api/v1/relay/frame`, { method: 'POST', body: f });
      assert.equal(r.status, 202);
    }
    const pullAfterCap = await (
      await fetch(`${urlA}/api/v1/relay/pull/${bytesToHex(carol.mailboxTag)}`)
    ).json();
    assert.equal(pullAfterCap.frames.length, 2);
    assert.equal(fs.readdirSync(path.join(dirA, 'frames')).length, 2);

    // Verify pruneExpired cleans up expired frames once CoarseTtlDay has passed
    const futureMs = Date.now() + 20 * 86_400_000;
    const pruned = relayA.storage.pruneExpired(futureMs);
    assert.equal(pruned.expiredFrames, 2);
    assert.equal(fs.readdirSync(path.join(dirA, 'frames')).length, 0);
  } finally {
    await new Promise((resolve) => relayB.server.close(resolve));
    await new Promise((resolve) => relayA.server.close(resolve));
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});
