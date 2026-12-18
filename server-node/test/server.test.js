import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import test from 'node:test';
import { ed25519 } from '@noble/curves/ed25519';
import WebSocket from 'ws';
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
  computeInviteBindV2Canonical,
  computeOrgCertCanonical,
  computeOrgCertV2Canonical,
  computeOrgInviteCanonical,
  computeOrgInviteV2Canonical,
  computeOrgRootHash,
  computePrekeyDigest,
  computeRelayAuthDigest,
  concatBytes,
  deriveMailboxTagHex,
  hasLeadingZeroBits,
  isPrivateOrLoopbackIp,
  utf8,
  verifyEd25519Strict,
  verifyKtConsistencyProof,
  verifyKtInclusionProof,
  verifyKtSth,
  verifyMerkleProof,
} from '../src/crypto.js';
import { createFsmpRelayServer } from '../src/server.js';

function relayAuthHeaders(priv, ed25519PkHex, action, mailboxTagHex, scope = '', tsMs = Date.now()) {
  const digest = computeRelayAuthDigest(action, mailboxTagHex, tsMs, scope);
  const sigHex = bytesToHex(ed25519.sign(digest, priv));
  return {
    'X-FSMP-Auth-Pk': ed25519PkHex,
    'X-FSMP-Auth-Ts': String(tsMs),
    'X-FSMP-Auth-Sig': sigHex,
  };
}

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
  const mailboxTag = blake3(concatBytes([utf8('FSMP-MBOX-TAG-v1'), edPk]));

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
        ed25519PkHex,
        mailboxTag,
        mailboxTagHex: bytesToHex(mailboxTag),
        claim,
      };
    }
  }
}

function buildFrame({ mailboxTag, blindPass, payloadText, stampBits }) {
  const frame = new Uint8Array(FRAME_SIZE);
  frame.set(FRAME_MAGIC, 0);
  frame.set(mailboxTag, 6);
  const view = new DataView(frame.buffer);
  view.setUint16(38, Math.floor(Date.now() / 86_400_000) + 14, false);
  if (blindPass) {
    frame.set(blindPass, 48);
  }
  const secretBytes = utf8(payloadText);
  // Fill opaque region [80..4096] with random noise + embedded test ciphertext bytes
  frame.set(crypto.randomBytes(FRAME_SIZE - 80), 80);
  view.setUint16(80, secretBytes.length, false);
  frame.set(secretBytes, 82);

  if (stampBits > 0) {
    for (let nonce = 0n; ; nonce++) {
      view.setBigUint64(40, nonce, false);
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
      mailboxTag: bob.mailboxTag,
      payloadText: 'opaque-sealed-payload',
      stampBits: 10,
    });
    const goodRes = await fetch(`${baseUrl}/api/v1/relay/frame`, {
      method: 'POST',
      body: goodFrame,
    });
    assert.equal(goodRes.status, 202);

    // 6. Cover traffic uses unlinkable decoy tag and is indistinguishable from real mail on the wire
    const coverFrame = buildFrame({
      mailboxTag: blake3(utf8('unlinkable-decoy-cover-tag')),
      payloadText: 'dummy-cover',
      stampBits: 10,
    });
    const coverRes = await fetch(`${baseUrl}/api/v1/relay/frame`, {
      method: 'POST',
      body: coverFrame,
    });
    assert.equal(coverRes.status, 202);
    const coverJson = await coverRes.json();
    assert.equal(coverJson.accepted, true);
    assert.equal('coverTraffic' in coverJson, false);

    // 7. Authenticated single-use Blind Contact Pass bypasses PoW once, then fails on replay
    const passToken = crypto.randomBytes(32);
    const passCommitHex = bytesToHex(blake3(passToken));
    const regPass = await fetch(`${baseUrl}/api/v1/passes/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...relayAuthHeaders(bob.priv, bob.ed25519PkHex, 'passes_register', bob.mailboxTagHex, bytesToHex(blake3(utf8(passCommitHex)))),
      },
      body: JSON.stringify({
        mailboxTagHex: bob.mailboxTagHex,
        commitmentsHex: [passCommitHex],
      }),
    });
    assert.equal(regPass.status, 200);

    const passFrame = buildFrame({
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

    // 8. Authenticated pull mailbox confirms exactly 2 real frames queued (cover decoy tag isolated)
    const pullRes = await fetch(`${baseUrl}/api/v1/relay/pull/${bob.mailboxTagHex}`, {
      headers: relayAuthHeaders(bob.priv, bob.ed25519PkHex, 'relay_pull', bob.mailboxTagHex, '0'),
    });
    assert.equal(pullRes.status, 200);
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

    // 10. Verify Zero-Knowledge invariant in SQLite database (zero plaintext leaks)
    const dbRaw = fs.readFileSync(path.join(tmpDir, 'relay.sqlite'));
    assert.equal(dbRaw.includes(Buffer.from('opaque-sealed-payload')), false);
    assert.equal(dbRaw.includes(Buffer.from('instant-pass-delivery')), false);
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
    allowPrivatePeers: true,
  });
  await new Promise((resolve) => relayA.server.listen(0, '127.0.0.1', resolve));
  const urlA = `http://127.0.0.1:${relayA.server.address().port}`;

  const relayB = createFsmpRelayServer({
    dataDir: dirB,
    claimPowBits: 10,
    stampPowBits: 10,
    peers: [urlA],
    allowPrivatePeers: true,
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
        mailboxTag: carol.mailboxTag,
        payloadText: `msg-${i}`,
        stampBits: 10,
      });
      const r = await fetch(`${urlA}/api/v1/relay/frame`, { method: 'POST', body: f });
      assert.equal(r.status, 202);
    }
    const pullAfterCap = await (
      await fetch(`${urlA}/api/v1/relay/pull/${carol.mailboxTagHex}`, {
        headers: relayAuthHeaders(carol.priv, carol.ed25519PkHex, 'relay_pull', carol.mailboxTagHex, '0'),
      })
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

test('FSMP Milestone 3: Auth 401/WS, Multi-Lane Isolation, Zero-Disk Cut-Through, Delete-on-ACK, Migration & SSRF Guard', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-relay-m3-'));
  // Seed legacy state.json before server startup to test auto-migration -> relay.sqlite
  const legacyAlice = mineClaim('p:legacy.alice', 10);
  fs.mkdirSync(path.join(dir, 'frames'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'blobs'), { recursive: true });
  const legacyFrame = buildFrame({
    mailboxTag: legacyAlice.mailboxTag,
    payloadText: 'legacy-migrated-frame',
    stampBits: 10,
  });
  fs.writeFileSync(path.join(dir, 'frames', '0000000005.bin'), legacyFrame);
  fs.writeFileSync(
    path.join(dir, 'state.json'),
    JSON.stringify({
      orgs: {},
      claims: {
        [legacyAlice.claim.address]: {
          claim: legacyAlice.claim,
          claimHashHex: bytesToHex(computeClaimHash(legacyAlice.claim)),
          addressHashHex: bytesToHex(blake3(utf8(legacyAlice.claim.address))),
          updatedAtMs: Date.now(),
          expiresAtMs: Date.now() + 730 * 86_400_000,
        },
      },
      mailboxes: {
        [legacyAlice.mailboxTagHex]: [
          {
            seq: 5,
            file: '0000000005.bin',
            frameKind: 1,
            coarseTtlDay: Math.floor(Date.now() / 86_400_000) + 14,
          },
        ],
      },
      passes: {},
      nextSeq: 6,
    }),
  );

  const { server } = createFsmpRelayServer({
    dataDir: dir,
    claimPowBits: 10,
    stampPowBits: 10,
    maxFramesPerMailbox: 8,
    maxPowFramesPerMailbox: 2,
    allowPrivatePeers: false,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const wsUrl = `ws://127.0.0.1:${server.address().port}/ws`;

  try {
    // 1. Auto-migration verified
    assert.equal(fs.existsSync(path.join(dir, 'state.json.migrated')), true);
    assert.equal(fs.existsSync(path.join(dir, 'relay.sqlite')), true);

    const pullLegacy = await fetch(`${baseUrl}/api/v1/relay/pull/${legacyAlice.mailboxTagHex}?after=0`, {
      headers: relayAuthHeaders(
        legacyAlice.priv,
        legacyAlice.ed25519PkHex,
        'relay_pull',
        legacyAlice.mailboxTagHex,
        '0',
      ),
    });
    assert.equal(pullLegacy.status, 200);
    const pullLegacyJson = await pullLegacy.json();
    assert.equal(pullLegacyJson.frames.length, 1);
    assert.equal(pullLegacyJson.frames[0].seq, 5);

    // Delete-on-ACK deletes legacy frame #5
    const ackLegRes = await fetch(`${baseUrl}/api/v1/relay/ack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...relayAuthHeaders(legacyAlice.priv, legacyAlice.ed25519PkHex, 'relay_ack', legacyAlice.mailboxTagHex, '5|'),
      },
      body: JSON.stringify({ mailboxTagHex: legacyAlice.mailboxTagHex, seqs: [5], liveTokens: [] }),
    });
    assert.equal(ackLegRes.status, 200);
    const ackLegJson = await ackLegRes.json();
    assert.equal(ackLegJson.deletedParked, 1);
    assert.equal(fs.existsSync(path.join(dir, 'frames', '0000000005.bin')), false);

    // Register bob & mallory
    const bob = mineClaim('p:m3bob', 10);
    const mallory = mineClaim('p:m3mallory', 10);
    for (const u of [bob, mallory]) {
      const r = await fetch(`${baseUrl}/api/v1/ledger/claim`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(u.claim),
      });
      assert.equal(r.status, 200);
    }

    // 2. Unauthenticated & cross-owner 401 checks + replay check
    const unauthPull = await fetch(`${baseUrl}/api/v1/relay/pull/${bob.mailboxTagHex}`);
    assert.equal(unauthPull.status, 401);

    const passTok = crypto.randomBytes(32);
    const commitHex = bytesToHex(blake3(passTok));
    const scopePass = bytesToHex(blake3(utf8(commitHex)));

    const unauthPass = await fetch(`${baseUrl}/api/v1/passes/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ mailboxTagHex: bob.mailboxTagHex, commitmentsHex: [commitHex] }),
    });
    assert.equal(unauthPass.status, 401);

    const wrongOwnerPass = await fetch(`${baseUrl}/api/v1/passes/register`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...relayAuthHeaders(mallory.priv, mallory.ed25519PkHex, 'passes_register', bob.mailboxTagHex, scopePass),
      },
      body: JSON.stringify({ mailboxTagHex: bob.mailboxTagHex, commitmentsHex: [commitHex] }),
    });
    assert.equal(wrongOwnerPass.status, 401);

    const signedPassHdrs = relayAuthHeaders(bob.priv, bob.ed25519PkHex, 'passes_register', bob.mailboxTagHex, scopePass);
    const goodPass = await fetch(`${baseUrl}/api/v1/passes/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signedPassHdrs },
      body: JSON.stringify({ mailboxTagHex: bob.mailboxTagHex, commitmentsHex: [commitHex] }),
    });
    assert.equal(goodPass.status, 200);

    // Replay of signed passes_register must return 401
    const replayPass = await fetch(`${baseUrl}/api/v1/passes/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...signedPassHdrs },
      body: JSON.stringify({ mailboxTagHex: bob.mailboxTagHex, commitmentsHex: [commitHex] }),
    });
    assert.equal(replayPass.status, 401);

    // WS unauthenticated subscribe rejected with code 401
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      ws.on('open', () => {
        ws.send(JSON.stringify({ action: 'subscribe', mailboxTags: [bob.mailboxTagHex] }));
      });
      ws.on('message', (data) => {
        const msg = JSON.parse(data.toString());
        assert.equal(msg.type, 'error');
        assert.equal(msg.code, 401);
        ws.close();
        resolve();
      });
      ws.on('error', reject);
    });

    // 3. Multi-lane isolation: 1 priority pass frame + 4 PoW frames (cap=2) -> priority survives!
    const priFrame = buildFrame({
      mailboxTag: bob.mailboxTag,
      blindPass: passTok,
      payloadText: 'priority-vip-frame',
      stampBits: 0,
    });
    assert.equal((await fetch(`${baseUrl}/api/v1/relay/frame`, { method: 'POST', body: priFrame })).status, 202);
    for (let i = 0; i < 4; i++) {
      const f = buildFrame({
        mailboxTag: bob.mailboxTag,
        payloadText: `pow-flood-${i}`,
        stampBits: 10,
      });
      assert.equal((await fetch(`${baseUrl}/api/v1/relay/frame`, { method: 'POST', body: f })).status, 202);
    }
    const pulledBob = await (
      await fetch(`${baseUrl}/api/v1/relay/pull/${bob.mailboxTagHex}?after=0`, {
        headers: relayAuthHeaders(bob.priv, bob.ed25519PkHex, 'relay_pull', bob.mailboxTagHex, '0'),
      })
    ).json();
    assert.equal(pulledBob.frames.length, 3); // 1 priority + 2 newest pow
    assert.equal(pulledBob.frames.some((f) => f.lane === 'priority'), true);

    // Delete-on-ACK removes all 3 frames from SQLite + disk
    const bobSeqs = pulledBob.frames.map((f) => f.seq).sort((a, b) => a - b);
    await fetch(`${baseUrl}/api/v1/relay/ack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...relayAuthHeaders(bob.priv, bob.ed25519PkHex, 'relay_ack', bob.mailboxTagHex, `${bobSeqs.join(',')}|`),
      },
      body: JSON.stringify({ mailboxTagHex: bob.mailboxTagHex, seqs: bobSeqs, liveTokens: [] }),
    });
    assert.equal(fs.readdirSync(path.join(dir, 'frames')).length, 0);

    // 4. Zero-Disk Live Cut-Through: bob opens /relay/live, sender posts -> 200 live-cut-through & 0 disk files!
    const liveReqPromise = fetch(`${baseUrl}/api/v1/relay/live/${bob.mailboxTagHex}?timeoutMs=5000`, {
      headers: relayAuthHeaders(bob.priv, bob.ed25519PkHex, 'relay_live', bob.mailboxTagHex, 'live'),
    });
    await new Promise((r) => setTimeout(r, 80));

    const liveFrame = buildFrame({
      mailboxTag: bob.mailboxTag,
      payloadText: 'zero-disk-cut-through',
      stampBits: 10,
    });
    const sendLivePromise = fetch(`${baseUrl}/api/v1/relay/frame`, { method: 'POST', body: liveFrame });

    const liveResp = await liveReqPromise;
    assert.equal(liveResp.status, 200);
    const liveJson = await liveResp.json();
    assert.equal(liveJson.mode, 'live');
    assert.equal(liveJson.frames.length, 1);
    const tok = liveJson.frames[0].liveToken;
    assert.ok(tok);

    const ackLiveRes = await fetch(`${baseUrl}/api/v1/relay/ack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...relayAuthHeaders(bob.priv, bob.ed25519PkHex, 'relay_ack', bob.mailboxTagHex, `|${tok}`),
      },
      body: JSON.stringify({ mailboxTagHex: bob.mailboxTagHex, seqs: [], liveTokens: [tok] }),
    });
    assert.equal(ackLiveRes.status, 200);
    const sendLiveRes = await sendLivePromise;
    assert.equal(sendLiveRes.status, 200);
    const sendLiveJson = await sendLiveRes.json();
    assert.equal(sendLiveJson.delivery, 'live-cut-through');
    assert.equal(sendLiveJson.parked, false);
    assert.equal(fs.readdirSync(path.join(dir, 'frames')).length, 0);

    const healthJson = await (await fetch(`${baseUrl}/health`)).json();
    assert.equal(healthJson.storageEngine, 'sqlite-wal');
    assert.equal(healthJson.liveCutThroughCount, 1);
    assert.equal(healthJson.deletedOnAckCount, 4);

    // 5. SSRF guard blocks private/loopback endpoints on /peers/announce and /presence/heartbeat
    for (const ssrfUrl of ['http://127.0.0.1:7700', 'http://169.254.169.254']) {
      const annSsrf = await fetch(`${baseUrl}/api/v1/peers/announce`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: ssrfUrl }),
      });
      assert.equal(annSsrf.status, 403);

      const presSsrf = await fetch(`${baseUrl}/api/v1/presence/heartbeat`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...relayAuthHeaders(bob.priv, bob.ed25519PkHex, 'presence_heartbeat', bob.mailboxTagHex, ssrfUrl),
        },
        body: JSON.stringify({ mailboxTagHex: bob.mailboxTagHex, directEndpoint: ssrfUrl }),
      });
      assert.equal(presSsrf.status, 403);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('FSMP Milestone 4: Org cert2/invite2 Revocation, Model B Org Escrow, Confusable Guard, DNS Tier, KT Consistency & Prekeys', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-relay-m4-'));
  const dnsOrgPriv = ed25519.utils.randomPrivateKey();
  const dnsOrgPkHex = bytesToHex(ed25519.getPublicKey(dnsOrgPriv));
  let allowDnsAnchor = false;

  const { server } = createFsmpRelayServer({
    dataDir: dir,
    claimPowBits: 10,
    stampPowBits: 10,
    dnsTxtResolver: async (domain) => {
      if (domain === 'acme.example' && allowDnsAnchor) {
        return [[`fsmp-org-root=${dnsOrgPkHex}`]];
      }
      throw new Error('ENOTFOUND');
    },
    wellKnownFetcher: async () => null,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  const mineOrgWithPriv = (org, priv, defaultPolicyTag = 'model-a', epoch = 1) => {
    const orgRootPkHex = bytesToHex(ed25519.getPublicKey(priv));
    const base = { org, orgRootPkHex, defaultPolicyTag, epoch, powNonce: 0 };
    for (let nonce = 0; ; nonce++) {
      const cand = { ...base, powNonce: nonce };
      const h = computeOrgRootHash(cand);
      if (hasLeadingZeroBits(h, 12)) {
        return {
          priv,
          orgRootPkHex,
          orgClaim: { ...cand, sigHex: bytesToHex(ed25519.sign(h, priv)) },
        };
      }
    }
  };

  const mineClaimWithCustom = (address, priv, { epoch = 1, policyTag = 'model-a', certSigner = null } = {}) => {
    const edPk = ed25519.getPublicKey(priv);
    const ed25519PkHex = bytesToHex(edPk);
    const mailboxTag = blake3(concatBytes([utf8('FSMP-MBOX-TAG-v1'), edPk]));
    const base = {
      address,
      ed25519PkHex,
      x25519PkHex: bytesToHex(crypto.randomBytes(32)),
      mlkem768PkHex: bytesToHex(crypto.randomBytes(1184)),
      mailboxTagHex: bytesToHex(mailboxTag),
      policyTag,
      epoch,
      powNonce: 0,
    };
    for (let nonce = 0; ; nonce++) {
      const cand = { ...base, powNonce: nonce };
      const h = computeClaimHash(cand);
      if (hasLeadingZeroBits(h, 10)) {
        const claim = { ...cand, sigHex: bytesToHex(ed25519.sign(h, priv)) };
        if (certSigner) {
          certSigner(claim, ed25519PkHex);
        }
        return {
          priv,
          ed25519PkHex,
          mailboxTag,
          mailboxTagHex: bytesToHex(mailboxTag),
          claim,
        };
      }
    }
  };

  try {
    // 1. Model B Organization: reject employee trying to downgrade o:bob@escrowcorp to model-a
    const escOrgPriv = ed25519.utils.randomPrivateKey();
    const escOrgPkHex = bytesToHex(ed25519.getPublicKey(escOrgPriv));
    const modelBTag = `model-b:3-of-5:${bytesToHex(crypto.randomBytes(32))}:${bytesToHex(crypto.randomBytes(1184))}`;
    const escOrg = mineOrgWithPriv('escrow-corp', escOrgPriv, modelBTag);
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/org-claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(escOrg.orgClaim),
        })
      ).status,
      200,
    );

    const bobPriv = ed25519.utils.randomPrivateKey();
    const badDowngrade = mineClaimWithCustom('o:bob@escrow-corp', bobPriv, {
      policyTag: 'model-a',
      certSigner: (c, edHex) => {
        const d = blake3(utf8(computeOrgCertV2Canonical(c.address, edHex, escOrgPkHex, 'model-a', 1, 0)));
        c.orgRootPkHex = escOrgPkHex;
        c.orgCertSigHex = `cert2:1:0:${bytesToHex(ed25519.sign(d, escOrgPriv))}`;
      },
    });
    const downRes = await fetch(`${baseUrl}/api/v1/ledger/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(badDowngrade.claim),
    });
    assert.equal(downRes.status, 403);

    // Bounded cert2 with maxEpoch=1 succeeds at epoch 1, fails if employee tries epoch 2!
    const goodBob = mineClaimWithCustom('o:bob@escrow-corp', bobPriv, {
      epoch: 1,
      policyTag: modelBTag,
      certSigner: (c, edHex) => {
        const d = blake3(utf8(computeOrgCertV2Canonical(c.address, edHex, escOrgPkHex, modelBTag, 1, 0)));
        c.orgRootPkHex = escOrgPkHex;
        c.orgCertSigHex = `cert2:1:0:${bytesToHex(ed25519.sign(d, escOrgPriv))}`;
      },
    });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(goodBob.claim),
        })
      ).status,
      200,
    );

    const exceedEpochBob = mineClaimWithCustom('o:bob@escrow-corp', bobPriv, {
      epoch: 2,
      policyTag: modelBTag,
      certSigner: (c, edHex) => {
        const d = blake3(utf8(computeOrgCertV2Canonical(c.address, edHex, escOrgPkHex, modelBTag, 1, 0)));
        c.orgRootPkHex = escOrgPkHex;
        c.orgCertSigHex = `cert2:1:0:${bytesToHex(ed25519.sign(d, escOrgPriv))}`;
      },
    });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(exceedEpochBob.claim),
        })
      ).status,
      403,
    );

    // Expired invite2 must be rejected even when attempting to rotate an ALREADY EXISTING o: mailbox
    const invPriv = ed25519.utils.randomPrivateKey();
    const invPkHex = bytesToHex(ed25519.getPublicKey(invPriv));
    const expiredTs = Date.now() - 5_000;
    const expiredRot = mineClaimWithCustom('o:bob@escrow-corp', ed25519.utils.randomPrivateKey(), {
      epoch: 2,
      policyTag: modelBTag,
      certSigner: (c, edHex) => {
        const gd = blake3(
          utf8(computeOrgInviteV2Canonical(c.address, invPkHex, escOrgPkHex, modelBTag, 2, expiredTs)),
        );
        const gSig = bytesToHex(ed25519.sign(gd, escOrgPriv));
        const bd = blake3(
          utf8(computeInviteBindV2Canonical(c.address, edHex, invPkHex, 2, expiredTs)),
        );
        const bSig = bytesToHex(ed25519.sign(bd, invPriv));
        c.orgRootPkHex = escOrgPkHex;
        c.orgCertSigHex = `invite2:${invPkHex}:2:${expiredTs}:${gSig}:${bSig}`;
      },
    });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(expiredRot.claim),
        })
      ).status,
      403,
    );

    // 2. Org Revocation evicts fired employee claim, blocks heartbeat & old v1 re-claim, allows fresh cert2 epoch 3
    const tsRev = Date.now();
    const revCanon = `FSMP-ORG-REVOKE-v1|o:bob@escrow-corp|${escOrgPkHex}|3|${goodBob.ed25519PkHex}|${tsRev}`;
    const revRes = await fetch(`${baseUrl}/api/v1/ledger/org-revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        address: 'o:bob@escrow-corp',
        orgRootPkHex: escOrgPkHex,
        minValidEpoch: 3,
        revokedEd25519PkHex: goodBob.ed25519PkHex,
        timestampMs: tsRev,
        sigHex: bytesToHex(ed25519.sign(blake3(utf8(revCanon)), escOrgPriv)),
      }),
    });
    assert.equal(revRes.status, 200);
    assert.equal((await revRes.json()).evicted, true);
    assert.equal(
      (await fetch(`${baseUrl}/api/v1/ledger/resolve/` + encodeURIComponent('o:bob@escrow-corp'))).status,
      404,
    );

    // Fired employee cannot reclaim even at epoch 3 with old key OR with legacy v1 cert!
    const oldKeyReclaim = mineClaimWithCustom('o:bob@escrow-corp', bobPriv, {
      epoch: 3,
      policyTag: modelBTag,
      certSigner: (c, edHex) => {
        const d = blake3(utf8(computeOrgCertV2Canonical(c.address, edHex, escOrgPkHex, modelBTag, 3, 0)));
        c.orgRootPkHex = escOrgPkHex;
        c.orgCertSigHex = `cert2:3:0:${bytesToHex(ed25519.sign(d, escOrgPriv))}`;
      },
    });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(oldKeyReclaim.claim),
        })
      ).status,
      403,
    );

    const newEmpPriv = ed25519.utils.randomPrivateKey();
    const validReissue = mineClaimWithCustom('o:bob@escrow-corp', newEmpPriv, {
      epoch: 3,
      policyTag: modelBTag,
      certSigner: (c, edHex) => {
        const d = blake3(utf8(computeOrgCertV2Canonical(c.address, edHex, escOrgPkHex, modelBTag, 3, 0)));
        c.orgRootPkHex = escOrgPkHex;
        c.orgCertSigHex = `cert2:3:0:${bytesToHex(ed25519.sign(d, escOrgPriv))}`;
      },
    });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(validReissue.claim),
        })
      ).status,
      200,
    );

    // 3. Confusable address & org skeleton guards
    const mario1 = mineClaimWithCustom('p:mario.rossi', ed25519.utils.randomPrivateKey());
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(mario1.claim),
        })
      ).status,
      200,
    );
    const marioLookalike = mineClaimWithCustom('p:mario_rossi', ed25519.utils.randomPrivateKey());
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(marioLookalike.claim),
        })
      ).status,
      409,
    );
    const confusableOrg = mineOrgWithPriv('escrow_corp', ed25519.utils.randomPrivateKey());
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/org-claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(confusableOrg.orgClaim),
        })
      ).status,
      409,
    );

    // 4. Dual-tier DNS/.well-known org anchoring reclaims unverified domain squatter
    const squatter = mineOrgWithPriv('acme.example', ed25519.utils.randomPrivateKey());
    const sqRes = await fetch(`${baseUrl}/api/v1/ledger/org-claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(squatter.orgClaim),
    });
    assert.equal(sqRes.status, 200);
    assert.equal((await sqRes.json()).anchorTier, 'sovereign-pow');

    allowDnsAnchor = true;
    const realDnsOrg = mineOrgWithPriv('acme.example', dnsOrgPriv);
    const realRes = await fetch(`${baseUrl}/api/v1/ledger/org-claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(realDnsOrg.orgClaim),
    });
    assert.equal(realRes.status, 200);
    assert.equal((await realRes.json()).anchorTier, 'dns-verified');

    const verifyDnsRes = await fetch(`${baseUrl}/api/v1/ledger/org-verify-dns`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ org: 'acme.example' }),
    });
    assert.equal(verifyDnsRes.status, 200);

    // 5. Key Transparency STH, inclusion proof & RFC 6962 consistency proof verification
    const sth1 = await (await fetch(`${baseUrl}/api/v1/kt/sth`)).json();
    verifyKtSth(sth1);
    assert.ok(sth1.treeSize >= 5);

    const resolvedMario = await (
      await fetch(`${baseUrl}/api/v1/ledger/resolve/` + encodeURIComponent('p:mario.rossi'))
    ).json();
    verifyKtSth(resolvedMario.sth);
    verifyKtInclusionProof(resolvedMario.ktProof, resolvedMario.sth);

    const luigi = mineClaimWithCustom('p:luigi', ed25519.utils.randomPrivateKey());
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(luigi.claim),
        })
      ).status,
      200,
    );
    const sth2 = await (await fetch(`${baseUrl}/api/v1/kt/sth`)).json();
    assert.ok(sth2.treeSize > sth1.treeSize);
    const cons = await (
      await fetch(`${baseUrl}/api/v1/kt/consistency?from=${sth1.treeSize}&to=${sth2.treeSize}`)
    ).json();
    verifyKtConsistencyProof(sth1.treeSize, sth2.treeSize, sth1.rootHex, sth2.rootHex, cons.proof);

    // 6. PQXDH prekey publish + atomic one-time pop + signed fallback
    const makePk = (id, kind, privKey, tagHex) => {
      const xPkHex = bytesToHex(crypto.randomBytes(32));
      const mlPkHex = bytesToHex(crypto.randomBytes(1184));
      const createdAtMs = Date.now();
      const expiresAtMs = createdAtMs + 86_400_000;
      const sigHex = bytesToHex(
        ed25519.sign(computePrekeyDigest(tagHex, id, kind, xPkHex, mlPkHex, expiresAtMs), privKey),
      );
      return { prekeyId: id, kind, x25519PkHex: xPkHex, mlkem768PkHex: mlPkHex, createdAtMs, expiresAtMs, sigHex };
    };
    const spk = makePk(1, 'signed', luigi.priv, luigi.mailboxTagHex);
    const otk1 = makePk(2, 'one-time', luigi.priv, luigi.mailboxTagHex);
    const scopePk = bytesToHex(blake3(utf8(`s:${spk.prekeyId}:${spk.x25519PkHex},${otk1.prekeyId}:${otk1.x25519PkHex}`)));
    const pubRes = await fetch(`${baseUrl}/api/v1/prekeys/publish`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...relayAuthHeaders(luigi.priv, luigi.ed25519PkHex, 'prekeys_publish', luigi.mailboxTagHex, scopePk),
      },
      body: JSON.stringify({ mailboxTagHex: luigi.mailboxTagHex, signedPrekey: spk, oneTimePrekeys: [otk1] }),
    });
    assert.equal(pubRes.status, 200);
    assert.equal((await pubRes.json()).remainingOneTimeCount, 1);

    const f1 = await (await fetch(`${baseUrl}/api/v1/prekeys/fetch/${luigi.mailboxTagHex}`)).json();
    assert.equal(f1.prekey.prekeyId, 2);
    assert.equal(f1.remainingOneTimeCount, 0);

    const f2 = await (await fetch(`${baseUrl}/api/v1/prekeys/fetch/${luigi.mailboxTagHex}`)).json();
    assert.equal(f2.prekey.prekeyId, 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('FSMP v0.7.3 Anti-DoS: XFF spoofing guard, stream cap, and global frame eviction', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-antidos-test-'));
  const { server, storage } = createFsmpRelayServer({
    dataDir: dir,
    claimPowBits: 8,
    stampPowBits: 8,
    trustProxy: true,
    rateLimitPer10s: 20,
    writeRateLimitPer10s: 3,
    maxStreamsPerIp: 2,
    maxTotalFrames: 4,
    maxFramesPerMailbox: 10,
    maxPowFramesPerMailbox: 10,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const { claim, mailboxTagHex, ed25519PkHex, priv } = mineClaim('p:antidos', 8);
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(claim),
        })
      ).status,
      200,
    );

    // 1. Spoofing left-most X-Forwarded-For entries must NOT bypass writeRateLimitPer10s
    const fakeFrame = new Uint8Array(4096);
    fakeFrame.set(Buffer.from('FSMP02'));
    let blocked429 = 0;
    for (let i = 0; i < 6; i++) {
      const r = await fetch(`${baseUrl}/api/v1/relay/frame`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          // Leftmost IP rotates, rightmost proxy-set IP stays constant
          'X-Forwarded-For': `1.1.1.${i}, 203.0.113.99`,
        },
        body: fakeFrame,
      });
      if (r.status === 429) blocked429++;
    }
    assert.ok(blocked429 >= 2, `Expected >=2 429s despite XFF spoofing, got ${blocked429}`);

    // 2. Concurrent live long-poll stream cap (maxStreamsPerIp = 2)
    const ac1 = new AbortController();
    const ac2 = new AbortController();
    const p1 = fetch(`${baseUrl}/api/v1/relay/live/${mailboxTagHex}?timeoutMs=5000`, {
      headers: relayAuthHeaders(priv, ed25519PkHex, 'relay_live', mailboxTagHex, 'live'),
      signal: ac1.signal,
    }).catch(() => null);
    const p2 = fetch(`${baseUrl}/api/v1/relay/live/${mailboxTagHex}?timeoutMs=5000`, {
      headers: relayAuthHeaders(priv, ed25519PkHex, 'relay_live', mailboxTagHex, 'live'),
      signal: ac2.signal,
    }).catch(() => null);
    await new Promise((r) => setTimeout(r, 80));

    const overRes = await fetch(`${baseUrl}/api/v1/relay/live/${mailboxTagHex}?timeoutMs=2000`, {
      headers: relayAuthHeaders(priv, ed25519PkHex, 'relay_live', mailboxTagHex, 'live'),
    });
    assert.equal(overRes.status, 429);
    ac1.abort();
    ac2.abort();
    await Promise.all([p1, p2]);

    // 3. Global maxTotalFrames (4) evicts oldest 'pow' frames first and keeps 'priority' frames
    const tagA = 'aa'.repeat(32);
    const tagB = 'bb'.repeat(32);
    const fBytes = new Uint8Array(4096);
    storage.appendFrame(tagA, fBytes, 'priority', 20000);
    storage.appendFrame(tagB, fBytes, 'pow', 20000);
    storage.appendFrame(tagB, fBytes, 'pow', 20000);
    storage.appendFrame(tagB, fBytes, 'pow', 20000);
    // 5th frame triggers global cap eviction (must evict one pow frame, leaving tagA priority intact)
    storage.appendFrame(tagB, fBytes, 'pow', 20000);

    const stats = storage.stats();
    assert.equal(stats.totalStoredFrames, 4);
    assert.equal(stats.priorityStoredFrames, 1);
    assert.equal(stats.powStoredFrames, 3);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('FSMP v0.8.0 QR Pairing Rendezvous: ephemeral init, auth commits, fulfill, consume & one-time wipe', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-pairing-test-'));
  const { server } = createFsmpRelayServer({
    dataDir: dir,
    claimPowBits: 8,
    stampPowBits: 8,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  try {
    const h = await (await fetch(`${baseUrl}/health`)).json();
    assert.equal(h.version, '0.8.0');

    const sessionIdHex = '01'.repeat(16);
    const xwingPkHex = 'ab'.repeat(1216);
    const writeTokenHex = '22'.repeat(32);
    const readTokenHex = '33'.repeat(32);
    const writeTokenCommitHex = bytesToHex(blake3(Buffer.from(writeTokenHex, 'hex')));
    const readTokenCommitHex = bytesToHex(blake3(Buffer.from(readTokenHex, 'hex')));

    const initRes = await fetch(`${baseUrl}/api/v1/pairing/init`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sessionIdHex,
        xwingPkHex,
        writeTokenCommitHex,
        readTokenCommitHex,
      }),
    });
    assert.equal(initRes.status, 201);

    const getRes = await fetch(`${baseUrl}/api/v1/pairing/${sessionIdHex}`);
    assert.equal(getRes.status, 200);
    const getJson = await getRes.json();
    assert.equal(getJson.xwingPkHex, xwingPkHex);
    assert.equal(getJson.fulfilled, false);

    // Reject wrong write token
    const badFulfill = await fetch(`${baseUrl}/api/v1/pairing/${sessionIdHex}/fulfill`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        writeTokenHex: '99'.repeat(32),
        kemCtHex: 'cd'.repeat(1120),
        nonceHex: 'ef'.repeat(24),
        ciphertextHex: 'aa'.repeat(64),
      }),
    });
    assert.equal(badFulfill.status, 401);

    // Fulfill with valid token
    const okFulfill = await fetch(`${baseUrl}/api/v1/pairing/${sessionIdHex}/fulfill`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        writeTokenHex,
        kemCtHex: 'cd'.repeat(1120),
        nonceHex: 'ef'.repeat(24),
        ciphertextHex: 'aa'.repeat(64),
      }),
    });
    assert.equal(okFulfill.status, 200);

    // Reject wrong read token
    const badConsume = await fetch(`${baseUrl}/api/v1/pairing/${sessionIdHex}/consume`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ readTokenHex: '88'.repeat(32) }),
    });
    assert.equal(badConsume.status, 401);

    // Consume succeeds and deletes session from RAM immediately
    const okConsume = await fetch(`${baseUrl}/api/v1/pairing/${sessionIdHex}/consume`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ readTokenHex }),
    });
    assert.equal(okConsume.status, 200);
    const consumeJson = await okConsume.json();
    assert.equal(consumeJson.status, 'ready');
    assert.equal(consumeJson.ciphertextHex, 'aa'.repeat(64));

    const secondConsume = await fetch(`${baseUrl}/api/v1/pairing/${sessionIdHex}/consume`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ readTokenHex }),
    });
    assert.equal(secondConsume.status, 404);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('FSMP Audit v0.8.1 Phase 1 & 2: C-01/C-03/C-04/H-01/H-04/H-08/L-01/L-03/M-02/M-06 regressions', async () => {
  // C-03 IPv6/IPv4 SSRF canonical parsing
  for (const blocked of [
    '::1',
    '::',
    '::ffff:0a00:0001',
    '64:ff9b::127.0.0.1',
    '2002:7f00:0001::1',
    '100::1',
    'fe80::1%eth0',
    '100.64.0.1',
    '192.0.2.1',
  ]) {
    assert.equal(isPrivateOrLoopbackIp(blocked), true, `Expected ${blocked} to be blocked`);
  }
  assert.equal(isPrivateOrLoopbackIp('8.8.8.8'), false);
  assert.equal(isPrivateOrLoopbackIp('2606:4700:4700::1111'), false);

  // M-06 Strict Ed25519 rejects canonical identity-point small-order signature (all-zero R + all-zero S)
  const validMsg = blake3(utf8('strict-test'));
  const strictPriv = ed25519.utils.randomPrivateKey();
  const strictPub = ed25519.getPublicKey(strictPriv);
  const validSig = ed25519.sign(validMsg, strictPriv);
  assert.equal(verifyEd25519Strict(validSig, validMsg, strictPub), true);
  // Small-order R (identity point 01 00..00) & S=0
  const smallOrderSig = new Uint8Array(64);
  smallOrderSig[0] = 1;
  const smallOrderPk = new Uint8Array(32);
  smallOrderPk[0] = 1;
  assert.equal(verifyEd25519Strict(smallOrderSig, validMsg, smallOrderPk), false);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-audit-p12-'));
  const { server, storage } = createFsmpRelayServer({
    dataDir: dir,
    claimPowBits: 8,
    stampPowBits: 8,
    rateLimitPer10s: 0,
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // M-06 Security headers on /org and JSON API
    const orgHtmlRes = await fetch(`${baseUrl}/org`);
    assert.equal(orgHtmlRes.status, 200);
    assert.equal(orgHtmlRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(orgHtmlRes.headers.get('x-content-type-options'), 'nosniff');
    assert.ok(orgHtmlRes.headers.get('content-security-policy')?.includes("script-src 'self'"));

    // C-01: Claim with mismatched mailboxTagHex rejected
    const badTagPriv = ed25519.utils.randomPrivateKey();
    const badTagEdPk = ed25519.getPublicKey(badTagPriv);
    let badTagClaim;
    for (let nonce = 0; ; nonce++) {
      const cand = {
        address: 'p:badtag',
        ed25519PkHex: bytesToHex(badTagEdPk),
        x25519PkHex: '11'.repeat(32),
        mlkem768PkHex: '22'.repeat(1184),
        mailboxTagHex: '99'.repeat(32),
        policyTag: 'model-a',
        epoch: 1,
        powNonce: nonce,
      };
      const h = computeClaimHash(cand);
      if (hasLeadingZeroBits(h, 8)) {
        badTagClaim = { ...cand, sigHex: bytesToHex(ed25519.sign(h, badTagPriv)) };
        break;
      }
    }
    const badTagRes = await fetch(`${baseUrl}/api/v1/ledger/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(badTagClaim),
    });
    assert.equal(badTagRes.status, 400);

    // Register real p:alice
    const alice = mineClaim('p:alice', 8);
    const aliceReg = await fetch(`${baseUrl}/api/v1/ledger/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(alice.claim),
    });
    assert.equal(aliceReg.status, 200);

    // C-04: ?gossip=1 does NOT permit another key to overwrite p:alice even with higher PoW work
    const hijack = mineClaim('p:alice', 14);
    const gossipOverwrite = await fetch(`${baseUrl}/api/v1/ledger/claim?gossip=1`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(hijack.claim),
    });
    assert.equal(gossipOverwrite.status, 409);

    // H-04: Homoglyph collision (p:al1ce0 vs p:allceo, p:amanda vs p:arnanda) rejected with 409
    const allceo = mineClaim('p:allceo', 8);
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(allceo.claim),
        })
      ).status,
      200,
    );
    const homoglyph = mineClaim('p:al1ce0', 8);
    const hRes = await fetch(`${baseUrl}/api/v1/ledger/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(homoglyph.claim),
    });
    assert.equal(hRes.status, 409);

    const amanda = mineClaim('p:amanda', 8);
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(amanda.claim),
        })
      ).status,
      200,
    );
    const rnLookalike = mineClaim('p:arnanda', 8);
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(rnLookalike.claim),
        })
      ).status,
      409,
    );

    // H-01: Unregistered key cannot register passes or prekeys or heartbeat presence
    const unregPriv = ed25519.utils.randomPrivateKey();
    const unregPkHex = bytesToHex(ed25519.getPublicKey(unregPriv));
    const unregTagHex = deriveMailboxTagHex(ed25519.getPublicKey(unregPriv));
    const ts = Date.now();
    const unregScope = bytesToHex(blake3(utf8('aa'.repeat(32))));
    const unregAuth = {
      authPkHex: unregPkHex,
      authTsMs: ts,
      authSigHex: bytesToHex(
        ed25519.sign(computeRelayAuthDigest('passes_register', unregTagHex, ts, unregScope), unregPriv),
      ),
    };
    const unregPassRes = await fetch(`${baseUrl}/api/v1/passes/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mailboxTagHex: unregTagHex,
        commitmentsHex: ['aa'.repeat(32)],
        ...unregAuth,
      }),
    });
    assert.equal(unregPassRes.status, 401);

    // L-01: Heartbeat stale timestamp & anti-replay
    const hbFreshTs = Date.now();
    const hbSig = bytesToHex(
      ed25519.sign(
        blake3(utf8(`FSMP-HEARTBEAT-v1|p:alice|1|${hbFreshTs}`)),
        alice.priv,
      ),
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/heartbeat`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ address: 'p:alice', timestampMs: hbFreshTs, sigHex: hbSig }),
        })
      ).status,
      200,
    );
    // Replay rejected
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/heartbeat`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ address: 'p:alice', timestampMs: hbFreshTs, sigHex: hbSig }),
        })
      ).status,
      401,
    );
    // Stale (>5m) rejected
    const staleTs = Date.now() - 600_000;
    const staleSig = bytesToHex(
      ed25519.sign(blake3(utf8(`FSMP-HEARTBEAT-v1|p:alice|1|${staleTs}`)), alice.priv),
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/heartbeat`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ address: 'p:alice', timestampMs: staleTs, sigHex: staleSig }),
        })
      ).status,
      401,
    );

    // L-03: 16-bit prefix bucket uses indexed prefix query
    const aliceHashPrefix = bytesToHex(blake3(utf8('p:alice'))).slice(0, 4);
    const bucketRes = await fetch(`${baseUrl}/api/v1/ledger/bucket/${aliceHashPrefix}`);
    assert.equal(bucketRes.status, 200);
    const bucketJson = await bucketRes.json();
    assert.ok(bucketJson.entries.some((e) => e.claim.address === 'p:alice'));

    // M-02: Publish signed prekey + 6 OTKs, then verify 4 OTKs pop and 5th+ falls back to signed
    const signedPrekey = {
      prekeyId: 0,
      x25519PkHex: '31'.repeat(32),
      mlkem768PkHex: '41'.repeat(1184),
      expiresAtMs: Date.now() + 3600_000,
    };
    signedPrekey.sigHex = bytesToHex(
      ed25519.sign(
        computePrekeyDigest(
          alice.mailboxTagHex,
          0,
          'signed',
          signedPrekey.x25519PkHex,
          signedPrekey.mlkem768PkHex,
          signedPrekey.expiresAtMs,
        ),
        alice.priv,
      ),
    );
    const otks = Array.from({ length: 10 }, (_, idx) => {
      const k = {
        prekeyId: 201 + idx,
        x25519PkHex: (0x50 + idx).toString(16).padStart(2, '0').repeat(32),
        mlkem768PkHex: (0x60 + idx).toString(16).padStart(2, '0').repeat(1184),
        expiresAtMs: Date.now() + 3600_000,
      };
      k.sigHex = bytesToHex(
        ed25519.sign(
          computePrekeyDigest(
            alice.mailboxTagHex,
            k.prekeyId,
            'one-time',
            k.x25519PkHex,
            k.mlkem768PkHex,
            k.expiresAtMs,
          ),
          alice.priv,
        ),
      );
      return k;
    });
    const pubScope = bytesToHex(
      blake3(
        utf8(
          [
            `s:${signedPrekey.prekeyId}:${signedPrekey.x25519PkHex}`,
            ...otks.map((k) => `${k.prekeyId}:${k.x25519PkHex}`),
          ].join(','),
        ),
      ),
    );
    const pubTs = Date.now();
    const pubRes = await fetch(`${baseUrl}/api/v1/prekeys/publish`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        mailboxTagHex: alice.mailboxTagHex,
        signedPrekey,
        oneTimePrekeys: otks,
        authPkHex: alice.claim.ed25519PkHex,
        authTsMs: pubTs,
        authSigHex: bytesToHex(
          ed25519.sign(
            computeRelayAuthDigest('prekeys_publish', alice.mailboxTagHex, pubTs, pubScope),
            alice.priv,
          ),
        ),
      }),
    });
    assert.equal(pubRes.status, 200);
    for (let i = 0; i < 8; i++) {
      const fRes = await (await fetch(`${baseUrl}/api/v1/prekeys/fetch/${alice.mailboxTagHex}`)).json();
      assert.equal(fRes.prekey.kind, 'one-time');
    }
    const ninthFetch = await (await fetch(`${baseUrl}/api/v1/prekeys/fetch/${alice.mailboxTagHex}`)).json();
    assert.equal(ninthFetch.prekey.kind, 'signed');
    assert.equal(ninthFetch.remainingOneTimeCount, 2);

    // H-08: Org invite single-use + revocation purges prekeys/WS/key
    const orgPriv = ed25519.utils.randomPrivateKey();
    const orgPkHex = bytesToHex(ed25519.getPublicKey(orgPriv));
    let orgClaim;
    for (let nonce = 0; ; nonce++) {
      const cand = {
        org: 'auditcorp',
        orgRootPkHex: orgPkHex,
        defaultPolicyTag: 'model-a',
        epoch: 1,
        powNonce: nonce,
      };
      const h = computeOrgRootHash(cand);
      if (hasLeadingZeroBits(h, 10)) {
        orgClaim = { ...cand, sigHex: bytesToHex(ed25519.sign(h, orgPriv)) };
        break;
      }
    }
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/org-claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(orgClaim),
        })
      ).status,
      200,
    );

    const invPriv = ed25519.utils.randomPrivateKey();
    const invPkHex = bytesToHex(ed25519.getPublicKey(invPriv));
    const emp1 = mineClaim('o:emp1@auditcorp', 8);
    const invExp = Date.now() + 3600_000;
    const grant2Sig = bytesToHex(
      ed25519.sign(
        blake3(
          utf8(
            computeOrgInviteV2Canonical(
              'o:emp1@auditcorp',
              invPkHex,
              orgPkHex,
              'model-a',
              '2',
              String(invExp),
            ),
          ),
        ),
        orgPriv,
      ),
    );
    const bind2Sig = bytesToHex(
      ed25519.sign(
        blake3(
          utf8(
            computeInviteBindV2Canonical(
              'o:emp1@auditcorp',
              emp1.claim.ed25519PkHex,
              invPkHex,
              '2',
              String(invExp),
            ),
          ),
        ),
        invPriv,
      ),
    );
    const emp1WithInv = {
      ...emp1.claim,
      orgRootPkHex: orgPkHex,
      orgCertSigHex: `invite2:${invPkHex}:2:${invExp}:${grant2Sig}:${bind2Sig}`,
    };
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(emp1WithInv),
        })
      ).status,
      200,
    );
    // Reusing same invite key for epoch 2 / rotated key fails (403)
    const reusePriv = ed25519.utils.randomPrivateKey();
    const reuseEdPk = ed25519.getPublicKey(reusePriv);
    let emp1ReuseClaim;
    for (let nonce = 0; ; nonce++) {
      const cand = {
        address: 'o:emp1@auditcorp',
        ed25519PkHex: bytesToHex(reuseEdPk),
        x25519PkHex: bytesToHex(crypto.randomBytes(32)),
        mlkem768PkHex: bytesToHex(crypto.randomBytes(1184)),
        mailboxTagHex: deriveMailboxTagHex(reuseEdPk),
        policyTag: 'model-a',
        epoch: 2,
        powNonce: nonce,
      };
      const h = computeClaimHash(cand);
      if (hasLeadingZeroBits(h, 8)) {
        emp1ReuseClaim = { ...cand, sigHex: bytesToHex(ed25519.sign(h, reusePriv)) };
        break;
      }
    }
    const bind2ReuseSig = bytesToHex(
      ed25519.sign(
        blake3(
          utf8(
            computeInviteBindV2Canonical(
              'o:emp1@auditcorp',
              emp1ReuseClaim.ed25519PkHex,
              invPkHex,
              '2',
              String(invExp),
            ),
          ),
        ),
        invPriv,
      ),
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ...emp1ReuseClaim,
            orgRootPkHex: orgPkHex,
            orgCertSigHex: `invite2:${invPkHex}:2:${invExp}:${grant2Sig}:${bind2ReuseSig}`,
          }),
        })
      ).status,
      403,
    );

    // Connect WS for emp1 then revoke emp1 -> WS closes & key blacklisted
    const wsUrl = baseUrl.replace('http://', 'ws://') + '/ws';
    const ws = new WebSocket(wsUrl);
    await new Promise((resolve) => ws.on('open', resolve));
    const subTs = Date.now();
    ws.send(
      JSON.stringify({
        action: 'subscribe',
        mailboxTagHex: emp1.mailboxTagHex,
        authPkHex: emp1.claim.ed25519PkHex,
        authTsMs: subTs,
        authSigHex: bytesToHex(
          ed25519.sign(
            computeRelayAuthDigest('ws_subscribe', emp1.mailboxTagHex, subTs, emp1.mailboxTagHex),
            emp1.priv,
          ),
        ),
      }),
    );
    await new Promise((resolve) =>
      ws.on('message', (d) => {
        if (JSON.parse(d.toString()).type === 'subscribed') resolve();
      }),
    );
    const wsClosedPromise = new Promise((resolve) => ws.on('close', (code) => resolve(code)));

    const revTs = Date.now();
    const revCanon = `FSMP-ORG-REVOKE-v1|o:emp1@auditcorp|${orgPkHex}|3|${emp1.claim.ed25519PkHex}|${revTs}`;
    const revRes = await fetch(`${baseUrl}/api/v1/ledger/org-revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        address: 'o:emp1@auditcorp',
        orgRootPkHex: orgPkHex,
        minValidEpoch: 3,
        revokedEd25519PkHex: emp1.claim.ed25519PkHex,
        timestampMs: revTs,
        sigHex: bytesToHex(ed25519.sign(blake3(utf8(revCanon)), orgPriv)),
      }),
    });
    assert.equal(revRes.status, 200);
    assert.equal((await revRes.json()).evicted, true);
    const wsCloseCode = await wsClosedPromise;
    assert.equal(wsCloseCode, 1008);
    assert.equal(storage.isMailboxKeyRevoked(emp1.claim.ed25519PkHex), true);

    // H-08 (wildcard * revocation): evicted key is STILL inserted into revoked_mailbox_keys and blocked on pull/live/ack/WS
    const empWild = mineClaim('o:empwild@auditcorp', 8);
    const wildCertDigest = blake3(
      utf8(
        computeOrgCertV2Canonical(
          'o:empwild@auditcorp',
          empWild.claim.ed25519PkHex,
          orgPkHex,
          'model-a',
          2,
          0,
        ),
      ),
    );
    const empWildClaim = {
      ...empWild.claim,
      orgRootPkHex: orgPkHex,
      orgCertSigHex: `cert2:2:0:${bytesToHex(ed25519.sign(wildCertDigest, orgPriv))}`,
    };
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/ledger/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(empWildClaim),
        })
      ).status,
      200,
    );
    const wildRevTs = Date.now();
    const wildRevCanon = `FSMP-ORG-REVOKE-v1|o:empwild@auditcorp|${orgPkHex}|2|*|${wildRevTs}`;
    const wildRevRes = await fetch(`${baseUrl}/api/v1/ledger/org-revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        address: 'o:empwild@auditcorp',
        orgRootPkHex: orgPkHex,
        minValidEpoch: 2,
        revokedEd25519PkHex: null,
        timestampMs: wildRevTs,
        sigHex: bytesToHex(ed25519.sign(blake3(utf8(wildRevCanon)), orgPriv)),
      }),
    });
    assert.equal(wildRevRes.status, 200);
    assert.equal((await wildRevRes.json()).evicted, true);
    assert.equal(storage.isMailboxKeyRevoked(empWild.claim.ed25519PkHex), true);

    const authHeadersFor = (action, scope) => {
      const ts = Date.now();
      return {
        'X-FSMP-Auth-Pk': empWild.claim.ed25519PkHex,
        'X-FSMP-Auth-Ts': String(ts),
        'X-FSMP-Auth-Sig': bytesToHex(
          ed25519.sign(
            computeRelayAuthDigest(action, empWild.mailboxTagHex, ts, scope),
            empWild.priv,
          ),
        ),
      };
    };
    const pullBlocked = await fetch(
      `${baseUrl}/api/v1/relay/pull/${empWild.mailboxTagHex}?after=0`,
      { headers: authHeadersFor('relay_pull', '0') },
    );
    assert.equal(pullBlocked.status, 403);
    const liveBlocked = await fetch(
      `${baseUrl}/api/v1/relay/live/${empWild.mailboxTagHex}?timeoutMs=1000`,
      { headers: authHeadersFor('relay_live', 'live') },
    );
    assert.equal(liveBlocked.status, 403);
    const ackBlocked = await fetch(`${baseUrl}/api/v1/relay/ack`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...authHeadersFor('relay_ack', '|'),
      },
      body: JSON.stringify({
        mailboxTagHex: empWild.mailboxTagHex,
        seqs: [],
        liveTokens: [],
      }),
    });
    assert.equal(ackBlocked.status, 403);

    const wsBlocked = new WebSocket(wsUrl);
    await new Promise((resolve) => wsBlocked.on('open', resolve));
    const wsBlockedMsg = await new Promise((resolve) => {
      wsBlocked.on('message', (d) => resolve(JSON.parse(d.toString())));
      const wsTs = Date.now();
      wsBlocked.send(
        JSON.stringify({
          action: 'subscribe',
          mailboxTagHex: empWild.mailboxTagHex,
          authPkHex: empWild.claim.ed25519PkHex,
          authTsMs: wsTs,
          authSigHex: bytesToHex(
            ed25519.sign(
              computeRelayAuthDigest(
                'ws_subscribe',
                empWild.mailboxTagHex,
                wsTs,
                empWild.mailboxTagHex,
              ),
              empWild.priv,
            ),
          ),
        }),
      );
    });
    assert.equal(wsBlockedMsg.type, 'error');
    assert.equal(wsBlockedMsg.code, 403);
    wsBlocked.close();

    // M-06 (/org CSP coherence): strict script-src 'self', zero inline script/handlers, valid /org/portal.js
    const orgPageRes = await fetch(`${baseUrl}/org`);
    assert.equal(orgPageRes.status, 200);
    const csp = orgPageRes.headers.get('content-security-policy') || '';
    const scriptSrcDirective = csp
      .split(';')
      .map((s) => s.trim())
      .find((s) => s.startsWith('script-src'));
    assert.ok(scriptSrcDirective);
    assert.equal(scriptSrcDirective, "script-src 'self'");
    assert.equal(scriptSrcDirective.includes("'unsafe-inline'"), false);

    const orgHtml = await orgPageRes.text();
    const scripts = [...orgHtml.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)];
    assert.equal(scripts.length, 1);
    assert.match(scripts[0][1], /\bsrc=["']\/org\/portal\.js["']/);
    assert.equal(scripts[0][2].trim(), '');
    assert.equal(/\s+on[a-z]+\s*=/i.test(orgHtml), false);

    const portalJsRes = await fetch(`${baseUrl}/org/portal.js`);
    assert.equal(portalJsRes.status, 200);
    const portalJs = await portalJsRes.text();
    const vm = await import('node:vm');
    new vm.Script(portalJs);
    for (const btnId of [
      'btnFound',
      'btnUnlock',
      'btnRecover',
      'btnDownloadAllShares',
      'btnCreateInvite',
      'btnCreatePreconfigured',
      'btnCheckLedger',
      'btnVerifyDns',
      'btnRevokeMailbox',
    ]) {
      assert.ok(orgHtml.includes(`id="${btnId}"`), `missing ${btnId} in /org HTML`);
      assert.ok(portalJs.includes(`'${btnId}'`), `missing ${btnId} in /org/portal.js`);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
