import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import test from 'node:test';
import vm from 'node:vm';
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
  computeDomainDnsDigest,
  computeFrameStampHash,
  computeInviteBindV2Canonical,
  computeOrgCertV2Canonical,
  computeOrgInviteV2Canonical,
  computePrekeyDigest,
  computeRelayAuthDigest,
  concatBytes,
  deriveDomainTag4,
  deriveMailboxTagHex,
  deriveSovereignDomain,
  hasLeadingZeroBits,
  hrwRankRelays,
  isPrivateOrLoopbackIp,
  isReservedDomainSkeleton,
  labelSkeleton,
  mineAndSignDomainRootClaim,
  signCdsGenesisBind,
  utf8,
  verifyEd25519Strict,
  verifyKtConsistencyProof,
  verifyKtInclusionProof,
  verifyKtSth,
  verifyMerkleProof,
} from '../src/crypto.js';
import {
  BOOTSTRAP_SEED_SLOT_CAPACITY,
  DEFAULT_BOOTSTRAP_RELAYS,
  createFsmpRelayServer,
  selectSmallWorldPeers,
} from '../src/server.js';

function relayAuthHeaders(priv, ed25519PkHex, action, mailboxTagHex, scope = '', tsMs = Date.now()) {
  const digest = computeRelayAuthDigest(action, mailboxTagHex, tsMs, scope);
  const sigHex = bytesToHex(ed25519.sign(digest, priv));
  return {
    'X-FSMP-Auth-Pk': ed25519PkHex,
    'X-FSMP-Auth-Ts': String(tsMs),
    'X-FSMP-Auth-Sig': sigHex,
  };
}

function mineSovereignDomain(
  baseOrFqdn,
  {
    priv = ed25519.utils.randomPrivateKey(),
    mode = 'open',
    defaultPolicyTag = 'model-a',
    originRelayPkHex = bytesToHex(ed25519.getPublicKey(ed25519.utils.randomPrivateKey())),
    epoch = 1,
    createdAtMs = Date.now(),
    powBits = 10,
  } = {},
) {
  const domainPkBytes = ed25519.getPublicKey(priv);
  const domainPkHex = bytesToHex(domainPkBytes);
  const clean = String(baseOrFqdn).trim().toLowerCase().replace(/\.fsmp$/, '');
  const domain = clean.includes('.') ? clean : deriveSovereignDomain(clean, domainPkBytes);
  const domainClaim = mineAndSignDomainRootClaim({
    domain,
    domainSk: priv,
    mode,
    defaultPolicyTag,
    originRelayPkHex,
    epoch,
    createdAtMs,
    difficultyBits: powBits,
  });
  return { priv, domainPkHex, domain, domainClaim };
}

function mineClaim(
  address,
  powBits,
  {
    priv = ed25519.utils.randomPrivateKey(),
    epoch = 1,
    policyTag = 'model-a',
    prevSk = null,
    cdsBindSigner = null,
    orgSigner = null,
  } = {},
) {
  const edPk = ed25519.getPublicKey(priv);
  const ed25519PkHex = bytesToHex(edPk);
  const xPk = crypto.randomBytes(32);
  const mlPk = crypto.randomBytes(1184);
  const mailboxTag = blake3(concatBytes([utf8('FSMP-MBOX-TAG-v1'), edPk]));
  const prevPkHex = prevSk ? bytesToHex(ed25519.getPublicKey(prevSk)) : '';

  const base = {
    address,
    ed25519PkHex,
    x25519PkHex: bytesToHex(xPk),
    mlkem768PkHex: bytesToHex(mlPk),
    mailboxTagHex: bytesToHex(mailboxTag),
    policyTag,
    epoch,
    prevPkHex,
    powNonce: 0,
  };

  for (let nonce = 0; ; nonce++) {
    const candidate = { ...base, powNonce: nonce };
    const hash = computeClaimHash(candidate);
    if (hasLeadingZeroBits(hash, powBits)) {
      const claim = { ...candidate, sigHex: bytesToHex(ed25519.sign(hash, priv)) };
      if (cdsBindSigner) {
        claim.domainPkHex = cdsBindSigner.domainPkHex;
        claim.cdsBindSigHex = signCdsGenesisBind(cdsBindSigner.priv, address, ed25519PkHex);
      }
      if (prevSk) {
        claim.prevSigHex = bytesToHex(ed25519.sign(hash, prevSk));
      }
      if (orgSigner) {
        const certDigest = blake3(
          utf8(
            computeOrgCertV2Canonical(
              address,
              ed25519PkHex,
              orgSigner.domainPkHex,
              claim.policyTag,
              epoch,
              0,
            ),
          ),
        );
        claim.domainPkHex = orgSigner.domainPkHex;
        claim.orgCertSigHex = `cert2:${epoch}:0:${bytesToHex(ed25519.sign(certDigest, orgSigner.priv))}`;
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

test('FSMP v0.9 Core: Sovereign .fsmp domains, brand guard, 1-Relay-1-CDS, open self-rotation, redirect, FSMP02, passes, blobs & ZK', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-v09-core-'));
  const mockDnsTxt = new Map();
  const { server } = createFsmpRelayServer({
    dataDir: tmpDir,
    claimPowBits: 8,
    domainPowBits: 10,
    stampPowBits: 8,
    cdsBaseName: 'celeste',
    cdsSeedHex: '44'.repeat(32),
    domainProbationMs: 0,
    trustProxy: true,
    dnsTxtResolver: async (d) => {
      if (mockDnsTxt.has(d)) return [[mockDnsTxt.get(d)]];
      throw new Error('ENOTFOUND');
    },
    wellKnownFetcher: async () => null,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  try {
    // 1. Health exposes v0.9.2 & open-domain catalog returns active local CDS domain
    const h = await (await fetch(`${baseUrl}/health`)).json();
    assert.equal(h.version, '0.9.2');
    assert.ok(h.localCdsDomain?.startsWith('celeste-'));

    const domListRes = await fetch(`${baseUrl}/api/v1/cds/domains?mode=open&status=active`);
    assert.equal(domListRes.status, 200);
    const domList = await domListRes.json();
    assert.equal(domList.domains.length, 1);
    const celesteDom = domList.domains[0].domain;
    assert.equal(celesteDom, h.localCdsDomain);

    // Verify deterministic 4-char base32 tag matches domainPkHex
    const expectedTag4 = deriveDomainTag4(domList.domains[0].domainPkHex);
    assert.equal(celesteDom, `celeste-${expectedTag4}`);

    // 2. Reserved brand skeleton guard blocks exact & homoglyph spoofs (gmail, google, un1cred1t, p0ste)
    assert.equal(isReservedDomainSkeleton(labelSkeleton('gmail')), true);
    assert.equal(isReservedDomainSkeleton(labelSkeleton('un1cred1t')), true);
    assert.equal(isReservedDomainSkeleton(labelSkeleton('vvhatsapp')), true);
    assert.equal(isReservedDomainSkeleton(labelSkeleton('celeste')), false);

    const fakeOriginPriv = ed25519.utils.randomPrivateKey();
    const fakeOriginPkHex = bytesToHex(ed25519.getPublicKey(fakeOriginPriv));
    const brandPk = ed25519.getPublicKey(ed25519.utils.randomPrivateKey());
    const un1Tag4 = deriveDomainTag4(brandPk);
    const brandSpoofRes = await fetch(`${baseUrl}/api/v1/cds/domain-claim`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '198.51.100.10',
      },
      body: JSON.stringify({
        domain: `un1cred1t-${un1Tag4}`,
        domainPkHex: bytesToHex(brandPk),
        mode: 'open',
        defaultPolicyTag: 'model-a',
        originRelayPkHex: fakeOriginPkHex,
        epoch: 1,
        createdAtMs: Date.now(),
        powNonce: 0,
        sigHex: '00'.repeat(64),
      }),
    });
    assert.equal(brandSpoofRes.status, 403);

    // 3. 1-Relay-1-CDS: local relay already sponsors celeste-<tag4>, cannot sponsor a second sovereign domain
    const secondDom = mineSovereignDomain('stellanova', {
      mode: 'open',
      originRelayPkHex: h.relayKtPkHex,
      powBits: 10,
    });
    const oneRelayRes = await fetch(`${baseUrl}/api/v1/cds/domain-claim`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '198.51.100.11',
      },
      body: JSON.stringify(secondDom.domainClaim),
    });
    assert.equal(oneRelayRes.status, 409);

    // Register external org DNS-anchored domain (sovereign org is rejected under ADR-0002)
    const acmeOrg = mineSovereignDomain('acme.example', {
      mode: 'org',
      powBits: 10,
    });
    const acmeDnsSig = bytesToHex(
      ed25519.sign(computeDomainDnsDigest('acme.example', acmeOrg.domainPkHex, 'org'), acmeOrg.priv),
    );
    mockDnsTxt.set(
      'acme.example',
      `v=fsmp1; domain=acme.example; mode=org; pk=${acmeOrg.domainPkHex}; sig=${acmeDnsSig}`,
    );
    const acmeRes = await fetch(`${baseUrl}/api/v1/cds/domain-claim`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '198.51.100.12',
      },
      body: JSON.stringify(acmeOrg.domainClaim),
    });
    assert.equal(acmeRes.status, 200);

    // 4. Open-domain onboarding: alice binds epoch 1 via /api/v1/cds/bind -> /api/v1/cds/claim
    const alice = mineClaim(`alice@${celesteDom}.fsmp`, 8);
    // Reject epoch=1 without cdsBindSigHex if posted with skip? Wait: local /cds/claim auto-binds if local CDS;
    // test explicit /api/v1/cds/bind endpoint and full Merkle + KT inclusion proof!
    const bindRes = await fetch(`${baseUrl}/api/v1/cds/bind`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(alice.claim),
    });
    assert.equal(bindRes.status, 200);
    const bindJson = await bindRes.json();
    assert.ok(bindJson.cdsBindSigHex);
    alice.claim.domainPkHex = bindJson.domainPkHex;
    alice.claim.cdsBindSigHex = bindJson.cdsBindSigHex;

    const regA = await fetch(`${baseUrl}/api/v1/cds/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(alice.claim),
    });
    assert.equal(regA.status, 200);
    const bodyA = await regA.json();
    assert.equal(verifyMerkleProof(alice.claim.address, bodyA.claimHashHex, bodyA.proof), true);
    verifyKtSth(bodyA.sth);
    verifyKtInclusionProof(bodyA.ktProof, bodyA.sth);

    // Forbidden custodial revocation on open domain returns 403 even with a valid founder signature!
    const celesteSk = blake3(
      concatBytes([utf8('FSMP-DOMAIN-ROOT-SK-v2'), Buffer.from('44'.repeat(32), 'hex')]),
    );
    const openRevTs = Date.now();
    const openRevCanon = `FSMP-ORG-REVOKE-v1|${alice.claim.address}|${bindJson.domainPkHex}|2|*|${openRevTs}`;
    const openRevAttempt = await fetch(`${baseUrl}/api/v1/cds/org-revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        address: alice.claim.address,
        domainPkHex: bindJson.domainPkHex,
        minValidEpoch: 2,
        timestampMs: openRevTs,
        sigHex: bytesToHex(ed25519.sign(blake3(utf8(openRevCanon)), celesteSk)),
      }),
    });
    assert.equal(openRevAttempt.status, 403);

    // 5. Self-sovereign epoch=2 rotation signed by Alice's old key (attacker/CDS cannot forge prevSigHex)
    const aliceNewPriv = ed25519.utils.randomPrivateKey();
    const attackerPriv = ed25519.utils.randomPrivateKey();
    const rogueRot = mineClaim(`alice@${celesteDom}.fsmp`, 8, {
      priv: aliceNewPriv,
      epoch: 2,
      prevSk: attackerPriv,
    });
    const rogueRotRes = await fetch(`${baseUrl}/api/v1/cds/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(rogueRot.claim),
    });
    assert.equal(rogueRotRes.status, 409);

    const aliceEpoch2 = mineClaim(`alice@${celesteDom}.fsmp`, 8, {
      priv: aliceNewPriv,
      epoch: 2,
      prevSk: alice.priv,
    });
    const rotOkRes = await fetch(`${baseUrl}/api/v1/cds/claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(aliceEpoch2.claim),
    });
    assert.equal(rotOkRes.status, 200);

    // 6. Self-sovereign AddressRedirect from alice@celeste -> alice@lince (open domain)
    const linceDom = mineSovereignDomain('lince', { mode: 'open', powBits: 10 });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/domain-claim`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Forwarded-For': '198.51.100.13',
          },
          body: JSON.stringify(linceDom.domainClaim),
        })
      ).status,
      200,
    );
    const linceAlice = mineClaim(`alice.new@${linceDom.domain}.fsmp`, 8, {
      cdsBindSigner: linceDom,
    });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(linceAlice.claim),
        })
      ).status,
      200,
    );
    const redirTs = Date.now();
    const redirCanon = `FSMP-REDIRECT-v1|${alice.claim.address}|${linceAlice.claim.address}|${aliceEpoch2.ed25519PkHex}|${linceAlice.ed25519PkHex}|${redirTs}`;
    const redirDigest = blake3(utf8(redirCanon));
    const redirRes = await fetch(`${baseUrl}/api/v1/cds/redirect`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        oldAddress: alice.claim.address,
        newAddress: linceAlice.claim.address,
        oldPkHex: aliceEpoch2.ed25519PkHex,
        newPkHex: linceAlice.ed25519PkHex,
        timestampMs: redirTs,
        oldSigHex: bytesToHex(ed25519.sign(redirDigest, aliceNewPriv)),
        newSigHex: bytesToHex(ed25519.sign(redirDigest, linceAlice.priv)),
      }),
    });
    assert.equal(redirRes.status, 200);
    const resolvedRedir = await (
      await fetch(`${baseUrl}/api/v1/cds/resolve/` + encodeURIComponent(alice.claim.address))
    ).json();
    assert.equal(resolvedRedir.redirect?.newAddress, linceAlice.claim.address);

    // 7. Register bob@<acme>.fsmp + k-anonymous per-domain prefix bucket lookup + FSMP02 + passes + blobs
    const unauthorized = mineClaim(`hacker@${acmeOrg.domain}.fsmp`, 8);
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(unauthorized.claim),
        })
      ).status,
      403,
    );

    const bob = mineClaim(`bob@${acmeOrg.domain}.fsmp`, 8, { orgSigner: acmeOrg });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(bob.claim),
        })
      ).status,
      200,
    );

    const bobPrefix4 = bytesToHex(blake3(utf8(bob.claim.address))).slice(0, 4);
    const bucketRes = await fetch(
      `${baseUrl}/api/v1/cds/domain/${encodeURIComponent(acmeOrg.domain)}/bucket/${bobPrefix4}`,
    );
    assert.equal(bucketRes.status, 200);
    const bucket = await bucketRes.json();
    const bobEntry = bucket.entries.find((e) => e.claim.address === bob.claim.address);
    assert.ok(bobEntry);
    assert.equal(verifyMerkleProof(bob.claim.address, bobEntry.claimHashHex, bobEntry.proof), true);

    // Reject non-4096-byte frame, reject zero-PoW frame, accept valid PoW & cover traffic
    assert.equal(
      (await fetch(`${baseUrl}/api/v1/relay/frame`, { method: 'POST', body: new Uint8Array(123) })).status,
      400,
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/relay/frame`, {
          method: 'POST',
          body: buildFrame({ mailboxTag: bob.mailboxTag, payloadText: 'no-pow', stampBits: 0 }),
        })
      ).status,
      402,
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/relay/frame`, {
          method: 'POST',
          body: buildFrame({ mailboxTag: bob.mailboxTag, payloadText: 'opaque-sealed-payload', stampBits: 8 }),
        })
      ).status,
      202,
    );
    const coverRes = await fetch(`${baseUrl}/api/v1/relay/frame`, {
      method: 'POST',
      body: buildFrame({
        mailboxTag: blake3(utf8('unlinkable-decoy-cover-tag')),
        payloadText: 'dummy-cover',
        stampBits: 8,
      }),
    });
    assert.equal(coverRes.status, 202);
    assert.equal('coverTraffic' in (await coverRes.json()), false);

    // Blind contact pass: register, deliver once, replay 402
    const passToken = crypto.randomBytes(32);
    const passCommitHex = bytesToHex(blake3(passToken));
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/passes/register`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...relayAuthHeaders(
              bob.priv,
              bob.ed25519PkHex,
              'passes_register',
              bob.mailboxTagHex,
              bytesToHex(blake3(utf8(passCommitHex))),
            ),
          },
          body: JSON.stringify({ mailboxTagHex: bob.mailboxTagHex, commitmentsHex: [passCommitHex] }),
        })
      ).status,
      200,
    );
    const passFrame = buildFrame({
      mailboxTag: bob.mailboxTag,
      blindPass: passToken,
      payloadText: 'instant-pass-delivery',
      stampBits: 0,
    });
    assert.equal((await fetch(`${baseUrl}/api/v1/relay/frame`, { method: 'POST', body: passFrame })).status, 202);
    assert.equal((await fetch(`${baseUrl}/api/v1/relay/frame`, { method: 'POST', body: passFrame })).status, 402);

    const pullJson = await (
      await fetch(`${baseUrl}/api/v1/relay/pull/${bob.mailboxTagHex}`, {
        headers: relayAuthHeaders(bob.priv, bob.ed25519PkHex, 'relay_pull', bob.mailboxTagHex, '0'),
      })
    ).json();
    assert.equal(pullJson.frames.length, 2);

    // Uniform 256 KiB blob upload & retrieval
    const blob = crypto.randomBytes(BLOB_CHUNK_SIZE);
    const locator = blake3(blob);
    let blobNonce = 0n;
    while (!hasLeadingZeroBits(computeBlobStampHash(locator, blobNonce), 8)) blobNonce++;
    const blobUp = await fetch(`${baseUrl}/api/v1/blobs`, {
      method: 'POST',
      headers: { 'X-FSMP-Blob-Nonce': blobNonce.toString() },
      body: blob,
    });
    assert.equal(blobUp.status, 201);
    const blobMeta = await blobUp.json();
    const downloaded = new Uint8Array(
      await (await fetch(`${baseUrl}/api/v1/blobs/${blobMeta.locatorId}`)).arrayBuffer(),
    );
    assert.equal(Buffer.compare(blob, downloaded), 0);

    // SQLite Zero-Knowledge invariant
    const dbRaw = fs.readFileSync(path.join(tmpDir, 'relay.sqlite'));
    assert.equal(dbRaw.includes(Buffer.from('opaque-sealed-payload')), false);
    assert.equal(dbRaw.includes(Buffer.from('instant-pass-delivery')), false);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('FSMP v0.9 Lifecycle & HRW Sync: Probation -> Active -> Frozen (rotations allowed) / Tombstoned, /24 Sybil collapse & Conflict Logging', async () => {
  // Verify HRW collapses multiple relays sharing the same /24 IPv4 prefix
  const candidates = [
    { url: 'https://sybil-1.example', relayPkHex: '01'.repeat(32), subnetKey: 'ipv4:198.51.100.0/24' },
    { url: 'https://sybil-2.example', relayPkHex: '02'.repeat(32), subnetKey: 'ipv4:198.51.100.0/24' },
    { url: 'https://sybil-3.example', relayPkHex: '03'.repeat(32), subnetKey: 'ipv4:198.51.100.0/24' },
    { url: 'https://indep-a.example', relayPkHex: '04'.repeat(32), subnetKey: 'ipv4:203.0.113.0/24' },
    { url: 'https://indep-b.example', relayPkHex: '05'.repeat(32), subnetKey: 'ipv4:192.0.2.0/24' },
  ];
  const ranked = hrwRankRelays('FSMP-MIRROR-v1', 'celeste-abcd', candidates, 5, false);
  assert.equal(ranked.length, 3);
  const subnetSet = new Set(ranked.map((r) => r.subnetKey));
  assert.equal(subnetSet.size, 3);

  const dirA = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-v09-life-a-'));
  const dirB = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-v09-life-b-'));

  const relayA = createFsmpRelayServer({
    dataDir: dirA,
    claimPowBits: 8,
    domainPowBits: 10,
    stampPowBits: 8,
    maxFramesPerMailbox: 2,
    allowPrivatePeers: true,
    domainProbationMs: 250,
    freezeOfflineMs: 450,
    emptyPruneMs: 550,
    trustProxy: true,
  });
  await new Promise((resolve) => relayA.server.listen(0, '127.0.0.1', resolve));
  const urlA = `http://127.0.0.1:${relayA.server.address().port}`;

  const relayB = createFsmpRelayServer({
    dataDir: dirB,
    claimPowBits: 8,
    domainPowBits: 10,
    stampPowBits: 8,
    peers: [urlA],
    allowPrivatePeers: true,
    domainProbationMs: 0,
  });
  await new Promise((resolve) => relayB.server.listen(0, '127.0.0.1', resolve));
  const urlB = `http://127.0.0.1:${relayB.server.address().port}`;

  try {
    // 1. Register an open domain NOT sponsored locally -> starts in 'probation'
    const alphaDom = mineSovereignDomain('alpha', { mode: 'open', powBits: 10 });
    const regAlpha = await fetch(`${urlA}/api/v1/cds/domain-claim`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-For': '198.51.100.20',
      },
      body: JSON.stringify(alphaDom.domainClaim),
    });
    assert.equal(regAlpha.status, 200);
    assert.equal((await regAlpha.json()).status, 'probation');

    // Genesis mailbox rejected while domain in probation (pre-mined before domain claim so timing stays deterministic)
    const user1 = mineClaim(`u1@${alphaDom.domain}.fsmp`, 8, { cdsBindSigner: alphaDom });
    assert.equal(
      (
        await fetch(`${urlA}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(user1.claim),
        })
      ).status,
      403,
    );

    // Wait past domainProbationMs -> transitions to 'active', genesis succeeds
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(
      (
        await fetch(`${urlA}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(user1.claim),
        })
      ).status,
      200,
    );

    // Sync relayB from relayA -> identical domain Merkle root
    await fetch(`${urlA}/api/v1/peers/announce`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: urlB }),
    });
    await relayB.syncWithPeersOnce();
    const resB = await (
      await fetch(`${urlB}/api/v1/cds/resolve/` + encodeURIComponent(user1.claim.address))
    ).json();
    assert.equal(resB.claim.ed25519PkHex, user1.ed25519PkHex);

    // Split-brain conflict on relayB: two different keys claiming the same DNS domain -> 409 + logged in /cds/conflicts!
    const splitDom1 = mineSovereignDomain('split.example', { mode: 'org', powBits: 10 });
    const splitDom2 = mineSovereignDomain('split.example', { mode: 'org', powBits: 10 });
    assert.equal(
      (
        await fetch(`${urlB}/api/v1/cds/domain-claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(splitDom1.domainClaim),
        })
      ).status,
      200,
    );
    const hijackRes = await fetch(`${urlB}/api/v1/cds/domain-claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(splitDom2.domainClaim),
    });
    assert.equal(hijackRes.status, 409);
    const conflictsJson = await (await fetch(`${urlB}/api/v1/cds/conflicts`)).json();
    assert.ok(conflictsJson.conflicts.some((c) => c.conflictType === 'domain_split' && c.domain === 'split.example'));

    // Also register an empty sovereign domain beta that will have 0 mailboxes -> tombstoned permanently!
    const betaDom = mineSovereignDomain('beta', { mode: 'open', powBits: 10 });
    assert.equal(
      (
        await fetch(`${urlA}/api/v1/cds/domain-claim`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Forwarded-For': '198.51.100.21',
          },
          body: JSON.stringify(betaDom.domainClaim),
        })
      ).status,
      200,
    );

    // Wait past freezeOfflineMs (450ms) and emptyPruneMs (550ms) without any origin relay heartbeat
    await new Promise((r) => setTimeout(r, 620));
    const domAlphaAfter = await (
      await fetch(`${urlA}/api/v1/cds/domain/${encodeURIComponent(alphaDom.domain)}`)
    ).json();
    assert.equal(domAlphaAfter.status, 'frozen');

    // New epoch=1 user rejected on FROZEN domain
    const blockedUser2 = mineClaim(`u2@${alphaDom.domain}.fsmp`, 8, { cdsBindSigner: alphaDom });
    assert.equal(
      (
        await fetch(`${urlA}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(blockedUser2.claim),
        })
      ).status,
      403,
    );

    // Existing user u1 rotates key (epoch=2) while domain is FROZEN -> succeeds!
    const user1NewPriv = ed25519.utils.randomPrivateKey();
    const user1Rot = mineClaim(`u1@${alphaDom.domain}.fsmp`, 8, {
      priv: user1NewPriv,
      epoch: 2,
      prevSk: user1.priv,
    });
    assert.equal(
      (
        await fetch(`${urlA}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(user1Rot.claim),
        })
      ).status,
      200,
    );

    // Empty beta domain was tombstoned -> 404 on lookup AND 409 on re-registration attempt
    assert.equal(
      (await fetch(`${urlA}/api/v1/cds/domain/${encodeURIComponent(betaDom.domain)}`)).status,
      404,
    );
    assert.equal(
      (
        await fetch(`${urlA}/api/v1/cds/domain-claim`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-Forwarded-For': '198.51.100.22',
          },
          body: JSON.stringify(betaDom.domainClaim),
        })
      ).status,
      409,
    );
  } finally {
    await new Promise((resolve) => relayB.server.close(resolve));
    await new Promise((resolve) => relayA.server.close(resolve));
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});

test('FSMP v0.9 Enterprise, KT Consistency, Anti-DoS, Live Cut-Through, Prekeys & Security Regressions', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-v09-sec-'));
  const dnsOrgPriv = ed25519.utils.randomPrivateKey();
  const dnsOrgPkHex = bytesToHex(ed25519.getPublicKey(dnsOrgPriv));
  const dnsSigHex = bytesToHex(
    ed25519.sign(computeDomainDnsDigest('acme.example', dnsOrgPkHex, 'org'), dnsOrgPriv),
  );
  let allowDnsAnchor = false;
  let allowWellKnown = false;
  const escrowPriv = ed25519.utils.randomPrivateKey();
  const escrowPkHex = bytesToHex(ed25519.getPublicKey(escrowPriv));
  const escrowDnsSigHex = bytesToHex(
    ed25519.sign(computeDomainDnsDigest('escrow.example', escrowPkHex, 'org'), escrowPriv),
  );

  const { server, storage } = createFsmpRelayServer({
    dataDir: dir,
    claimPowBits: 8,
    domainPowBits: 10,
    stampPowBits: 8,
    trustProxy: true,
    rateLimitPer10s: 0,
    maxFramesPerMailbox: 8,
    maxPowFramesPerMailbox: 2,
    maxTotalFrames: 4,
    maxStreamsPerIp: 2,
    allowPrivatePeers: false,
    requireInitialSetup: false,
    domainProbationMs: 0,
    dnsTxtResolver: async (domain) => {
      if (domain === 'escrow.example') {
        return [[`v=fsmp1; domain=escrow.example; mode=org; pk=${escrowPkHex}; sig=${escrowDnsSigHex}`]];
      }
      if (domain === 'acme.example' && allowDnsAnchor) {
        return [[`v=fsmp1; domain=acme.example; mode=org; pk=${dnsOrgPkHex}; sig=${dnsSigHex}`]];
      }
      throw new Error('ENOTFOUND');
    },
    wellKnownFetcher: async (domain) => {
      if (domain === 'acme.example' && allowWellKnown) {
        return { domain: 'acme.example', domainPkHex: dnsOrgPkHex, mode: 'org', sigHex: dnsSigHex };
      }
      return null;
    },
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const wsUrl = `ws://127.0.0.1:${server.address().port}/ws`;

  try {
    // 1. Strict Ed25519 + SSRF checks
    for (const blocked of ['::1', '64:ff9b::127.0.0.1', '100.64.0.1', 'fe80::1%eth0']) {
      assert.equal(isPrivateOrLoopbackIp(blocked), true);
    }
    assert.equal(isPrivateOrLoopbackIp('8.8.8.8'), false);

    const smallOrderSig = new Uint8Array(64);
    smallOrderSig[0] = 1;
    const smallOrderPk = new Uint8Array(32);
    smallOrderPk[0] = 1;
    assert.equal(verifyEd25519Strict(smallOrderSig, blake3(utf8('strict')), smallOrderPk), false);

    // 2. Enterprise Model B domain (DNS-anchored) + invite2 single-use + wildcard revocation + pull/live/ack/WS block
    const escrowDom = mineSovereignDomain('escrow.example', {
      priv: escrowPriv,
      mode: 'org',
      defaultPolicyTag: `model-b:3-of-5:${bytesToHex(crypto.randomBytes(32))}:${bytesToHex(crypto.randomBytes(1184))}`,
      powBits: 10,
    });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/domain-claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.30' },
          body: JSON.stringify(escrowDom.domainClaim),
        })
      ).status,
      200,
    );

    const bobPriv = ed25519.utils.randomPrivateKey();
    const badDowngrade = mineClaim(`bob@${escrowDom.domain}.fsmp`, 8, {
      priv: bobPriv,
      policyTag: 'model-a',
      orgSigner: escrowDom,
    });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(badDowngrade.claim),
        })
      ).status,
      403,
    );

    const modelBTag = escrowDom.domainClaim.defaultPolicyTag;
    const goodBob = mineClaim(`bob@${escrowDom.domain}.fsmp`, 8, {
      priv: bobPriv,
      policyTag: modelBTag,
      orgSigner: escrowDom,
    });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(goodBob.claim),
        })
      ).status,
      200,
    );

    // Revoke bob & check evicted key blocked
    const tsRev = Date.now();
    const revCanon = `FSMP-ORG-REVOKE-v1|${goodBob.claim.address}|${escrowDom.domainPkHex}|2|*|${tsRev}`;
    const revRes = await fetch(`${baseUrl}/api/v1/cds/org-revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        address: goodBob.claim.address,
        domainPkHex: escrowDom.domainPkHex,
        minValidEpoch: 2,
        timestampMs: tsRev,
        sigHex: bytesToHex(ed25519.sign(blake3(utf8(revCanon)), escrowDom.priv)),
      }),
    });
    assert.equal(revRes.status, 200);
    assert.equal((await revRes.json()).evicted, true);
    assert.equal(storage.isMailboxKeyRevoked(goodBob.ed25519PkHex), true);
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/relay/pull/${goodBob.mailboxTagHex}?after=0`, {
          headers: relayAuthHeaders(goodBob.priv, goodBob.ed25519PkHex, 'relay_pull', goodBob.mailboxTagHex, '0'),
        })
      ).status,
      403,
    );

    // Invite2 single-use enforcement
    const invPriv = ed25519.utils.randomPrivateKey();
    const invPkHex = bytesToHex(ed25519.getPublicKey(invPriv));
    const emp = mineClaim(`emp@${escrowDom.domain}.fsmp`, 8, { policyTag: modelBTag });
    const invExp = Date.now() + 3_600_000;
    const grantSig = bytesToHex(
      ed25519.sign(
        blake3(
          utf8(
            computeOrgInviteV2Canonical(
              emp.claim.address,
              invPkHex,
              escrowDom.domainPkHex,
              modelBTag,
              2,
              invExp,
            ),
          ),
        ),
        escrowDom.priv,
      ),
    );
    const bindSig = bytesToHex(
      ed25519.sign(
        blake3(
          utf8(computeInviteBindV2Canonical(emp.claim.address, emp.ed25519PkHex, invPkHex, 2, invExp)),
        ),
        invPriv,
      ),
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ...emp.claim,
            domainPkHex: escrowDom.domainPkHex,
            orgCertSigHex: `invite2:${invPkHex}:2:${invExp}:${grantSig}:${bindSig}`,
          }),
        })
      ).status,
      200,
    );
    // Reuse fails 403
    const emp2 = mineClaim(`emp@${escrowDom.domain}.fsmp`, 8, { epoch: 2, policyTag: modelBTag });
    const bindSig2 = bytesToHex(
      ed25519.sign(
        blake3(
          utf8(computeInviteBindV2Canonical(emp2.claim.address, emp2.ed25519PkHex, invPkHex, 2, invExp)),
        ),
        invPriv,
      ),
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            ...emp2.claim,
            domainPkHex: escrowDom.domainPkHex,
            orgCertSigHex: `invite2:${invPkHex}:2:${invExp}:${grantSig}:${bindSig2}`,
          }),
        })
      ).status,
      403,
    );

    // 3. DNS-anchored <fqdn>.fsmp verification + KT consistency proof across growing domain tree
    const dnsDom = mineSovereignDomain('acme.example', {
      priv: dnsOrgPriv,
      mode: 'org',
      powBits: 10,
    });
    const pendRes = await fetch(`${baseUrl}/api/v1/cds/domain-claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': '198.51.100.31' },
      body: JSON.stringify(dnsDom.domainClaim),
    });
    assert.equal(pendRes.status, 200);
    assert.equal((await pendRes.json()).status, 'pending-dns');

    allowDnsAnchor = true;
    // DNS TXT alone MUST succeed even when wellKnownFetcher returns null!
    const verRes = await fetch(`${baseUrl}/api/v1/cds/domain-verify-dns`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: 'acme.example' }),
    });
    assert.equal(verRes.status, 200);
    const verJson = await verRes.json();
    assert.equal(verJson.anchorTier, 'dns-verified');
    assert.equal(verJson.method, 'dns-txt');

    // Optional .well-known upgrades audit method to dns-txt+well-known
    allowWellKnown = true;
    const verRes2 = await fetch(`${baseUrl}/api/v1/cds/domain-verify-dns`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain: 'acme.example' }),
    });
    assert.equal(verRes2.status, 200);
    assert.equal((await verRes2.json()).method, 'dns-txt+well-known');

    const dnsAlice = mineClaim('alice@acme.example.fsmp', 8, { orgSigner: dnsDom });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(dnsAlice.claim),
        })
      ).status,
      200,
    );
    const sth1 = await (
      await fetch(`${baseUrl}/api/v1/cds/domain/acme.example/kt/sth`)
    ).json();
    verifyKtSth(sth1);

    const dnsBob = mineClaim('bob@acme.example.fsmp', 8, { orgSigner: dnsDom });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(dnsBob.claim),
        })
      ).status,
      200,
    );
    const sth2 = await (
      await fetch(`${baseUrl}/api/v1/cds/domain/acme.example/kt/sth`)
    ).json();
    assert.ok(sth2.treeSize > sth1.treeSize);
    const cons = await (
      await fetch(
        `${baseUrl}/api/v1/cds/domain/acme.example/kt/consistency?from=${sth1.treeSize}&to=${sth2.treeSize}`,
      )
    ).json();
    verifyKtConsistencyProof(sth1.treeSize, sth2.treeSize, sth1.rootHex, sth2.rootHex, cons.proof);

    // 4. Third-party cannot register passes for another mailbox (401)
    const passTok = crypto.randomBytes(32);
    const commitHex = bytesToHex(blake3(passTok));
    const scopePass = bytesToHex(blake3(utf8(commitHex)));
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/passes/register`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...relayAuthHeaders(emp.priv, emp.ed25519PkHex, 'passes_register', dnsAlice.mailboxTagHex, scopePass),
          },
          body: JSON.stringify({ mailboxTagHex: dnsAlice.mailboxTagHex, commitmentsHex: [commitHex] }),
        })
      ).status,
      401,
    );

    // 5. Confusable address guard within domain (alice.acme vs alice_acme)
    const lookalike = mineClaim('alice_acme@acme.example.fsmp', 8, { orgSigner: dnsDom });
    const orig = mineClaim('alice.acme@acme.example.fsmp', 8, { orgSigner: dnsDom });
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(orig.claim),
        })
      ).status,
      200,
    );
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/cds/claim`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(lookalike.claim),
        })
      ).status,
      409,
    );

    // 6. Zero-Disk Live Cut-Through + SSRF block + WS auth + /org CSP checks
    const liveReqPromise = fetch(`${baseUrl}/api/v1/relay/live/${dnsAlice.mailboxTagHex}?timeoutMs=5000`, {
      headers: relayAuthHeaders(dnsAlice.priv, dnsAlice.ed25519PkHex, 'relay_live', dnsAlice.mailboxTagHex, 'live'),
    });
    await new Promise((r) => setTimeout(r, 80));
    const sendLivePromise = fetch(`${baseUrl}/api/v1/relay/frame`, {
      method: 'POST',
      body: buildFrame({ mailboxTag: dnsAlice.mailboxTag, payloadText: 'zero-disk', stampBits: 8 }),
    });
    const liveResp = await liveReqPromise;
    assert.equal(liveResp.status, 200);
    const liveJson = await liveResp.json();
    const tok = liveJson.frames[0].liveToken;
    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/relay/ack`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            ...relayAuthHeaders(dnsAlice.priv, dnsAlice.ed25519PkHex, 'relay_ack', dnsAlice.mailboxTagHex, `|${tok}`),
          },
          body: JSON.stringify({ mailboxTagHex: dnsAlice.mailboxTagHex, seqs: [], liveTokens: [tok] }),
        })
      ).status,
      200,
    );
    assert.equal((await (await sendLivePromise).json()).delivery, 'live-cut-through');

    assert.equal(
      (
        await fetch(`${baseUrl}/api/v1/peers/announce`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: 'http://169.254.169.254' }),
        })
      ).status,
      403,
    );

    // /org CSP check & portal JS compilation
    const orgPage = await fetch(`${baseUrl}/org`);
    assert.equal(orgPage.status, 200);
    assert.ok(orgPage.headers.get('content-security-policy')?.includes("script-src 'self'"));
    const portalJs = await (await fetch(`${baseUrl}/org/portal.js`)).text();
    const vm = await import('node:vm');
    new vm.Script(portalJs);
    assert.ok(!portalJs.includes('/api/v1/ledger/'));

    // WS unauthenticated subscribe rejected with 401
    await new Promise((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      ws.on('open', () => ws.send(JSON.stringify({ action: 'subscribe', mailboxTags: [dnsAlice.mailboxTagHex] })));
      ws.on('message', (d) => {
        const m = JSON.parse(d.toString());
        assert.equal(m.code, 401);
        ws.close();
        resolve();
      });
      ws.on('error', reject);
    });

    // Global cap eviction preserves priority over pow
    storage.appendFrame('aa'.repeat(32), new Uint8Array(4096), 'priority', 20000);
    for (const prefix of ['bb', 'bb', 'cc', 'dd']) {
      storage.appendFrame(prefix.repeat(32), new Uint8Array(4096), 'pow', 20000);
    }
    const stats = storage.stats();
    assert.equal(stats.totalStoredFrames, 4);
    assert.equal(stats.priorityStoredFrames, 1);
  } finally {
    await new Promise((resolve) => server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('ADR-0002: Strict open vs DNS org separation, multilingual blocklist, /setup wizard & CLI setup', async () => {
  const { execFileSync } = await import('node:child_process');

  // 1. Strict 1:1 class separation enforced in mineAndSignDomainRootClaim
  const sk = ed25519.utils.randomPrivateKey();
  const pk = ed25519.getPublicKey(sk);
  const tag = deriveDomainTag4(pk);
  assert.throws(
    () =>
      mineAndSignDomainRootClaim({
        domain: `celeste-${tag}`,
        domainSk: sk,
        mode: 'org',
        originRelayPkHex: bytesToHex(pk),
        difficultyBits: 4,
      }),
    /mode="open"/,
  );
  assert.throws(
    () =>
      mineAndSignDomainRootClaim({
        domain: 'company.example',
        domainSk: sk,
        mode: 'open',
        originRelayPkHex: bytesToHex(pk),
        difficultyBits: 4,
      }),
    /mode="org"/,
  );

  // 2. Multilingual institutional blocklist blocks civic/financial terms across languages while allowing postalibera
  for (const term of [
    'ministero',
    'comune',
    'questura',
    'finanzamt',
    'gendarmerie',
    'ayuntamiento',
    'shurta',
    'zhengfu',
    'keisatsu',
    'poste',
  ]) {
    assert.equal(isReservedDomainSkeleton(labelSkeleton(term)), true, `Expected '${term}' blocked`);
  }
  assert.equal(isReservedDomainSkeleton(labelSkeleton('postalibera')), false);

  // 3. Flow A: Unconfigured server -> Web /setup gate -> No (open: postalibera) -> permanent 404
  const dirOpen = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-setup-open-'));
  const srvOpen = createFsmpRelayServer({
    dataDir: dirOpen,
    claimPowBits: 8,
    domainPowBits: 10,
    stampPowBits: 8,
    requireInitialSetup: true,
    quietSetupBanner: true,
    allowPrivatePeers: true,
    rateLimitPer10s: 0,
  });
  await new Promise((resolve) => srvOpen.server.listen(0, '127.0.0.1', resolve));
  const urlOpen = `http://127.0.0.1:${srvOpen.server.address().port}`;
  try {
    const h = await (await fetch(`${urlOpen}/health`)).json();
    assert.equal(h.version, '0.9.2');
    assert.equal(h.setupRequired, true);
    const stJson = await (await fetch(`${urlOpen}/api/v1/setup/status`)).json();
    assert.equal(stJson.setupCompleted, false);
    assert.ok('trustProxy' in stJson);
    assert.ok('selfUrl' in stJson);
    assert.equal((await fetch(`${urlOpen}/setup`)).status, 200);
    assert.equal(
      (await fetch(`${urlOpen}/api/v1/cds/domain-claim`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' })).status,
      503,
    );
    assert.equal(
      (
        await fetch(`${urlOpen}/api/v1/setup/init-open`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-FSMP-Setup-Token': '00'.repeat(32) },
          body: JSON.stringify({ base: 'postalibera' }),
        })
      ).status,
      401,
    );
    const tokOpen = fs.readFileSync(path.join(dirOpen, 'setup_token'), 'utf8').trim();
    const initRes = await fetch(`${urlOpen}/api/v1/setup/init-open`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-FSMP-Setup-Token': tokOpen },
      body: JSON.stringify({ base: 'postalibera' }),
    });
    assert.equal(initRes.status, 200);
    const initJson = await initRes.json();
    assert.ok(initJson.domain.startsWith('postalibera-'));
    assert.equal(fs.existsSync(path.join(dirOpen, 'setup_token')), false);
    assert.equal((await fetch(`${urlOpen}/setup`)).status, 404);
    assert.equal((await fetch(`${urlOpen}/api/v1/setup/status`)).status, 404);
    assert.equal((await fetch(`${urlOpen}/org`)).status, 404);
  } finally {
    await new Promise((resolve) => srvOpen.server.close(resolve));
    fs.rmSync(dirOpen, { recursive: true, force: true });
  }

  // 4. Flow B: Unconfigured server -> Web /setup -> Yes (org: casadelcuscinetto.it) -> DNS verify -> dedicated lock
  const dirOrg = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-setup-org-'));
  const orgPriv = ed25519.utils.randomPrivateKey();
  const orgPkHex = bytesToHex(ed25519.getPublicKey(orgPriv));
  const orgSigHex = bytesToHex(
    ed25519.sign(computeDomainDnsDigest('casadelcuscinetto.it', orgPkHex, 'org'), orgPriv),
  );
  const srvOrg = createFsmpRelayServer({
    dataDir: dirOrg,
    claimPowBits: 8,
    domainPowBits: 10,
    stampPowBits: 8,
    requireInitialSetup: true,
    quietSetupBanner: true,
    allowPrivatePeers: true,
    rateLimitPer10s: 0,
    dnsTxtResolver: async (d) => {
      if (d === 'casadelcuscinetto.it') {
        return [[`v=fsmp1; domain=casadelcuscinetto.it; mode=org; pk=${orgPkHex}; sig=${orgSigHex}`]];
      }
      throw new Error('ENOTFOUND');
    },
    wellKnownFetcher: async () => null,
  });
  await new Promise((resolve) => srvOrg.server.listen(0, '127.0.0.1', resolve));
  const urlOrg = `http://127.0.0.1:${srvOrg.server.address().port}`;
  try {
    const tokOrg = fs.readFileSync(path.join(dirOrg, 'setup_token'), 'utf8').trim();
    const orgClaim = mineAndSignDomainRootClaim({
      domain: 'casadelcuscinetto.it',
      domainSk: orgPriv,
      mode: 'org',
      originRelayPkHex: srvOrg.storage.ktPkHex,
      difficultyBits: 10,
    });
    const stageRes = await fetch(`${urlOrg}/api/v1/setup/stage-org`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-FSMP-Setup-Token': tokOrg },
      body: JSON.stringify({ domainClaim: orgClaim }),
    });
    assert.equal(stageRes.status, 200);
    const verOrg = await fetch(`${urlOrg}/api/v1/setup/verify-org-dns`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-FSMP-Setup-Token': tokOrg },
      body: JSON.stringify({ domain: 'casadelcuscinetto.it' }),
    });
    assert.equal(verOrg.status, 200);
    const verOrgJson = await verOrg.json();
    assert.equal(verOrgJson.anchorTier, 'dns-verified');
    assert.equal(verOrgJson.method, 'dns-txt');
    assert.equal((await fetch(`${urlOrg}/setup`)).status, 404);
    const orgHtmlRes = await fetch(`${urlOrg}/org`);
    assert.equal(orgHtmlRes.status, 200);
    const orgHtml = await orgHtmlRes.text();
    assert.ok(orgHtml.includes('currentOrgCard'));
    assert.ok(orgHtml.includes('<details'));
    const orgPortalJs = await (await fetch(`${urlOrg}/org/portal.js`)).text();
    const vm = await import('node:vm');
    new vm.Script(orgPortalJs);

    // Organizational server must refuse sponsoring any other sovereign domain
    const extraOpen = mineSovereignDomain('otheropen', {
      mode: 'open',
      originRelayPkHex: srvOrg.storage.ktPkHex,
      powBits: 10,
    });
    const refuseRes = await fetch(`${urlOrg}/api/v1/cds/domain-claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(extraOpen.domainClaim),
    });
    assert.equal(refuseRes.status, 403);
  } finally {
    await new Promise((resolve) => srvOrg.server.close(resolve));
    fs.rmSync(dirOrg, { recursive: true, force: true });
  }

  // 5. CLI setup-cli.js non-interactive modes (open + org)
  const dirCliOpen = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-cli-open-'));
  const dirCliOrg = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-cli-org-'));
  const dirCliKit = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-cli-kit-'));
  try {
    const cliPath = path.resolve(path.dirname(new URL(import.meta.url).pathname), '../src/setup-cli.js');
    const outOpen = execFileSync(process.execPath, [
      '--no-warnings',
      cliPath,
      '--data-dir',
      dirCliOpen,
      '--mode',
      'open',
      '--base',
      'postalibera',
      '--pow-bits',
      '10',
    ]).toString();
    assert.ok(outOpen.includes('postalibera-'));
    assert.equal(fs.statSync(path.join(dirCliOpen, 'cds_domain_key.json')).mode & 0o777, 0o600);

    const outOrg = execFileSync(process.execPath, [
      '--no-warnings',
      cliPath,
      '--data-dir',
      dirCliOrg,
      '--mode',
      'org',
      '--fqdn',
      'cli-org.example',
      '--out-dir',
      dirCliKit,
      '--pow-bits',
      '10',
    ]).toString();
    assert.ok(outOrg.includes('_fsmp.cli-org.example'));
    assert.equal(
      fs.statSync(path.join(dirCliKit, 'cli-org.example.org-root-material.json')).mode & 0o777,
      0o600,
    );
  } finally {
    fs.rmSync(dirCliOpen, { recursive: true, force: true });
    fs.rmSync(dirCliOrg, { recursive: true, force: true });
    fs.rmSync(dirCliKit, { recursive: true, force: true });
  }
});

test('Bootstrap 8-slot pool and Small-World peer selector (3 nearest + 1 per continent)', async () => {
  assert.equal(BOOTSTRAP_SEED_SLOT_CAPACITY, 8);
  assert.ok(DEFAULT_BOOTSTRAP_RELAYS.length >= 2);
  assert.ok(DEFAULT_BOOTSTRAP_RELAYS.length <= BOOTSTRAP_SEED_SLOT_CAPACITY);

  const peers = [
    { url: 'https://eu1.example', rttMs: 12, region: 'eu', subnetKey: 'ipv4:198.51.100.0/24', healthy: true },
    { url: 'https://eu1-sybil.example', rttMs: 13, region: 'eu', subnetKey: 'ipv4:198.51.100.0/24', healthy: true },
    { url: 'https://eu2.example', rttMs: 22, region: 'eu', subnetKey: 'ipv4:203.0.113.0/24', healthy: true },
    { url: 'https://eu3.example', rttMs: 30, region: 'eu', subnetKey: 'ipv4:192.0.2.0/24', healthy: true },
    { url: 'https://eu4.example', rttMs: 40, region: 'eu', subnetKey: 'host:eu4.example', healthy: true },
    { url: 'https://na1.example', rttMs: 95, region: 'na', subnetKey: 'host:na1.example', healthy: true },
    { url: 'https://na2.example', rttMs: 120, region: 'na', subnetKey: 'host:na2.example', healthy: true },
    { url: 'https://ap1.example', rttMs: 185, region: 'ap', subnetKey: 'host:ap1.example', healthy: true },
    { url: 'https://sa-down.example', rttMs: 70, region: 'sa', subnetKey: 'host:sa-down.example', healthy: false },
    { url: 'https://oc1.example', rttMs: 240, region: 'oc', subnetKey: 'host:oc1.example', healthy: true },
  ];
  const { selected, orderedAll } = selectSmallWorldPeers(peers, { nearestCount: 3 });
  assert.deepEqual(
    selected.filter((p) => p.role === 'nearest').map((p) => p.url),
    ['https://eu1.example', 'https://eu2.example', 'https://eu3.example'],
  );
  assert.deepEqual(
    selected.filter((p) => p.role === 'continent-bridge').map((p) => p.url),
    ['https://na1.example', 'https://ap1.example', 'https://oc1.example'],
  );
  assert.equal(orderedAll.length, peers.length);

  // Auto-bootstrap test with mock local seed
  const dirSeed = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-boot-seed-'));
  const dirNode = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-boot-node-'));
  const seed = createFsmpRelayServer({
    dataDir: dirSeed,
    claimPowBits: 8,
    domainPowBits: 10,
    stampPowBits: 8,
    region: 'na',
    cdsBaseName: 'alba',
    allowPrivatePeers: true,
    rateLimitPer10s: 0,
  });
  await new Promise((resolve) => seed.server.listen(0, '127.0.0.1', resolve));
  const seedUrl = `http://127.0.0.1:${seed.server.address().port}`;
  const node = createFsmpRelayServer({
    dataDir: dirNode,
    claimPowBits: 8,
    domainPowBits: 10,
    stampPowBits: 8,
    region: 'eu',
    allowPrivatePeers: true,
    enableBootstrapSeeds: true,
    bootstrapRelays: [seedUrl],
    rateLimitPer10s: 0,
  });
  await new Promise((resolve) => node.server.listen(0, '127.0.0.1', resolve));
  const nodeUrl = `http://127.0.0.1:${node.server.address().port}`;
  try {
    await node.syncWithPeersOnce();
    const pJson = await (await fetch(`${nodeUrl}/api/v1/peers`)).json();
    assert.equal(pJson.region, 'eu');
    assert.ok(pJson.peers.includes(seedUrl));
    const meshSeed = pJson.activeMeshPeers.find((p) => p.url === seedUrl);
    assert.ok(meshSeed);
    assert.equal(meshSeed.region, 'na');
    assert.ok(Number.isFinite(meshSeed.rttMs) && meshSeed.rttMs >= 1);
  } finally {
    await new Promise((resolve) => node.server.close(resolve));
    await new Promise((resolve) => seed.server.close(resolve));
    fs.rmSync(dirSeed, { recursive: true, force: true });
    fs.rmSync(dirNode, { recursive: true, force: true });
  }
});

test('Cross-relay __domains__ gossip with different arrival orders produces zero kt_root_divergence false positives', async () => {
  const dirA = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-kt-a-'));
  const dirB = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-kt-b-'));
  const srvA = createFsmpRelayServer({
    dataDir: dirA,
    claimPowBits: 8,
    domainPowBits: 10,
    stampPowBits: 8,
    cdsBaseName: 'alba',
    allowPrivatePeers: true,
    rateLimitPer10s: 0,
  });
  const srvB = createFsmpRelayServer({
    dataDir: dirB,
    claimPowBits: 8,
    domainPowBits: 10,
    stampPowBits: 8,
    cdsBaseName: 'faro',
    allowPrivatePeers: true,
    rateLimitPer10s: 0,
  });
  await new Promise((resolve) => srvA.server.listen(0, '127.0.0.1', resolve));
  await new Promise((resolve) => srvB.server.listen(0, '127.0.0.1', resolve));
  const urlA = `http://127.0.0.1:${srvA.server.address().port}`;
  const urlB = `http://127.0.0.1:${srvB.server.address().port}`;
  try {
    // Before sync, each relay has its own __domains__ treeSize=1 with a DIFFERENT Merkle root.
    const sthA = srvA.storage.getKtSth('__domains__');
    const sthB = srvB.storage.getKtSth('__domains__');
    assert.equal(sthA.treeSize, 1);
    assert.equal(sthB.treeSize, 1);
    assert.notEqual(sthA.rootHex, sthB.rootHex);

    await fetch(`${urlA}/api/v1/peers/announce`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: urlB }),
    });
    await fetch(`${urlB}/api/v1/peers/announce`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: urlA }),
    });
    await srvA.syncWithPeersOnce();
    await srvB.syncWithPeersOnce();

    const confA = await (await fetch(`${urlA}/api/v1/cds/conflicts`)).json();
    const confB = await (await fetch(`${urlB}/api/v1/cds/conflicts`)).json();
    assert.equal(confA.conflicts.length, 0);
    assert.equal(confB.conflicts.length, 0);
  } finally {
    await new Promise((resolve) => srvA.server.close(resolve));
    await new Promise((resolve) => srvB.server.close(resolve));
    fs.rmSync(dirA, { recursive: true, force: true });
    fs.rmSync(dirB, { recursive: true, force: true });
  }
});

test('Setup vanity tags: readable CVCV proposals, base32 validation, async worker cancel, candidateId activation, and inline JS syntax', async () => {
  const { SETUP_PORTAL_HTML } = await import('../src/setup-portal.js');
  const {
    deriveOpenCandidateFromSeed,
    generateReadableProposals,
    isReadableTag4,
    isValidTag4,
  } = await import('../src/vanity.js');
  const { parseDomainName } = await import('../src/crypto.js');

  // 1. Validate SETUP_PORTAL_HTML inline script compiles cleanly
  const scriptMatches = [...SETUP_PORTAL_HTML.matchAll(/<script>([\s\S]*?)<\/script>/g)];
  assert.ok(scriptMatches.length >= 1, 'Expected inline script in SETUP_PORTAL_HTML');
  for (const m of scriptMatches) {
    new vm.Script(m[1], { filename: 'setup-portal-inline.js' });
  }

  // 2. Tag4 validators & deriveOpenCandidateFromSeed parity with deriveSovereignDomain
  assert.equal(isValidTag4('city'), true);
  assert.equal(isValidTag4('a27y'), true);
  assert.equal(isValidTag4('c0ty'), false);
  assert.equal(isValidTag4('1abc'), false);
  assert.equal(isValidTag4('ab89'), false);
  assert.equal(isValidTag4('abc'), false);
  assert.equal(isValidTag4('abcde'), false);

  const sampleSeed = crypto.randomBytes(32).toString('hex');
  const cand = deriveOpenCandidateFromSeed('milano', sampleSeed);
  assert.equal(cand.domain, deriveSovereignDomain('milano', cand.domainPkHex));
  assert.equal(cand.tag4, deriveDomainTag4(cand.domainPkHex));

  // Verify generated readable proposals match deriveOpenCandidateFromSeed (OpenSSL <-> @noble parity)
  const gen = generateReadableProposals('milano', { count: 4 });
  assert.equal(gen.proposals.length, 4);
  for (const p of gen.proposals) {
    assert.equal(isReadableTag4(p.tag4), true);
    const verify = deriveOpenCandidateFromSeed('milano', p.seedHex);
    assert.equal(verify.domain, p.domain);
    assert.equal(verify.domainPkHex, p.domainPkHex);
    assert.equal(verify.tag4, p.tag4);
  }

  // 3. Coexistence: milano-<sameTag> and london-<sameTag> are distinct sovereign domains with distinct keys
  const sharedTag = gen.proposals[0].tag4;
  const milanoParsed = parseDomainName(`milano-${sharedTag}.fsmp`);
  const londonParsed = parseDomainName(`london-${sharedTag}.fsmp`);
  assert.equal(milanoParsed.kind, 'sovereign');
  assert.equal(londonParsed.kind, 'sovereign');
  assert.notEqual(milanoParsed.domain, londonParsed.domain);
  assert.equal(milanoParsed.tag4, londonParsed.tag4);

  // 4. Full HTTP setup flow with token gating
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'fsmp-vanity-setup-'));
  const srv = createFsmpRelayServer({
    dataDir: dir,
    requireInitialSetup: true,
    quietSetupBanner: true,
    claimPowBits: 8,
    domainPowBits: 10,
    stampPowBits: 8,
    allowPrivatePeers: true,
    rateLimitPer10s: 0,
  });
  await new Promise((resolve) => srv.server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${srv.server.address().port}`;
  const tok = fs.readFileSync(srv.storage.setupTokenPath, 'utf8').trim();
  const headers = { 'Content-Type': 'application/json', 'X-FSMP-Setup-Token': tok };

  try {
    // Reject missing token
    const noTok = await fetch(`${baseUrl}/api/v1/setup/propose-open-tags`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ base: 'alba' }),
    });
    assert.equal(noTok.status, 401);

    // Reject reserved brand skeleton
    const resv = await fetch(`${baseUrl}/api/v1/setup/propose-open-tags`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ base: 'google' }),
    });
    assert.equal(resv.status, 403);

    // Propose 8 readable tags; ensure NO seedHex is leaked
    const propRes = await fetch(`${baseUrl}/api/v1/setup/propose-open-tags`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ base: 'alba' }),
    });
    assert.equal(propRes.status, 200);
    const propData = await propRes.json();
    assert.equal(propData.ok, true);
    assert.equal(propData.base, 'alba');
    assert.equal(propData.proposals.length, 8);
    for (const p of propData.proposals) {
      assert.equal(isReadableTag4(p.tag4), true);
      assert.equal('seedHex' in p, false);
      assert.equal(p.fqdnFsmp, `alba-${p.tag4}.fsmp`);
      assert.ok(p.candidateId);
    }

    // Reject invalid base32 vanity tag (c0ty contains '0')
    const badTag = await fetch(`${baseUrl}/api/v1/setup/mine-vanity-tag`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ base: 'alba', tag4: 'c0ty' }),
    });
    assert.equal(badTag.status, 400);

    // Start async vanity mining job, poll status, then cancel cleanly
    const mineStart = await fetch(`${baseUrl}/api/v1/setup/mine-vanity-tag`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ base: 'alba', tag4: 'city' }),
    });
    assert.equal(mineStart.status, 202);
    const mineData = await mineStart.json();
    assert.ok(mineData.jobId);
    assert.equal(mineData.status, 'running');

    const pollRes = await fetch(`${baseUrl}/api/v1/setup/mine-vanity-tag/${mineData.jobId}`, {
      headers: { 'X-FSMP-Setup-Token': tok },
    });
    assert.equal(pollRes.status, 200);
    const pollData = await pollRes.json();
    assert.equal(pollData.jobId, mineData.jobId);
    assert.ok(pollData.status === 'running' || pollData.status === 'found');

    const cancelRes = await fetch(`${baseUrl}/api/v1/setup/mine-vanity-tag/${mineData.jobId}`, {
      method: 'DELETE',
      headers: { 'X-FSMP-Setup-Token': tok },
    });
    assert.equal(cancelRes.status, 200);
    const cancelData = await cancelRes.json();
    assert.equal(cancelData.status, 'cancelled');

    // Reject mismatched base on init-open
    const chosen = propData.proposals[2];
    const mismatch = await fetch(`${baseUrl}/api/v1/setup/init-open`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ base: 'faro', candidateId: chosen.candidateId }),
    });
    assert.equal(mismatch.status, 400);

    // Activate exact chosen proposal
    const initRes = await fetch(`${baseUrl}/api/v1/setup/init-open`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ base: 'alba', candidateId: chosen.candidateId }),
    });
    assert.equal(initRes.status, 200);
    const initData = await initRes.json();
    assert.equal(initData.domain, chosen.domain);
    assert.equal(initData.fqdnFsmp, chosen.fqdnFsmp);
    assert.equal(initData.domainPkHex, chosen.domainPkHex);

    // /setup is now permanently locked (404)
    const locked = await fetch(`${baseUrl}/setup`);
    assert.equal(locked.status, 404);
  } finally {
    await new Promise((resolve) => srv.server.close(resolve));
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
