import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  bytesToHex,
  computeClaimHash,
  computeDomainCommitHash,
  computeDomainRootCanonical,
  computeDomainRootHash,
  computeFrameStampHash,
  computeKtLeafHash,
  confusableAddressSkeleton,
  deriveDomainTag4,
  deriveMailboxTagHex,
  deriveSovereignDomain,
  hasLeadingZeroBits,
  hexToBytes,
  hrwRankRelays,
  ipSubnetKey,
  isReservedDomainSkeleton,
  ktParentHash,
  labelSkeleton,
  reservedSkeletonsBlake3Hex,
  reservedSkeletonsCount,
  verifyAddressRedirect,
  verifyCdsGenesisBind,
  verifyClaimSignatureAndPow,
  verifyDomainDnsProof,
  verifyDomainMailboxRevocation,
  verifyDomainRootClaim,
  verifyEd25519Strict,
  verifyKtConsistencyProof,
  verifyKtInclusionProof,
  verifyKtSth,
  verifyOrgDelegationCert,
  verifyPrekeyRecord,
  verifyRelayAuthSignature,
} from '../src/crypto.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.resolve(here, '../../tests/vectors/fsmp-v0.9-vectors.json');
const hasVectorsFile = fs.existsSync(vectorsPath);

test(
  'Server-Node Crypto Parity against canonical v0.9.0 vectors',
  {
    skip:
      !hasVectorsFile && !process.env.CI
        ? 'Standalone server-node copy: ../../tests/vectors/fsmp-v0.9-vectors.json not present (run inside monorepo for cross-language vector parity)'
        : false,
  },
  () => {
    const vectors = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));
    assert.equal(vectors.version, '0.9.0');

  // 1. Brand skeletons
  const sk = vectors.reservedSkeletons;
  assert.equal(reservedSkeletonsCount(), sk.count);
  assert.equal(reservedSkeletonsBlake3Hex(), sk.blake3Hex);
  for (const s of sk.samples) {
    assert.equal(labelSkeleton(s.input), s.skeleton);
    assert.equal(isReservedDomainSkeleton(s.skeleton), s.reserved);
  }

  // 2. Domain tag4 & mailbox tag
  const dt = vectors.domainTagAndAddresses;
  assert.equal(deriveDomainTag4(dt.celeste.domainPkHex), dt.celeste.tag4);
  assert.equal(deriveSovereignDomain('celeste', dt.celeste.domainPkHex), dt.celeste.domain);
  assert.equal(deriveDomainTag4(dt.acme.domainPkHex), dt.acme.tag4);
  assert.equal(deriveMailboxTagHex(dt.alice.ed25519PkHex), dt.alice.mailboxTagHex);
  assert.equal(confusableAddressSkeleton(dt.alice.confusableSampleInput), dt.alice.confusableSampleSkeleton);

  // 3. DomainRootClaim + Commit + DNS-v2
  const drc = vectors.domainRootClaim;
  assert.equal(computeDomainRootCanonical(drc.openClaim), drc.openCanonical);
  assert.equal(bytesToHex(computeDomainRootHash(drc.openClaim)), drc.openClaimHashHex);
  verifyDomainRootClaim(drc.openClaim, 8);
  assert.equal(
    computeDomainCommitHash(drc.commitSaltHex, drc.openClaim.domain, drc.openClaim.domainPkHex),
    drc.openDomainCommitHex,
  );
  verifyDomainRootClaim(drc.sovereignOrgClaim, 8);
  const dns = drc.dnsAnchoredProof;
  assert.equal(verifyDomainDnsProof(dns.fqdn, dns.domainPkHex, dns.mode, dns.sigHex), true);

  // 4. MailboxClaims, rotations, redirects, revocations
  const mc = vectors.mailboxClaimsAndRedirects;
  assert.equal(bytesToHex(computeClaimHash(mc.aliceGenesisClaim)), mc.aliceGenesisClaimHashHex);
  const aliceGenRes = verifyClaimSignatureAndPow(mc.aliceGenesisClaim, 8);
  assert.equal(aliceGenRes.claimHashHex, mc.aliceGenesisClaimHashHex);
  assert.equal(
    verifyCdsGenesisBind(
      mc.aliceGenesisClaim.address,
      mc.aliceGenesisClaim.ed25519PkHex,
      drc.openClaim.domainPkHex,
      mc.aliceGenesisClaim.cdsBindSigHex,
    ),
    true,
  );

  assert.equal(bytesToHex(computeClaimHash(mc.aliceEpoch2Claim)), mc.aliceEpoch2ClaimHashHex);
  const aliceEp2Res = verifyClaimSignatureAndPow(mc.aliceEpoch2Claim, 8);
  assert.equal(
    verifyEd25519Strict(
      hexToBytes(mc.aliceEpoch2Claim.prevSigHex),
      aliceEp2Res.claimHash,
      hexToBytes(mc.aliceGenesisClaim.ed25519PkHex),
    ),
    true,
  );

  verifyAddressRedirect(mc.addressRedirect);

  verifyClaimSignatureAndPow(mc.bobOrgClaim, 8);
  verifyOrgDelegationCert(
    mc.bobOrgClaim.address,
    mc.bobOrgClaim.ed25519PkHex,
    drc.sovereignOrgClaim.domainPkHex,
    mc.bobOrgClaim.policyTag,
    mc.bobOrgClaim.orgCertSigHex,
  );
  verifyClaimSignatureAndPow(mc.carolOrgClaim, 8);
  verifyOrgDelegationCert(
    mc.carolOrgClaim.address,
    mc.carolOrgClaim.ed25519PkHex,
    drc.sovereignOrgClaim.domainPkHex,
    mc.carolOrgClaim.policyTag,
    mc.carolOrgClaim.orgCertSigHex,
  );
  verifyDomainMailboxRevocation(mc.bobRevocation);

  // 5. Key Transparency + HRW /24 deduplication
  const kt = vectors.keyTransparencyAndHrw;
  kt.entries.forEach((entry, idx) => {
    assert.equal(bytesToHex(computeKtLeafHash(entry)), kt.leafHashesHex[idx]);
  });
  assert.equal(
    bytesToHex(ktParentHash(hexToBytes(kt.leafHashesHex[0]), hexToBytes(kt.leafHashesHex[1]))),
    kt.parent01Hex,
  );
  verifyKtSth(kt.sth1);
  verifyKtSth(kt.sth3);
  verifyKtInclusionProof(kt.inclusionLeaf1, kt.sth3);
  verifyKtInclusionProof(kt.inclusionLeaf2, kt.sth3);
  verifyKtConsistencyProof(1, 3, kt.sth1.rootHex, kt.sth3.rootHex, kt.consistency1To3);

  for (const s of kt.subnetSamples) {
    assert.equal(ipSubnetKey(s.ip), s.subnetKey);
  }
  assert.deepEqual(
    hrwRankRelays('FSMP-MIRROR-v1', drc.sovereignOrgClaim.domain, kt.hrwCandidates, 3, false).map(
      (c) => c.relayId,
    ),
    kt.mirrorRankedIds,
  );
  assert.deepEqual(
    hrwRankRelays(
      'FSMP-TRANSPORT-v1',
      hexToBytes(dt.bob.mailboxTagHex),
      kt.hrwCandidates,
      3,
      false,
    ).map((c) => c.relayId),
    kt.transportRankedIds,
  );

  // 6. Wire stamps, prekey record, and Relay Auth v2
  const wc = vectors.wireAndCrypto;
  verifyPrekeyRecord(
    wc.prekeyRecord,
    dt.bob.mailboxTagHex,
    [{ claim: mc.bobOrgClaim }],
    vectors.fixedTimestampMs,
  );
  const frameSa = Uint8Array.from(Buffer.from(wc.frames.signedModelABase64, 'base64'));
  const stampSa = computeFrameStampHash(frameSa);
  assert.equal(bytesToHex(stampSa), wc.frames.signedModelAStampHex);
  assert.equal(hasLeadingZeroBits(stampSa, 8), true);

  const authHdrs = wc.relayAuth.headers;
  assert.equal(
    verifyRelayAuthSignature({
      pkHex: authHdrs['X-FSMP-Auth-Pk'],
      tsMs: authHdrs['X-FSMP-Auth-Ts'],
      sigHex: authHdrs['X-FSMP-Auth-Sig'],
      action: wc.relayAuth.action,
      mailboxTagHex: wc.relayAuth.mailboxTagHex,
      scope: wc.relayAuth.scope,
      claimRecordsForTag: [{ claim: mc.aliceGenesisClaim }],
      requireRegisteredClaim: true,
      nowMs: vectors.fixedTimestampMs,
    }),
    true,
  );
});
