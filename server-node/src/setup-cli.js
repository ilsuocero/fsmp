#!/usr/bin/env node
import crypto from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin as input, stdout as output } from 'node:process';
import { ed25519 } from '@noble/curves/ed25519';
import { blake3 } from '@noble/hashes/blake3';
import {
  bytesToHex,
  mineAndSignDomainRootClaim,
  parseDomainName,
  signDomainDnsProof,
  utf8,
  verifyDomainDnsProof,
} from './crypto.js';
import { RelayStorage } from './storage.js';
import {
  generateReadableProposals,
  isValidTag4,
  startVanityMiningJob,
  validateOpenBaseForVanity,
} from './vanity.js';

function parseArgs(argv) {
  const args = {
    dataDir: process.env.FSMP_DATA_DIR || './data',
    mode: '',
    base: '',
    tag: '',
    readable: false,
    fqdn: '',
    policy: 'model-a',
    outDir: './org-kit',
    relayUrl: process.env.FSMP_SELF_URL || '',
    powBits: Number(process.env.FSMP_DOMAIN_POW_BITS || Number(process.env.FSMP_POW_BITS || 14) + 2),
    verifyDns: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const k = argv[i];
    if (k === '--data-dir') args.dataDir = argv[++i];
    else if (k === '--mode') args.mode = String(argv[++i] || '').toLowerCase();
    else if (k === '--base') args.base = String(argv[++i] || '').toLowerCase();
    else if (k === '--tag') args.tag = String(argv[++i] || '').trim().toLowerCase();
    else if (k === '--readable') args.readable = true;
    else if (k === '--fqdn') args.fqdn = String(argv[++i] || '').toLowerCase().replace(/\.fsmp$/, '');
    else if (k === '--policy') args.policy = String(argv[++i] || 'model-a');
    else if (k === '--out-dir') args.outDir = argv[++i];
    else if (k === '--relay-url') args.relayUrl = String(argv[++i] || '').replace(/\/+$/, '');
    else if (k === '--pow-bits') args.powBits = Number(argv[++i]);
    else if (k === '--verify-dns') args.verifyDns = true;
    else if (k === '--help' || k === '-h') args.help = true;
  }
  return args;
}

function printHelp() {
  console.log(`FSMP First-Install CDS-Relay Setup CLI

Usage:
  Interactive:
    npm --prefix server-node run setup -- --data-dir ./data

  Public Community CDS-Relay (mode=open, <base>-<tag4>.fsmp):
    npm --prefix server-node run setup -- --data-dir ./data --mode open --base postalibera [--readable | --tag alfa]

  Organizational CDS-Relay (mode=org, <fqdn>.fsmp):
    npm --prefix server-node run setup -- --data-dir ./data --mode org --fqdn example.org --out-dir ./org-kit [--relay-url https://relay.example.org] [--verify-dns]
`);
}

async function run() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    printHelp();
    return;
  }

  let mode = args.mode;
  let base = args.base;
  let tag = args.tag;
  let readable = args.readable;
  let fqdn = args.fqdn;
  const interactive = !mode;

  if (!mode) {
    const rl = readline.createInterface({ input, output });
    try {
      const ans = (
        await rl.question(
          'Is this server dedicated to an organization (company, public institution, professional firm, or association with an official DNS domain)? [y/N]: ',
        )
      )
        .trim()
        .toLowerCase();
      if (ans === 'y' || ans === 'yes' || ans === 's' || ans === 'si') {
        mode = 'org';
        fqdn = (await rl.question('Enter the official DNS domain (FQDN, e.g. company.it): '))
          .trim()
          .toLowerCase()
          .replace(/\.fsmp$/, '');
      } else {
        mode = 'open';
        base = (
          await rl.question(
            'Choose a fantasy public CDS domain base name (4-24 chars, a-z start, e.g. postalibera): ',
          )
        )
          .trim()
          .toLowerCase();
        const tagAns = (
          await rl.question(
            'Optional tag choice: [Enter]=random, "r"=readable proposals, or 4-char vanity tag (a-z, 2-7): ',
          )
        )
          .trim()
          .toLowerCase();
        if (tagAns === 'r' || tagAns === 'readable') {
          readable = true;
        } else if (tagAns) {
          tag = tagAns;
        }
      }
    } finally {
      rl.close();
    }
  }

  const storage = new RelayStorage(args.dataDir, { domainPowBits: args.powBits });

  if (mode === 'open') {
    if (!base) throw new Error('--base is required for --mode open');
    const cleanBase = validateOpenBaseForVanity(base);
    let selectedSeedHex = null;
    if (tag && readable) {
      throw new Error('Choose either --readable or --tag <tag4>, not both');
    }
    if (readable) {
      const { proposals, attempts } = generateReadableProposals(cleanBase, {
        count: 8,
        isDomainTaken: (d) => Boolean(storage.getDomain(d)),
      });
      if (!proposals.length) {
        throw new Error('No readable tag proposals found; try again or omit --readable');
      }
      if (interactive) {
        console.log(`\nReadable tag proposals (scanned ${attempts} keys):`);
        proposals.forEach((p, idx) => console.log(`  ${idx + 1}. ${p.fqdnFsmp || `${p.domain}.fsmp`}`));
        const rlPick = readline.createInterface({ input, output });
        try {
          const pickRaw = (await rlPick.question(`Pick 1-${proposals.length} [default 1]: `)).trim();
          const pickIdx = pickRaw ? Math.max(1, Math.min(proposals.length, Number(pickRaw) || 1)) - 1 : 0;
          selectedSeedHex = proposals[pickIdx].seedHex;
          console.log(`Selected ${proposals[pickIdx].domain}.fsmp`);
        } finally {
          rlPick.close();
        }
      } else {
        selectedSeedHex = proposals[0].seedHex;
        console.log(`Selected readable proposal ${proposals[0].domain}.fsmp`);
      }
    } else if (tag) {
      if (!isValidTag4(tag)) {
        throw new Error(
          `Invalid --tag "${tag}": must be exactly 4 RFC 4648 base32 characters (a-z and 2-7; 0, 1, 8, 9 are not allowed)`,
        );
      }
      const targetDomain = `${cleanBase}-${tag}`;
      if (storage.getDomain(targetDomain)) {
        throw new Error(`Domain ${targetDomain}.fsmp is already registered`);
      }
      const job = startVanityMiningJob(cleanBase, tag);
      const onSigInt = () => {
        job.cancel();
      };
      process.once('SIGINT', onSigInt);
      console.log(`Mining custom vanity tag ${targetDomain}.fsmp using ${job.workers} worker(s)... (Ctrl+C to cancel)`);
      const progressTimer = setInterval(() => {
        const s = job.getStats();
        const eta = s.estimatedAvgSeconds ? `~${s.estimatedAvgSeconds}s avg` : '...';
        process.stdout.write(
          `\r  attempts=${s.attempts.toLocaleString()} | ${s.keysPerSec.toLocaleString()} keys/s | ${(s.elapsedMs / 1000).toFixed(1)}s | ETA ${eta}   `,
        );
      }, 1000);
      progressTimer.unref();
      try {
        const outcome = await job.promise;
        clearInterval(progressTimer);
        process.stdout.write('\n');
        if (outcome.status !== 'found' || !outcome.result) {
          throw new Error(`Vanity mining stopped (${outcome.status}): ${outcome.error || 'cancelled'}`);
        }
        selectedSeedHex = outcome.result.seedHex;
        console.log(`Found ${outcome.result.domain}.fsmp after ${outcome.attempts.toLocaleString()} attempts!`);
      } finally {
        clearInterval(progressTimer);
        process.removeListener('SIGINT', onSigInt);
      }
    }
    const created = storage.completeOpenSetup(cleanBase, selectedSeedHex, args.powBits);
    console.log('\n=== FSMP Public Community CDS-Relay Configured ===');
    console.log(`Domain:       ${created.domain}.fsmp`);
    console.log(`Mode:         open (model-a non-custodial)`);
    console.log(`domainPkHex:  ${created.domainPkHex}`);
    console.log(`Key File:     ${storage.cdsKeyPath} (0600 — keep offline backup!)`);
    console.log(`Setup Gate:   permanently locked (/setup -> HTTP 404)`);
    console.log('\nPost-Setup Operational Checklist:');
    console.log('  1. Verify FSMP_SELF_URL and FSMP_PEERS match your real URLs (leave FSMP_PEERS empty on LAN-only nodes).');
    console.log('  2. Persist process manager across reboots: pm2 save (and one-time pm2 startup) or Docker restart: unless-stopped.');
    console.log('  3. Back up cds_domain_key.json offline and verify GET /health + GET /setup -> HTTP 404.');
    return;
  }

  if (mode === 'org') {
    const parsed = parseDomainName(fqdn);
    if (parsed.kind !== 'dns') {
      throw new Error(
        'Organizational mode (mode=org) requires an official DNS FQDN (2+ labels, e.g. company.it)',
      );
    }
    const cleanFqdn = parsed.domain;
    const orgRootSeedHex = crypto.randomBytes(32).toString('hex');
    const rootSk = blake3(
      Buffer.concat([Buffer.from('FSMP-ORG-ROOT-SK-v1', 'utf8'), Buffer.from(orgRootSeedHex, 'hex')]),
    );
    const domainPkHex = bytesToHex(ed25519.getPublicKey(rootSk));
    const domainClaim = mineAndSignDomainRootClaim({
      domain: cleanFqdn,
      domainSk: rootSk,
      mode: 'org',
      defaultPolicyTag: args.policy,
      originRelayPkHex: storage.ktPkHex,
      epoch: 1,
      createdAtMs: Date.now(),
      difficultyBits: args.powBits,
    });
    const claimHashHex = bytesToHex(
      blake3(
        utf8(
          `FSMP-DOMAIN-ROOT-v2|${domainClaim.domain}|${domainClaim.domainPkHex}|${domainClaim.mode}|${domainClaim.defaultPolicyTag}|${domainClaim.originRelayPkHex}|${domainClaim.epoch}|${domainClaim.createdAtMs}|${domainClaim.powNonce}`,
        ),
      ),
    );
    const dnsSigHex = signDomainDnsProof(rootSk, cleanFqdn, 'org');
    const txtHost = `_fsmp.${cleanFqdn}`;
    const txtValue = `v=fsmp1; domain=${cleanFqdn}; mode=org; pk=${domainPkHex}; sig=${dnsSigHex}`;

    let status = 'pending-dns';
    let anchorTier = 'pending-dns';
    let anchorMethod = null;
    if (args.verifyDns) {
      try {
        const records = await dns.promises.resolveTxt(txtHost);
        for (const chunks of records) {
          const line = Array.isArray(chunks) ? chunks.join('') : String(chunks || '');
          const mSig = /\bsig=([0-9a-f]{128})\b/i.exec(line);
          const mPk = /\bpk=([0-9a-f]{64})\b/i.exec(line);
          if (
            mSig &&
            mPk &&
            mPk[1].toLowerCase() === domainPkHex &&
            verifyDomainDnsProof(cleanFqdn, domainPkHex, 'org', mSig[1])
          ) {
            status = 'active';
            anchorTier = 'dns-verified';
            anchorMethod = 'dns-txt';
            break;
          }
        }
      } catch {}
    }

    const now = Date.now();
    storage.putDomain({
      domainClaim,
      claimHashHex,
      status,
      anchorTier,
      anchorMethod,
      originSubnet: '',
      createdAtMs: domainClaim.createdAtMs,
      updatedAtMs: now,
      lastOriginSeenMs: now,
      expiresAtMs: now + 730 * 86_400_000,
    });
    storage.appendKtEntry('__domains__', {
      entryType: status === 'active' ? 'domain_dns_verified' : 'domain_claim',
      subject: cleanFqdn,
      pkHex: domainPkHex,
      claimHashHex,
      epoch: 1,
      timestampMs: now,
    });
    storage.completeOrgSetup(cleanFqdn);

    fs.mkdirSync(args.outDir, { recursive: true, mode: 0o700 });
    const seedOutPath = path.join(args.outDir, `${cleanFqdn}.org-root-material.json`);
    const txtOutPath = path.join(args.outDir, `${cleanFqdn}.dns-txt-record.txt`);
    fs.writeFileSync(
      seedOutPath,
      JSON.stringify(
        {
          domain: cleanFqdn,
          relayUrl: args.relayUrl,
          orgRootSeedHex,
          domainPkHex,
          domainClaim,
          dnsTxtHost: txtHost,
          dnsTxtValue: txtValue,
          note: 'KEEP THIS FILE OFFLINE/INTRANET-ONLY — NEVER STORE ON THE PUBLIC DMZ RELAY',
        },
        null,
        2,
      ),
      { mode: 0o600 },
    );
    fs.writeFileSync(txtOutPath, `Host: ${txtHost}\nType: TXT\nValue: ${txtValue}\n`, { mode: 0o600 });

    console.log('\n=== FSMP Organizational CDS-Relay Configured ===');
    console.log(`Domain:       ${cleanFqdn}.fsmp (dedicated org CDS only)`);
    console.log(`Status:       ${status} (${anchorTier})`);
    console.log(`domainPkHex:  ${domainPkHex}`);
    console.log(`Offline Kit:  ${seedOutPath} (0600 — move off DMZ server!)`);
    console.log(`TXT Record:   ${txtOutPath}`);
    console.log('\nPublish this DNS TXT record at your registrar:');
    console.log(`  Host:  ${txtHost}`);
    console.log(`  Type:  TXT`);
    console.log(`  Value: ${txtValue}`);
    console.log('\nThen verify ownership via:');
    console.log(
      `  curl -X POST ${args.relayUrl || 'http://127.0.0.1:7700'}/api/v1/cds/domain-verify-dns -H 'Content-Type: application/json' -d '{"domain":"${cleanFqdn}"}'`,
    );
    console.log('Setup Gate:   permanently locked (/setup -> HTTP 404)');
    console.log('\nPost-Setup Operational Checklist:');
    console.log('  1. Verify FSMP_SELF_URL and FSMP_PEERS match your real URLs and move org-root-material.json off the DMZ server.');
    console.log('  2. Persist process manager across reboots: pm2 save (and one-time pm2 startup) or Docker restart: unless-stopped.');
    console.log('  3. After publishing DNS TXT & verifying, confirm GET /health (setupCompleted: true) and GET /setup -> HTTP 404.');
    return;
  }

  throw new Error(`Invalid --mode '${mode}'. Expected 'open' or 'org'.`);
}

run().catch((err) => {
  console.error(`ERROR: ${err.message}`);
  process.exit(1);
});
