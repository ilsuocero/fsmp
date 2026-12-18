import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ed25519 } from '@noble/curves/ed25519';
import {
  blake3,
  buildKtConsistencyProof,
  buildKtInclusionProof,
  bytesToHex,
  computeKtLeafHash,
  computeKtTreeRoot,
  deriveSovereignDomain,
  hexToBytes,
  mineAndSignDomainRootClaim,
  parseDomainName,
  parseFsmpAddress,
  signCdsGenesisBind,
  signKtSth,
  utf8,
} from './crypto.js';

const MS_PER_DAY = 86_400_000;

/**
 * SQLite WAL-backed Split-Plane CDS Directory & Blind Zero-Knowledge Relay Storage (v0.9.0).
 */
export class RelayStorage {
  constructor(dataDir, options = {}) {
    this.dataDir = path.resolve(dataDir);
    this.blobsDir = path.join(this.dataDir, 'blobs');
    this.framesDir = path.join(this.dataDir, 'frames');
    this.dbPath = path.join(this.dataDir, 'relay.sqlite');
    this.ktKeyPath = path.join(this.dataDir, 'relay_kt_key.json');
    this.cdsKeyPath = path.join(this.dataDir, 'cds_domain_key.json');
    this.setupTokenPath = path.join(this.dataDir, 'setup_token');
    this.domainPowBitsDefault = Number(
      options.domainPowBits ??
        (options.claimPowBits !== undefined ? Number(options.claimPowBits) + 2 : undefined) ??
        (Number(process.env.FSMP_POW_BITS ?? 14) + 2),
    );

    this.maxFramesPerMailbox = Number(
      options.maxFramesPerMailbox ?? process.env.FSMP_MAX_FRAMES_PER_MAILBOX ?? 2000,
    );
    this.maxPowFramesPerMailbox = Number(
      options.maxPowFramesPerMailbox ??
        (options.maxFramesPerMailbox !== undefined
          ? Math.min(256, this.maxFramesPerMailbox)
          : (process.env.FSMP_MAX_POW_FRAMES_PER_MAILBOX ?? 256)),
    );
    this.maxPassesPerMailbox = Number(options.maxPassesPerMailbox ?? 2048);
    this.maxTotalPasses = Number(
      options.maxTotalPasses ?? process.env.FSMP_MAX_TOTAL_PASSES ?? 200_000,
    );
    this.maxTotalFrames = Number(
      options.maxTotalFrames ?? process.env.FSMP_MAX_TOTAL_FRAMES ?? 50_000,
    );
    this.maxTotalBlobs = Number(options.maxTotalBlobs ?? process.env.FSMP_MAX_BLOBS ?? 8192);
    this.maxBlobsPerUploader = Number(options.maxBlobsPerUploader ?? 512);
    this.blobTtlDays = Number(options.blobTtlDays ?? process.env.FSMP_BLOB_TTL_DAYS ?? 14);
    this.passTtlDays = Number(options.passTtlDays ?? 30);

    fs.mkdirSync(this.blobsDir, { recursive: true });
    fs.mkdirSync(this.framesDir, { recursive: true });

    this.db = new DatabaseSync(this.dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA busy_timeout = 5000;

      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        val TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS domains (
        domain TEXT PRIMARY KEY,
        mode TEXT NOT NULL,
        status TEXT NOT NULL,
        anchor_tier TEXT NOT NULL,
        anchor_method TEXT,
        skeleton_key TEXT NOT NULL,
        domain_pk_hex TEXT NOT NULL,
        origin_relay_pk_hex TEXT NOT NULL,
        origin_subnet TEXT NOT NULL DEFAULT '',
        record_json TEXT NOT NULL,
        claim_hash_hex TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        last_origin_seen_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_domains_mode_status ON domains(mode, status);
      CREATE INDEX IF NOT EXISTS idx_domains_origin_pk ON domains(origin_relay_pk_hex);
      CREATE INDEX IF NOT EXISTS idx_domains_origin_subnet ON domains(origin_subnet);

      CREATE TABLE IF NOT EXISTS domain_commits (
        commit_hex TEXT PRIMARY KEY,
        created_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS domain_tombstones (
        domain TEXT PRIMARY KEY,
        reason TEXT NOT NULL,
        tombstoned_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS claims (
        address TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        local_skeleton TEXT NOT NULL,
        mailbox_tag_hex TEXT NOT NULL,
        ed25519_pk_hex TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        record_json TEXT NOT NULL,
        claim_hash_hex TEXT NOT NULL,
        address_hash_hex TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_claims_domain_skel ON claims(domain, local_skeleton);
      CREATE INDEX IF NOT EXISTS idx_claims_domain_hash ON claims(domain, address_hash_hex);
      CREATE INDEX IF NOT EXISTS idx_claims_tag ON claims(mailbox_tag_hex);

      CREATE TABLE IF NOT EXISTS redirects (
        old_address TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        new_address TEXT NOT NULL,
        record_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_redirects_domain ON redirects(domain);

      CREATE TABLE IF NOT EXISTS domain_revocations (
        address TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        min_valid_epoch INTEGER NOT NULL,
        revoked_pk_hex TEXT NOT NULL,
        record_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_dom_rev_domain ON domain_revocations(domain);

      CREATE TABLE IF NOT EXISTS consumed_invites (
        invite_pk_hex TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        address TEXT NOT NULL,
        consumed_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS revoked_mailbox_keys (
        ed25519_pk_hex TEXT PRIMARY KEY,
        address TEXT NOT NULL,
        domain TEXT NOT NULL,
        revoked_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS domain_kt_log (
        domain TEXT NOT NULL,
        seq INTEGER NOT NULL,
        entry_type TEXT NOT NULL,
        subject TEXT NOT NULL,
        pk_hex TEXT NOT NULL,
        claim_hash_hex TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        timestamp_ms INTEGER NOT NULL,
        leaf_hash_hex TEXT NOT NULL,
        PRIMARY KEY (domain, seq)
      );

      CREATE TABLE IF NOT EXISTS cds_conflicts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        conflict_type TEXT NOT NULL,
        domain TEXT NOT NULL,
        subject TEXT NOT NULL,
        local_hash_hex TEXT NOT NULL,
        remote_hash_hex TEXT NOT NULL,
        peer_url TEXT NOT NULL DEFAULT '',
        details_json TEXT NOT NULL,
        detected_at_ms INTEGER NOT NULL,
        UNIQUE(conflict_type, subject, local_hash_hex, remote_hash_hex)
      );
      CREATE INDEX IF NOT EXISTS idx_cds_conflicts_time ON cds_conflicts(detected_at_ms DESC);

      CREATE TABLE IF NOT EXISTS frames (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        mailbox_tag_hex TEXT NOT NULL,
        lane TEXT NOT NULL,
        frame_kind INTEGER NOT NULL DEFAULT 0,
        coarse_ttl_day INTEGER NOT NULL,
        created_at_ms INTEGER NOT NULL,
        file TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_frames_tag_seq ON frames(mailbox_tag_hex, seq);
      CREATE INDEX IF NOT EXISTS idx_frames_tag_lane_seq ON frames(mailbox_tag_hex, lane, seq);

      CREATE TABLE IF NOT EXISTS passes (
        mailbox_tag_hex TEXT NOT NULL,
        commitment_hex TEXT NOT NULL,
        spent INTEGER NOT NULL DEFAULT 0,
        registered_at_ms INTEGER NOT NULL,
        PRIMARY KEY (mailbox_tag_hex, commitment_hex)
      );
      CREATE INDEX IF NOT EXISTS idx_passes_evict ON passes(spent DESC, registered_at_ms ASC);

      CREATE TABLE IF NOT EXISTS blobs (
        locator_hex TEXT PRIMARY KEY,
        uploader_hash TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_blobs_uploader ON blobs(uploader_hash, created_at_ms);
      CREATE INDEX IF NOT EXISTS idx_blobs_created ON blobs(created_at_ms);

      CREATE TABLE IF NOT EXISTS prekeys (
        mailbox_tag_hex TEXT NOT NULL,
        prekey_id INTEGER NOT NULL,
        kind TEXT NOT NULL,
        x25519_pk_hex TEXT NOT NULL,
        mlkem768_pk_hex TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL,
        sig_hex TEXT NOT NULL,
        PRIMARY KEY (mailbox_tag_hex, prekey_id)
      );
      CREATE INDEX IF NOT EXISTS idx_prekeys_tag_kind ON prekeys(mailbox_tag_hex, kind, expires_at_ms);
    `);

    if (!this.db.prepare(`SELECT val FROM meta WHERE key = 'deletedOnAckCount'`).get()) {
      this.db
        .prepare(`INSERT INTO meta (key, val) VALUES ('deletedOnAckCount', '0')`)
        .run();
    }

    this.#loadOrCreateKtKey();
    this.#initKtLogsCache();
    this.#bootstrapLocalCds(options);
    this.#initSetupState(options);
  }

  #getMeta(key) {
    const row = this.db.prepare(`SELECT val FROM meta WHERE key = ?`).get(key);
    return row ? row.val : null;
  }

  #setMeta(key, val) {
    this.db
      .prepare(`INSERT INTO meta (key, val) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET val = excluded.val`)
      .run(key, String(val));
  }

  #initSetupState(options = {}) {
    if (this.localCdsDomain) {
      this.#setMeta('setup_completed', '1');
      this.#setMeta('setup_mode', 'open');
      this.#setMeta('setup_domain', this.localCdsDomain);
      return;
    }
    const rawOrgDomain = options.orgDomain ?? process.env.FSMP_ORG_DOMAIN ?? '';
    const cleanOrg = String(rawOrgDomain).trim().toLowerCase().replace(/\.fsmp$/, '');
    if (cleanOrg) {
      const parsed = parseDomainName(cleanOrg);
      if (parsed.kind !== 'dns') {
        throw new Error(`FSMP_ORG_DOMAIN must be an official DNS FQDN (e.g. company.it): ${rawOrgDomain}`);
      }
      this.#setMeta('setup_completed', '1');
      this.#setMeta('setup_mode', 'org');
      this.#setMeta('setup_domain', parsed.domain);
    }
  }

  getSetupState() {
    const completed = this.#getMeta('setup_completed') === '1';
    const mode = this.#getMeta('setup_mode') || (this.localCdsDomain ? 'open' : null);
    const domain = this.#getMeta('setup_domain') || this.localCdsDomain || null;
    return { completed, mode, domain };
  }

  isSetupCompleted() {
    return this.getSetupState().completed;
  }

  ensureSetupToken() {
    if (this.isSetupCompleted()) return null;
    if (fs.existsSync(this.setupTokenPath)) {
      const existing = fs.readFileSync(this.setupTokenPath, 'utf8').trim();
      if (/^[0-9a-f]{64}$/i.test(existing)) {
        return existing.toLowerCase();
      }
    }
    const token = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(this.setupTokenPath, `${token}\n`, { mode: 0o600 });
    try {
      fs.chmodSync(this.setupTokenPath, 0o600);
    } catch {}
    return token;
  }

  verifySetupToken(candidate) {
    if (this.isSetupCompleted()) return false;
    const expected = this.ensureSetupToken();
    if (!expected || typeof candidate !== 'string') return false;
    const a = Buffer.from(expected, 'utf8');
    const b = Buffer.from(candidate.trim().toLowerCase(), 'utf8');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }

  #removeSetupToken() {
    try {
      if (fs.existsSync(this.setupTokenPath)) fs.unlinkSync(this.setupTokenPath);
    } catch {}
  }

  completeOpenSetup(rawBase, rawSeedHex = null, powBitsOverride = null) {
    const base = String(rawBase || '').trim().toLowerCase();
    const seedHex =
      rawSeedHex && /^[0-9a-f]{64}$/i.test(String(rawSeedHex).trim())
        ? String(rawSeedHex).trim().toLowerCase()
        : crypto.randomBytes(32).toString('hex');
    const privKey = blake3(
      Buffer.concat([Buffer.from('FSMP-DOMAIN-ROOT-SK-v2', 'utf8'), Buffer.from(seedHex, 'hex')]),
    );
    const pkBytes = ed25519.getPublicKey(privKey);
    const domain = deriveSovereignDomain(base, pkBytes);
    const domainPkHex = bytesToHex(pkBytes);
    const powBits = Number(powBitsOverride ?? this.domainPowBitsDefault);
    const now = Date.now();
    const domainClaim = mineAndSignDomainRootClaim({
      domain,
      domainSk: privKey,
      mode: 'open',
      defaultPolicyTag: 'model-a',
      originRelayPkHex: this.ktPkHex,
      epoch: 1,
      createdAtMs: now,
      difficultyBits: powBits,
    });
    const claimHashHex = bytesToHex(
      blake3(
        utf8(
          `FSMP-DOMAIN-ROOT-v2|${domainClaim.domain}|${domainClaim.domainPkHex}|${domainClaim.mode}|${domainClaim.defaultPolicyTag}|${domainClaim.originRelayPkHex}|${domainClaim.epoch}|${domainClaim.createdAtMs}|${domainClaim.powNonce}`,
        ),
      ),
    );
    fs.writeFileSync(
      this.cdsKeyPath,
      JSON.stringify({ base, domain, seedHex, domainSkHex: bytesToHex(privKey) }, null, 2),
      { mode: 0o600 },
    );
    try {
      fs.chmodSync(this.cdsKeyPath, 0o600);
    } catch {}
    this.localCdsPrivKey = privKey;
    this.localCdsPkHex = domainPkHex;
    this.localCdsDomain = domain;
    this.putDomain({
      domainClaim,
      claimHashHex,
      status: 'active',
      anchorTier: 'sovereign-pow',
      anchorMethod: null,
      originSubnet: '',
      createdAtMs: domainClaim.createdAtMs,
      updatedAtMs: now,
      lastOriginSeenMs: now,
      expiresAtMs: now + 730 * MS_PER_DAY,
    });
    this.appendKtEntry('__domains__', {
      entryType: 'domain_claim',
      subject: domain,
      pkHex: domainPkHex,
      claimHashHex,
      epoch: 1,
      timestampMs: now,
    });
    this.#setMeta('setup_completed', '1');
    this.#setMeta('setup_mode', 'open');
    this.#setMeta('setup_domain', domain);
    this.#removeSetupToken();
    return { domain, domainPkHex, seedHex, domainClaim, claimHashHex };
  }

  completeOrgSetup(rawFqdn) {
    const parsed = parseDomainName(String(rawFqdn || '').trim().toLowerCase().replace(/\.fsmp$/, ''));
    if (parsed.kind !== 'dns') {
      throw new Error('Organizational setup requires an official DNS FQDN (e.g. company.it)');
    }
    this.localCdsDomain = null;
    this.localCdsPrivKey = null;
    this.localCdsPkHex = null;
    this.#setMeta('setup_completed', '1');
    this.#setMeta('setup_mode', 'org');
    this.#setMeta('setup_domain', parsed.domain);
    this.#removeSetupToken();
    return { mode: 'org', domain: parsed.domain };
  }

  #loadOrCreateKtKey() {
    if (fs.existsSync(this.ktKeyPath)) {
      const parsed = JSON.parse(fs.readFileSync(this.ktKeyPath, 'utf8'));
      if (parsed?.relayKtSkHex && /^[0-9a-f]{64}$/i.test(parsed.relayKtSkHex)) {
        this.ktPrivKey = hexToBytes(parsed.relayKtSkHex);
        this.ktPkHex = bytesToHex(ed25519.getPublicKey(this.ktPrivKey));
        return;
      }
    }
    this.ktPrivKey = new Uint8Array(crypto.randomBytes(32));
    this.ktPkHex = bytesToHex(ed25519.getPublicKey(this.ktPrivKey));
    fs.writeFileSync(
      this.ktKeyPath,
      JSON.stringify({ relayKtSkHex: bytesToHex(this.ktPrivKey), relayKtPkHex: this.ktPkHex }, null, 2),
      { mode: 0o600 },
    );
    try {
      fs.chmodSync(this.ktKeyPath, 0o600);
    } catch {}
  }

  #bootstrapLocalCds(options = {}) {
    let rawBase = options.cdsBaseName ?? process.env.FSMP_CDS_BASE ?? '';
    let base = String(rawBase).trim().toLowerCase();
    this.localCdsDomain = null;
    this.localCdsPrivKey = null;
    this.localCdsPkHex = null;

    let savedKey = null;
    if (fs.existsSync(this.cdsKeyPath)) {
      try {
        savedKey = JSON.parse(fs.readFileSync(this.cdsKeyPath, 'utf8'));
        if (!base && savedKey?.base) {
          base = String(savedKey.base).trim().toLowerCase();
        }
      } catch {}
    }
    if (!base) return;

    const rawSeedHex = options.cdsSeedHex ?? process.env.FSMP_CDS_SEED_HEX ?? '';
    if (rawSeedHex && /^[0-9a-f]{64}$/i.test(rawSeedHex.trim())) {
      this.localCdsPrivKey = blake3(
        Buffer.concat([Buffer.from('FSMP-DOMAIN-ROOT-SK-v2', 'utf8'), Buffer.from(rawSeedHex.trim(), 'hex')]),
      );
    } else if (savedKey?.domainSkHex && /^[0-9a-f]{64}$/i.test(savedKey.domainSkHex)) {
      this.localCdsPrivKey = hexToBytes(savedKey.domainSkHex);
    }
    if (!this.localCdsPrivKey) {
      this.localCdsPrivKey = new Uint8Array(crypto.randomBytes(32));
      fs.writeFileSync(
        this.cdsKeyPath,
        JSON.stringify({ base, domainSkHex: bytesToHex(this.localCdsPrivKey) }, null, 2),
        { mode: 0o600 },
      );
      try {
        fs.chmodSync(this.cdsKeyPath, 0o600);
      } catch {}
    }

    const pkBytes = ed25519.getPublicKey(this.localCdsPrivKey);
    this.localCdsPkHex = bytesToHex(pkBytes);
    this.localCdsDomain = deriveSovereignDomain(base, pkBytes);

    if (!this.getDomain(this.localCdsDomain)) {
      const powBits = Number(
        options.domainPowBits ??
          (options.claimPowBits !== undefined ? Number(options.claimPowBits) + 2 : undefined) ??
          (Number(process.env.FSMP_POW_BITS ?? 14) + 2),
      );
      const now = Date.now();
      const domainClaim = mineAndSignDomainRootClaim({
        domain: this.localCdsDomain,
        domainSk: this.localCdsPrivKey,
        mode: 'open',
        defaultPolicyTag: 'model-a',
        originRelayPkHex: this.ktPkHex,
        epoch: 1,
        createdAtMs: now,
        difficultyBits: powBits,
      });
      const claimHashHex = bytesToHex(
        blake3(
          utf8(
            `FSMP-DOMAIN-ROOT-v2|${domainClaim.domain}|${domainClaim.domainPkHex}|${domainClaim.mode}|${domainClaim.defaultPolicyTag}|${domainClaim.originRelayPkHex}|${domainClaim.epoch}|${domainClaim.createdAtMs}|${domainClaim.powNonce}`,
          ),
        ),
      );
      this.putDomain({
        domainClaim,
        claimHashHex,
        status: 'active',
        anchorTier: 'sovereign-pow',
        anchorMethod: null,
        originSubnet: '',
        createdAtMs: domainClaim.createdAtMs,
        updatedAtMs: now,
        lastOriginSeenMs: now,
        expiresAtMs: now + 730 * MS_PER_DAY,
      });
      this.appendKtEntry('__domains__', {
        entryType: 'domain_claim',
        subject: this.localCdsDomain,
        pkHex: domainClaim.domainPkHex,
        claimHashHex,
        epoch: 1,
        timestampMs: now,
      });
    }
  }

  signLocalCdsBind(domain, address, ed25519PkHex) {
    if (!this.localCdsDomain || !this.localCdsPrivKey || domain !== this.localCdsDomain) {
      return null;
    }
    return {
      domainPkHex: this.localCdsPkHex,
      cdsBindSigHex: signCdsGenesisBind(this.localCdsPrivKey, address, ed25519PkHex),
    };
  }

  #initKtLogsCache() {
    this.ktLogs = new Map();
    const rows = this.db
      .prepare(
        `SELECT domain, seq, entry_type, subject, pk_hex, claim_hash_hex, epoch, timestamp_ms, leaf_hash_hex
         FROM domain_kt_log ORDER BY domain ASC, seq ASC`,
      )
      .all();

    for (const r of rows) {
      let bucket = this.ktLogs.get(r.domain);
      if (!bucket) {
        bucket = { entries: [], leaves: [], latestBySubject: new Map(), rootHex: null };
        this.ktLogs.set(r.domain, bucket);
      }
      const entry = {
        entryType: r.entry_type,
        subject: r.subject,
        pkHex: r.pk_hex,
        claimHashHex: r.claim_hash_hex,
        epoch: r.epoch,
        timestampMs: r.timestamp_ms,
      };
      const idx = bucket.entries.length;
      bucket.entries.push(entry);
      bucket.leaves.push(hexToBytes(r.leaf_hash_hex));
      bucket.latestBySubject.set(r.subject, idx);
    }
    for (const bucket of this.ktLogs.values()) {
      bucket.rootHex = bytesToHex(computeKtTreeRoot(bucket.leaves, 0, bucket.leaves.length));
    }
  }

  #getOrCreateKtBucket(domain) {
    const dom = String(domain || '__domains__').trim().toLowerCase();
    let bucket = this.ktLogs.get(dom);
    if (!bucket) {
      bucket = {
        entries: [],
        leaves: [],
        latestBySubject: new Map(),
        rootHex: bytesToHex(computeKtTreeRoot([], 0, 0)),
      };
      this.ktLogs.set(dom, bucket);
    }
    return { dom, bucket };
  }

  appendKtEntry(domain, entry) {
    const { dom, bucket } = this.#getOrCreateKtBucket(domain);
    const normalized = {
      entryType: entry.entryType,
      subject: entry.subject,
      pkHex: String(entry.pkHex || '').toLowerCase(),
      claimHashHex: String(entry.claimHashHex || '').toLowerCase(),
      epoch: Number(entry.epoch || 0),
      timestampMs: Number(entry.timestampMs || Date.now()),
    };
    const leafHash = computeKtLeafHash(normalized);
    const leafHashHex = bytesToHex(leafHash);
    const seq = bucket.entries.length;
    this.db
      .prepare(
        `INSERT INTO domain_kt_log (domain, seq, entry_type, subject, pk_hex, claim_hash_hex, epoch, timestamp_ms, leaf_hash_hex)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        dom,
        seq,
        normalized.entryType,
        normalized.subject,
        normalized.pkHex,
        normalized.claimHashHex,
        normalized.epoch,
        normalized.timestampMs,
        leafHashHex,
      );
    bucket.entries.push(normalized);
    bucket.leaves.push(leafHash);
    bucket.latestBySubject.set(normalized.subject, seq);
    bucket.rootHex = bytesToHex(computeKtTreeRoot(bucket.leaves, 0, bucket.leaves.length));
    return { leafIndex: seq, treeSize: bucket.entries.length, leafHashHex };
  }

  getKtSth(domain = '__domains__', timestampMs = Date.now()) {
    const { dom, bucket } = this.#getOrCreateKtBucket(domain);
    const treeSize = bucket.leaves.length;
    const rootHex = bucket.rootHex || bytesToHex(computeKtTreeRoot(bucket.leaves, 0, treeSize));
    return signKtSth(dom, treeSize, rootHex, timestampMs, this.ktPrivKey, this.ktPkHex);
  }

  getKtInclusionProofForSubject(domain, subject) {
    const { bucket } = this.#getOrCreateKtBucket(domain);
    const idx = bucket.latestBySubject.get(subject);
    if (idx === undefined) return null;
    return buildKtInclusionProof(idx, bucket.leaves, bucket.entries[idx]);
  }

  getKtConsistencyProof(domain, fromSize, toSize = null) {
    const { bucket } = this.#getOrCreateKtBucket(domain);
    const m = Number(fromSize);
    const n = toSize !== null && toSize !== undefined ? Number(toSize) : bucket.leaves.length;
    if (!Number.isInteger(m) || !Number.isInteger(n) || m < 0 || n > bucket.leaves.length || m > n) {
      throw Object.assign(new Error('Invalid KT consistency range'), { statusCode: 400 });
    }
    const fromRootHex = bytesToHex(computeKtTreeRoot(bucket.leaves, 0, m));
    const toRootHex = bytesToHex(computeKtTreeRoot(bucket.leaves, 0, n));
    const proof = buildKtConsistencyProof(m, n, bucket.leaves);
    return { fromSize: m, toSize: n, fromRootHex, toRootHex, proof };
  }

  getKtEntries(domain, start = 0, limit = 100) {
    const { bucket } = this.#getOrCreateKtBucket(domain);
    const s = Math.max(0, Number(start) || 0);
    const lim = Math.max(1, Math.min(500, Number(limit) || 100));
    return {
      treeSize: bucket.leaves.length,
      entries: bucket.entries.slice(s, s + lim).map((entry, i) => ({
        index: s + i,
        leafHashHex: bytesToHex(bucket.leaves[s + i]),
        entry,
      })),
    };
  }

  // --- Level-1 Domain Registry ---
  putDomain(rec) {
    const info = parseDomainName(rec.domainClaim.domain);
    const row = {
      ...rec,
      domainClaim: { ...rec.domainClaim, domain: info.domain },
      status: rec.status || 'active',
      anchorTier: rec.anchorTier || (info.kind === 'dns' ? 'dns-verified' : 'sovereign-pow'),
      anchorMethod: rec.anchorMethod ?? null,
      originSubnet: rec.originSubnet || '',
    };
    this.db
      .prepare(
        `INSERT OR REPLACE INTO domains
         (domain, mode, status, anchor_tier, anchor_method, skeleton_key, domain_pk_hex, origin_relay_pk_hex, origin_subnet, record_json, claim_hash_hex, created_at_ms, updated_at_ms, last_origin_seen_ms, expires_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        info.domain,
        row.domainClaim.mode,
        row.status,
        row.anchorTier,
        row.anchorMethod,
        info.skeleton,
        row.domainClaim.domainPkHex.toLowerCase(),
        row.domainClaim.originRelayPkHex.toLowerCase(),
        row.originSubnet,
        JSON.stringify(row),
        row.claimHashHex,
        row.createdAtMs,
        row.updatedAtMs,
        row.lastOriginSeenMs ?? row.updatedAtMs,
        row.expiresAtMs,
      );
    return row;
  }

  getDomain(domain) {
    const clean = String(domain || '').trim().toLowerCase().replace(/\.fsmp$/, '');
    const row = this.db.prepare(`SELECT record_json FROM domains WHERE domain = ?`).get(clean);
    return row ? JSON.parse(row.record_json) : null;
  }

  getDomains({ mode = null, status = null } = {}) {
    let sql = `SELECT record_json FROM domains WHERE 1=1`;
    const params = [];
    if (mode) {
      sql += ` AND mode = ?`;
      params.push(mode);
    }
    if (status) {
      sql += ` AND status = ?`;
      params.push(status);
    }
    sql += ` ORDER BY domain ASC`;
    return this.db.prepare(sql).all(...params).map((r) => JSON.parse(r.record_json));
  }

  countActiveSovereignDomainsByRelay(originRelayPkHex, excludeDomain = '') {
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM domains
         WHERE origin_relay_pk_hex = ? AND domain NOT LIKE '%.%' AND domain != ?`,
      )
      .get(originRelayPkHex.toLowerCase(), excludeDomain.toLowerCase());
    return row?.cnt ?? 0;
  }

  countActiveSovereignDomainsBySubnet(originSubnet, excludeDomain = '') {
    if (!originSubnet) return 0;
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS cnt FROM domains
         WHERE origin_subnet = ? AND domain NOT LIKE '%.%' AND domain != ?`,
      )
      .get(originSubnet, excludeDomain.toLowerCase());
    return row?.cnt ?? 0;
  }

  isDomainTombstoned(domain) {
    const clean = String(domain || '').trim().toLowerCase().replace(/\.fsmp$/, '');
    return !!this.db.prepare(`SELECT 1 FROM domain_tombstones WHERE domain = ?`).get(clean);
  }

  tombstoneDomain(domain, reason, nowMs = Date.now()) {
    const clean = String(domain || '').trim().toLowerCase().replace(/\.fsmp$/, '');
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare(
          `INSERT OR REPLACE INTO domain_tombstones (domain, reason, tombstoned_at_ms) VALUES (?, ?, ?)`,
        )
        .run(clean, reason, nowMs);
      this.db.prepare(`DELETE FROM domains WHERE domain = ?`).run(clean);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  putDomainCommit(commitHex, nowMs = Date.now()) {
    this.db
      .prepare(`INSERT OR IGNORE INTO domain_commits (commit_hex, created_at_ms) VALUES (?, ?)`)
      .run(commitHex.toLowerCase(), nowMs);
  }

  hasDomainCommit(commitHex, maxAgeMs = 48 * 3600 * 1000, nowMs = Date.now()) {
    const row = this.db
      .prepare(`SELECT created_at_ms FROM domain_commits WHERE commit_hex = ?`)
      .get(commitHex.toLowerCase());
    if (!row) return false;
    return nowMs - row.created_at_ms <= maxAgeMs;
  }

  countDomainMailboxes(domain) {
    const row = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM claims WHERE domain = ?`)
      .get(domain.toLowerCase());
    return row?.cnt ?? 0;
  }

  // --- Level-2 Mailbox Claims, Redirects, Revocations & Conflicts ---
  getClaims(domain = null) {
    if (domain) {
      return this.db
        .prepare(`SELECT record_json FROM claims WHERE domain = ?`)
        .all(domain.toLowerCase())
        .map((r) => JSON.parse(r.record_json));
    }
    return this.db.prepare(`SELECT record_json FROM claims`).all().map((r) => JSON.parse(r.record_json));
  }

  getClaim(address) {
    const row = this.db
      .prepare(`SELECT record_json FROM claims WHERE address = ?`)
      .get(address.toLowerCase());
    return row ? JSON.parse(row.record_json) : null;
  }

  getClaimsByMailboxTag(mailboxTagHex, nowMs = Date.now()) {
    const rows = this.db
      .prepare(
        `SELECT record_json FROM claims WHERE mailbox_tag_hex = ? AND expires_at_ms > ?`,
      )
      .all(mailboxTagHex.toLowerCase(), nowMs);
    return rows.map((r) => JSON.parse(r.record_json));
  }

  getClaimsByDomainAndPrefix(domain, prefixHex, nowMs = Date.now()) {
    const prefix = String(prefixHex || '').toLowerCase();
    if (!/^[0-9a-f]{1,8}$/.test(prefix)) return [];
    const lastCharCode = prefix.charCodeAt(prefix.length - 1);
    const upperBound = prefix.slice(0, -1) + String.fromCharCode(lastCharCode + 1);
    const rows = this.db
      .prepare(
        `SELECT record_json FROM claims
         WHERE domain = ? AND address_hash_hex >= ? AND address_hash_hex < ? AND expires_at_ms > ?`,
      )
      .all(domain.toLowerCase(), prefix, upperBound, nowMs);
    return rows.map((r) => JSON.parse(r.record_json));
  }

  putClaim(record) {
    const parsed = parseFsmpAddress(record.claim.address);
    this.db
      .prepare(
        `INSERT OR REPLACE INTO claims
         (address, domain, local_skeleton, mailbox_tag_hex, ed25519_pk_hex, epoch, record_json, claim_hash_hex, address_hash_hex, updated_at_ms, expires_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        parsed.canonical,
        parsed.domain,
        parsed.localSkeleton,
        record.claim.mailboxTagHex.toLowerCase(),
        record.claim.ed25519PkHex.toLowerCase(),
        record.claim.epoch,
        JSON.stringify(record),
        record.claimHashHex,
        record.addressHashHex,
        record.updatedAtMs,
        record.expiresAtMs,
      );
  }

  findConflictingClaimByLocalSkeleton(domain, localSkeleton, excludeAddress, nowMs = Date.now()) {
    const rows = this.db
      .prepare(
        `SELECT record_json FROM claims
         WHERE domain = ? AND local_skeleton = ? AND address != ? AND expires_at_ms > ?`,
      )
      .all(domain.toLowerCase(), localSkeleton, excludeAddress.toLowerCase(), nowMs);
    return rows.map((r) => JSON.parse(r.record_json));
  }

  putRedirect(redirect) {
    this.db
      .prepare(
        `INSERT OR REPLACE INTO redirects (old_address, domain, new_address, record_json, updated_at_ms)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(
        redirect.oldAddress,
        redirect.oldDomain,
        redirect.newAddress,
        JSON.stringify(redirect),
        redirect.timestampMs,
      );
  }

  getRedirect(oldAddress) {
    const row = this.db
      .prepare(`SELECT record_json FROM redirects WHERE old_address = ?`)
      .get(String(oldAddress || '').trim().toLowerCase());
    return row ? JSON.parse(row.record_json) : null;
  }

  getRedirects(domain = null) {
    if (domain) {
      return this.db
        .prepare(`SELECT record_json FROM redirects WHERE domain = ?`)
        .all(domain.toLowerCase())
        .map((r) => JSON.parse(r.record_json));
    }
    return this.db.prepare(`SELECT record_json FROM redirects`).all().map((r) => JSON.parse(r.record_json));
  }

  isInviteConsumed(invitePkHex) {
    const pk = String(invitePkHex || '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pk)) return false;
    return !!this.db.prepare(`SELECT 1 FROM consumed_invites WHERE invite_pk_hex = ?`).get(pk);
  }

  markInviteConsumed(invitePkHex, domain, address, consumedAtMs = Date.now()) {
    const pk = String(invitePkHex || '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pk)) return;
    this.db
      .prepare(
        `INSERT OR IGNORE INTO consumed_invites (invite_pk_hex, domain, address, consumed_at_ms)
         VALUES (?, ?, ?, ?)`,
      )
      .run(pk, domain.toLowerCase(), address.toLowerCase(), consumedAtMs);
  }

  isMailboxKeyRevoked(ed25519PkHex) {
    const pk = String(ed25519PkHex || '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pk)) return false;
    return !!this.db.prepare(`SELECT 1 FROM revoked_mailbox_keys WHERE ed25519_pk_hex = ?`).get(pk);
  }

  getDomainRevocations(domain = null) {
    if (domain) {
      return this.db
        .prepare(`SELECT record_json FROM domain_revocations WHERE domain = ?`)
        .all(domain.toLowerCase())
        .map((r) => JSON.parse(r.record_json));
    }
    return this.db.prepare(`SELECT record_json FROM domain_revocations`).all().map((r) => JSON.parse(r.record_json));
  }

  getDomainRevocation(address) {
    const row = this.db
      .prepare(`SELECT record_json FROM domain_revocations WHERE address = ?`)
      .get(address.toLowerCase());
    return row ? JSON.parse(row.record_json) : null;
  }

  putDomainRevocation(revRecord) {
    const addr = revRecord.address.toLowerCase();
    const dom = revRecord.domain.toLowerCase();
    const existingClaim = this.getClaim(addr);
    let evicted = false;
    let evictedClaim = null;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare(
          `INSERT OR REPLACE INTO domain_revocations (address, domain, min_valid_epoch, revoked_pk_hex, record_json, updated_at_ms)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(
          addr,
          dom,
          revRecord.minValidEpoch,
          revRecord.revokedEd25519PkHex || '*',
          JSON.stringify(revRecord),
          revRecord.timestampMs,
        );
      if (revRecord.revokedEd25519PkHex) {
        this.db
          .prepare(
            `INSERT OR REPLACE INTO revoked_mailbox_keys (ed25519_pk_hex, address, domain, revoked_at_ms)
             VALUES (?, ?, ?, ?)`,
          )
          .run(revRecord.revokedEd25519PkHex.toLowerCase(), addr, dom, revRecord.timestampMs);
      }
      if (existingClaim) {
        const epMatch = existingClaim.claim.epoch < revRecord.minValidEpoch;
        const pkMatch =
          !revRecord.revokedEd25519PkHex ||
          existingClaim.claim.ed25519PkHex.toLowerCase() === revRecord.revokedEd25519PkHex.toLowerCase();
        if (epMatch || pkMatch) {
          this.db.prepare(`DELETE FROM claims WHERE address = ?`).run(addr);
          const tagHex = existingClaim.claim.mailboxTagHex.toLowerCase();
          const evictedPkHex = existingClaim.claim.ed25519PkHex.toLowerCase();
          this.db
            .prepare(
              `INSERT OR REPLACE INTO revoked_mailbox_keys (ed25519_pk_hex, address, domain, revoked_at_ms)
               VALUES (?, ?, ?, ?)`,
            )
            .run(evictedPkHex, addr, dom, revRecord.timestampMs);
          evicted = true;
          evictedClaim = {
            address: addr,
            mailboxTagHex: tagHex,
            ed25519PkHex: evictedPkHex,
          };
          const { cnt } = this.db
            .prepare(`SELECT COUNT(*) AS cnt FROM claims WHERE mailbox_tag_hex = ?`)
            .get(tagHex);
          if (cnt === 0) {
            this.db.prepare(`DELETE FROM prekeys WHERE mailbox_tag_hex = ?`).run(tagHex);
            this.db.prepare(`DELETE FROM passes WHERE mailbox_tag_hex = ?`).run(tagHex);
          }
        }
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return { evicted, evictedClaim };
  }

  recordCdsConflict({
    conflictType,
    domain,
    subject,
    localHashHex,
    remoteHashHex,
    peerUrl = '',
    details = {},
    detectedAtMs = Date.now(),
  }) {
    this.db
      .prepare(
        `INSERT OR IGNORE INTO cds_conflicts
         (conflict_type, domain, subject, local_hash_hex, remote_hash_hex, peer_url, details_json, detected_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        conflictType,
        String(domain || '').toLowerCase(),
        String(subject || '').toLowerCase(),
        String(localHashHex || '').toLowerCase(),
        String(remoteHashHex || '').toLowerCase(),
        String(peerUrl || ''),
        JSON.stringify(details),
        detectedAtMs,
      );
  }

  getCdsConflicts(limit = 100) {
    const lim = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.db
      .prepare(
        `SELECT id, conflict_type, domain, subject, local_hash_hex, remote_hash_hex, peer_url, details_json, detected_at_ms
         FROM cds_conflicts ORDER BY detected_at_ms DESC, id DESC LIMIT ?`,
      )
      .all(lim)
      .map((r) => ({
        id: r.id,
        conflictType: r.conflict_type,
        domain: r.domain,
        subject: r.subject,
        localHashHex: r.local_hash_hex,
        remoteHashHex: r.remote_hash_hex,
        peerUrl: r.peer_url,
        details: JSON.parse(r.details_json),
        detectedAtMs: r.detected_at_ms,
      }));
  }

  // --- Transport Plane: Prekeys, Blind Passes, 4096B Frames & 256 KiB Blobs ---
  publishPrekeys(mailboxTagHex, signedPrekey, oneTimePrekeys = [], nowMs = Date.now()) {
    const tag = mailboxTagHex.toLowerCase();
    const ins = this.db.prepare(
      `INSERT OR REPLACE INTO prekeys (mailbox_tag_hex, prekey_id, kind, x25519_pk_hex, mlkem768_pk_hex, created_at_ms, expires_at_ms, sig_hex)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db.prepare(`DELETE FROM prekeys WHERE mailbox_tag_hex = ? AND expires_at_ms <= ?`).run(tag, nowMs);
      if (signedPrekey) {
        ins.run(
          tag,
          signedPrekey.prekeyId,
          'signed',
          signedPrekey.x25519PkHex,
          signedPrekey.mlkem768PkHex,
          signedPrekey.createdAtMs,
          signedPrekey.expiresAtMs,
          signedPrekey.sigHex,
        );
        const signedRows = this.db
          .prepare(
            `SELECT prekey_id FROM prekeys WHERE mailbox_tag_hex = ? AND kind = 'signed' ORDER BY created_at_ms DESC`,
          )
          .all(tag);
        for (const oldSigned of signedRows.slice(4)) {
          this.db
            .prepare(`DELETE FROM prekeys WHERE mailbox_tag_hex = ? AND prekey_id = ?`)
            .run(tag, oldSigned.prekey_id);
        }
      }
      for (const otk of oneTimePrekeys) {
        ins.run(
          tag,
          otk.prekeyId,
          'one-time',
          otk.x25519PkHex,
          otk.mlkem768PkHex,
          otk.createdAtMs,
          otk.expiresAtMs,
          otk.sigHex,
        );
      }
      const { cnt } = this.db
        .prepare(`SELECT COUNT(*) AS cnt FROM prekeys WHERE mailbox_tag_hex = ? AND kind = 'one-time'`)
        .get(tag);
      if (cnt > 128) {
        const overflow = cnt - 128;
        this.db
          .prepare(
            `DELETE FROM prekeys WHERE mailbox_tag_hex = ? AND kind = 'one-time' AND prekey_id IN (
               SELECT prekey_id FROM prekeys WHERE mailbox_tag_hex = ? AND kind = 'one-time'
               ORDER BY created_at_ms ASC LIMIT ?
             )`,
          )
          .run(tag, tag, overflow);
      }
      const rem = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM prekeys WHERE mailbox_tag_hex = ? AND kind = 'one-time' AND expires_at_ms > ?`,
        )
        .get(tag, nowMs);
      this.db.exec('COMMIT');
      return rem.cnt;
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  fetchPrekeyBundle(mailboxTagHex, nowMs = Date.now(), options = {}) {
    const tag = mailboxTagHex.toLowerCase();
    const allowOneTimePop = options.allowOneTimePop !== false;
    const mapRow = (r) =>
      r
        ? {
            prekeyId: r.prekey_id,
            kind: r.kind,
            x25519PkHex: r.x25519_pk_hex,
            mlkem768PkHex: r.mlkem768_pk_hex,
            createdAtMs: r.created_at_ms,
            expiresAtMs: r.expires_at_ms,
            sigHex: r.sig_hex,
          }
        : null;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      let otkRow = null;
      if (allowOneTimePop) {
        otkRow = this.db
          .prepare(
            `SELECT prekey_id, kind, x25519_pk_hex, mlkem768_pk_hex, created_at_ms, expires_at_ms, sig_hex
             FROM prekeys
             WHERE mailbox_tag_hex = ? AND kind = 'one-time' AND expires_at_ms > ?
             ORDER BY prekey_id ASC LIMIT 1`,
          )
          .get(tag, nowMs);
        if (otkRow) {
          this.db
            .prepare(`DELETE FROM prekeys WHERE mailbox_tag_hex = ? AND prekey_id = ?`)
            .run(tag, otkRow.prekey_id);
        }
      }
      const signedRow = this.db
        .prepare(
          `SELECT prekey_id, kind, x25519_pk_hex, mlkem768_pk_hex, created_at_ms, expires_at_ms, sig_hex
           FROM prekeys
           WHERE mailbox_tag_hex = ? AND kind = 'signed' AND expires_at_ms > ?
           ORDER BY created_at_ms DESC LIMIT 1`,
        )
        .get(tag, nowMs);
      const { cnt } = this.db
        .prepare(
          `SELECT COUNT(*) AS cnt FROM prekeys WHERE mailbox_tag_hex = ? AND kind = 'one-time' AND expires_at_ms > ?`,
        )
        .get(tag, nowMs);
      this.db.exec('COMMIT');

      const otk = mapRow(otkRow);
      const signed = mapRow(signedRow);
      return {
        prekey: otk || signed || null,
        signedFallback: signed,
        remainingOneTimeCount: cnt,
      };
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  registerPasses(mailboxTagHex, commitmentsHex) {
    const tag = mailboxTagHex.toLowerCase();
    const now = Date.now();
    const stmt = this.db.prepare(
      `INSERT OR IGNORE INTO passes (mailbox_tag_hex, commitment_hex, spent, registered_at_ms) VALUES (?, ?, 0, ?)`,
    );
    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const c of commitmentsHex) {
        stmt.run(tag, c.toLowerCase(), now);
      }
      const { cnt } = this.db
        .prepare(`SELECT COUNT(*) AS cnt FROM passes WHERE mailbox_tag_hex = ?`)
        .get(tag);
      if (cnt > this.maxPassesPerMailbox) {
        const overflow = cnt - this.maxPassesPerMailbox;
        this.db
          .prepare(
            `DELETE FROM passes WHERE mailbox_tag_hex = ? AND commitment_hex IN (
               SELECT commitment_hex FROM passes WHERE mailbox_tag_hex = ?
               ORDER BY spent DESC, registered_at_ms ASC LIMIT ?
             )`,
          )
          .run(tag, tag, overflow);
      }
      const { totalCnt } = this.db.prepare(`SELECT COUNT(*) AS totalCnt FROM passes`).get();
      if (totalCnt > this.maxTotalPasses) {
        const globalOverflow = totalCnt - this.maxTotalPasses;
        this.db
          .prepare(
            `DELETE FROM passes WHERE rowid IN (
               SELECT rowid FROM passes
               ORDER BY spent DESC, registered_at_ms ASC
               LIMIT ?
             )`,
          )
          .run(globalOverflow);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  consumePass(mailboxTagHex, commitmentHex) {
    const res = this.db
      .prepare(
        `UPDATE passes SET spent = 1 WHERE mailbox_tag_hex = ? AND commitment_hex = ? AND spent = 0`,
      )
      .run(mailboxTagHex.toLowerCase(), commitmentHex.toLowerCase());
    return res.changes > 0;
  }

  countMailboxLane(mailboxTagHex, lane) {
    const row = this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM frames WHERE mailbox_tag_hex = ? AND lane = ?`)
      .get(mailboxTagHex.toLowerCase(), lane);
    return row?.cnt ?? 0;
  }

  appendFrame(mailboxTagHex, frameBytes, lane = 'pow', coarseTtlDay) {
    const tag = mailboxTagHex.toLowerCase();
    const normalizedLane = lane === 'priority' ? 'priority' : 'pow';
    const laneCap =
      normalizedLane === 'priority' ? this.maxFramesPerMailbox : this.maxPowFramesPerMailbox;
    const now = Date.now();
    let seq;
    let file;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const evictRows = [];
      const { cnt } = this.db
        .prepare(`SELECT COUNT(*) AS cnt FROM frames WHERE mailbox_tag_hex = ? AND lane = ?`)
        .get(tag, normalizedLane);
      if (cnt >= laneCap) {
        const overflow = cnt - laneCap + 1;
        const old = this.db
          .prepare(
            `SELECT seq, file FROM frames WHERE mailbox_tag_hex = ? AND lane = ? ORDER BY seq ASC LIMIT ?`,
          )
          .all(tag, normalizedLane, overflow);
        for (const r of old) {
          this.db.prepare(`DELETE FROM frames WHERE seq = ?`).run(r.seq);
          evictRows.push(r.file);
        }
      }

      const { totalCnt } = this.db.prepare(`SELECT COUNT(*) AS totalCnt FROM frames`).get();
      if (totalCnt >= this.maxTotalFrames) {
        const globalOverflow = totalCnt - this.maxTotalFrames + 1;
        const oldGlobal = this.db
          .prepare(
            `SELECT seq, file FROM frames
             ORDER BY CASE WHEN lane = 'pow' THEN 0 ELSE 1 END ASC, seq ASC
             LIMIT ?`,
          )
          .all(globalOverflow);
        for (const r of oldGlobal) {
          this.db.prepare(`DELETE FROM frames WHERE seq = ?`).run(r.seq);
          if (r.file) evictRows.push(r.file);
        }
      }

      const ins = this.db
        .prepare(
          `INSERT INTO frames (mailbox_tag_hex, lane, frame_kind, coarse_ttl_day, created_at_ms, file)
           VALUES (?, ?, 0, ?, ?, '')`,
        )
        .run(tag, normalizedLane, coarseTtlDay, now);
      seq = Number(ins.lastInsertRowid);
      file = `${String(seq).padStart(10, '0')}.bin`;
      fs.writeFileSync(path.join(this.framesDir, file), frameBytes);
      this.db.prepare(`UPDATE frames SET file = ? WHERE seq = ?`).run(file, seq);
      this.db.exec('COMMIT');

      for (const oldFile of evictRows) {
        fs.rmSync(path.join(this.framesDir, oldFile), { force: true });
      }
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    return { seq, file, lane: normalizedLane, frameKind: 0, coarseTtlDay };
  }

  pullFrames(mailboxTagHex, afterSeq = 0, limit = 100) {
    const rows = this.db
      .prepare(
        `SELECT seq, lane, frame_kind, coarse_ttl_day, file
         FROM frames
         WHERE mailbox_tag_hex = ? AND seq > ?
         ORDER BY seq ASC
         LIMIT ?`,
      )
      .all(mailboxTagHex.toLowerCase(), afterSeq, limit);
    const out = [];
    for (const r of rows) {
      const p = path.join(this.framesDir, r.file);
      if (!fs.existsSync(p)) continue;
      out.push({
        seq: r.seq,
        lane: r.lane,
        frameKind: r.frame_kind,
        coarseTtlDay: r.coarse_ttl_day,
        dataBase64: fs.readFileSync(p).toString('base64'),
      });
    }
    return out;
  }

  ackFrames(mailboxTagHex, seqs = []) {
    const tag = mailboxTagHex.toLowerCase();
    const cleanSeqs = [...new Set(seqs.map(Number).filter((n) => Number.isInteger(n) && n > 0))];
    if (cleanSeqs.length === 0) return 0;

    const filesToDelete = [];
    let deletedCount = 0;

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const sel = this.db.prepare(`SELECT seq, file FROM frames WHERE mailbox_tag_hex = ? AND seq = ?`);
      const del = this.db.prepare(`DELETE FROM frames WHERE mailbox_tag_hex = ? AND seq = ?`);
      for (const s of cleanSeqs) {
        const row = sel.get(tag, s);
        if (row) {
          const info = del.run(tag, s);
          if (info.changes > 0) {
            deletedCount += info.changes;
            if (row.file) filesToDelete.push(row.file);
          }
        }
      }
      if (deletedCount > 0) {
        const cur = this.db
          .prepare(`SELECT val FROM meta WHERE key = 'deletedOnAckCount'`)
          .get();
        const nextVal = Number(cur?.val ?? 0) + deletedCount;
        this.db
          .prepare(`INSERT OR REPLACE INTO meta (key, val) VALUES ('deletedOnAckCount', ?)`)
          .run(String(nextVal));
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    for (const f of filesToDelete) {
      fs.rmSync(path.join(this.framesDir, f), { force: true });
    }
    return deletedCount;
  }

  putBlob(locatorHex, bytes, uploaderHash = 'anon', nowMs = Date.now()) {
    const loc = locatorHex.toLowerCase();
    const blobPath = path.join(this.blobsDir, `${loc}.bin`);
    const existing = this.db
      .prepare(`SELECT locator_hex FROM blobs WHERE locator_hex = ?`)
      .get(loc);
    if (existing && fs.existsSync(blobPath)) {
      return;
    }

    const toRemoveFiles = [];
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const expired = this.db
        .prepare(`SELECT locator_hex FROM blobs WHERE expires_at_ms <= ?`)
        .all(nowMs);
      for (const r of expired) {
        this.db.prepare(`DELETE FROM blobs WHERE locator_hex = ?`).run(r.locator_hex);
        toRemoveFiles.push(`${r.locator_hex}.bin`);
      }

      const { uploaderCnt } = this.db
        .prepare(`SELECT COUNT(*) AS uploaderCnt FROM blobs WHERE uploader_hash = ?`)
        .get(uploaderHash);
      if (uploaderCnt >= this.maxBlobsPerUploader) {
        const overflow = uploaderCnt - this.maxBlobsPerUploader + 1;
        const oldU = this.db
          .prepare(
            `SELECT locator_hex FROM blobs WHERE uploader_hash = ? ORDER BY created_at_ms ASC LIMIT ?`,
          )
          .all(uploaderHash, overflow);
        for (const r of oldU) {
          this.db.prepare(`DELETE FROM blobs WHERE locator_hex = ?`).run(r.locator_hex);
          toRemoveFiles.push(`${r.locator_hex}.bin`);
        }
      }

      const { totalCnt } = this.db.prepare(`SELECT COUNT(*) AS totalCnt FROM blobs`).get();
      if (totalCnt >= this.maxTotalBlobs) {
        const overflow = totalCnt - this.maxTotalBlobs + 1;
        const oldAll = this.db
          .prepare(`SELECT locator_hex FROM blobs ORDER BY created_at_ms ASC LIMIT ?`)
          .all(overflow);
        for (const r of oldAll) {
          this.db.prepare(`DELETE FROM blobs WHERE locator_hex = ?`).run(r.locator_hex);
          toRemoveFiles.push(`${r.locator_hex}.bin`);
        }
      }

      fs.writeFileSync(blobPath, bytes);
      this.db
        .prepare(
          `INSERT OR REPLACE INTO blobs (locator_hex, uploader_hash, created_at_ms, expires_at_ms)
           VALUES (?, ?, ?, ?)`,
        )
        .run(loc, uploaderHash, nowMs, nowMs + this.blobTtlDays * MS_PER_DAY);
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    for (const f of toRemoveFiles) {
      fs.rmSync(path.join(this.blobsDir, f), { force: true });
    }
  }

  getBlob(locatorHex) {
    if (!/^[0-9a-f]{64}$/.test(locatorHex)) return null;
    const blobPath = path.join(this.blobsDir, `${locatorHex}.bin`);
    if (!fs.existsSync(blobPath)) return null;
    return fs.readFileSync(blobPath);
  }

  pruneExpired(nowMs = Date.now()) {
    const currentUtcDay = Math.floor(nowMs / MS_PER_DAY);
    let expiredClaims = 0;
    let expiredFrames = 0;
    let expiredBlobs = 0;
    let expiredPasses = 0;
    const frameFiles = [];
    const blobFiles = [];

    this.db.exec('BEGIN IMMEDIATE');
    try {
      const cDel = this.db.prepare(`DELETE FROM claims WHERE expires_at_ms < ?`).run(nowMs);
      expiredClaims += cDel.changes;

      this.db
        .prepare(`DELETE FROM domain_commits WHERE created_at_ms < ?`)
        .run(nowMs - 48 * 3600 * 1000);

      const expFrames = this.db
        .prepare(`SELECT seq, file FROM frames WHERE coarse_ttl_day < ?`)
        .all(currentUtcDay);
      for (const r of expFrames) {
        this.db.prepare(`DELETE FROM frames WHERE seq = ?`).run(r.seq);
        if (r.file) frameFiles.push(r.file);
        expiredFrames++;
      }

      const passCutoff = nowMs - this.passTtlDays * MS_PER_DAY;
      const spentCutoff = nowMs - 7 * MS_PER_DAY;
      const pDel = this.db
        .prepare(
          `DELETE FROM passes WHERE registered_at_ms < ? OR (spent = 1 AND registered_at_ms < ?)`,
        )
        .run(passCutoff, spentCutoff);
      expiredPasses += pDel.changes;

      const pkDel = this.db.prepare(`DELETE FROM prekeys WHERE expires_at_ms <= ?`).run(nowMs);
      expiredPasses += pkDel.changes;

      const expBlobs = this.db
        .prepare(`SELECT locator_hex FROM blobs WHERE expires_at_ms < ?`)
        .all(nowMs);
      for (const r of expBlobs) {
        this.db.prepare(`DELETE FROM blobs WHERE locator_hex = ?`).run(r.locator_hex);
        blobFiles.push(`${r.locator_hex}.bin`);
        expiredBlobs++;
      }

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    for (const f of frameFiles) {
      fs.rmSync(path.join(this.framesDir, f), { force: true });
    }
    for (const f of blobFiles) {
      fs.rmSync(path.join(this.blobsDir, f), { force: true });
    }

    return { expiredClaims, expiredFrames, expiredBlobs, expiredPasses };
  }

  stats() {
    const claimCount = this.db.prepare(`SELECT COUNT(*) AS c FROM claims`).get().c;
    const domainCount = this.db.prepare(`SELECT COUNT(*) AS c FROM domains`).get().c;
    const conflictCount = this.db.prepare(`SELECT COUNT(*) AS c FROM cds_conflicts`).get().c;
    const mailboxCount = this.db
      .prepare(`SELECT COUNT(DISTINCT mailbox_tag_hex) AS c FROM frames`)
      .get().c;
    const totalStoredFrames = this.db.prepare(`SELECT COUNT(*) AS c FROM frames`).get().c;
    const priorityStoredFrames = this.db
      .prepare(`SELECT COUNT(*) AS c FROM frames WHERE lane = 'priority'`)
      .get().c;
    const powStoredFrames = this.db
      .prepare(`SELECT COUNT(*) AS c FROM frames WHERE lane = 'pow'`)
      .get().c;
    const blobCount = this.db.prepare(`SELECT COUNT(*) AS c FROM blobs`).get().c;
    const ackRow = this.db
      .prepare(`SELECT val FROM meta WHERE key = 'deletedOnAckCount'`)
      .get();
    const domKt = this.ktLogs.get('__domains__');
    const setup = this.getSetupState();
    return {
      storageEngine: 'sqlite-wal',
      claimCount,
      domainCount,
      conflictCount,
      localCdsDomain: this.localCdsDomain,
      cdsMode: setup.mode,
      dedicatedOrgDomain: setup.mode === 'org' ? setup.domain : null,
      setupCompleted: setup.completed,
      ktTreeSize: domKt ? domKt.leaves.length : 0,
      relayKtPkHex: this.ktPkHex,
      mailboxCount,
      totalStoredFrames,
      maxTotalFrames: this.maxTotalFrames,
      priorityStoredFrames,
      powStoredFrames,
      deletedOnAckCount: Number(ackRow?.val ?? 0),
      blobCount,
      maxTotalBlobs: this.maxTotalBlobs,
      blobCapacityMiB: Math.round((this.maxTotalBlobs * 262144) / 1048576),
    };
  }

  close() {
    if (this.db) {
      try {
        this.db.close();
      } catch {}
      this.db = null;
    }
  }
}
