import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ed25519 } from '@noble/curves/ed25519';
import {
  buildKtConsistencyProof,
  buildKtInclusionProof,
  bytesToHex,
  computeKtLeafHash,
  computeKtTreeRoot,
  confusableAddressSkeleton,
  confusableOrgSkeleton,
  hexToBytes,
  signKtSth,
} from './crypto.js';

const MS_PER_DAY = 86_400_000;

/**
 * SQLite WAL-backed Zero-Knowledge Relay Storage.
 * Stores only signed public NameClaims, opaque 4096B frames (queued per-mailbox and per-lane),
 * blinded pass commitments, and 256 KiB blob chunks.
 */
export class RelayStorage {
  constructor(dataDir, options = {}) {
    this.dataDir = path.resolve(dataDir);
    this.blobsDir = path.join(this.dataDir, 'blobs');
    this.framesDir = path.join(this.dataDir, 'frames');
    this.statePath = path.join(this.dataDir, 'state.json');
    this.dbPath = path.join(this.dataDir, 'relay.sqlite');
    this.ktKeyPath = path.join(this.dataDir, 'relay_kt_key.json');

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

      CREATE TABLE IF NOT EXISTS orgs (
        org TEXT PRIMARY KEY,
        record_json TEXT NOT NULL,
        claim_hash_hex TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS claims (
        address TEXT PRIMARY KEY,
        mailbox_tag_hex TEXT NOT NULL,
        ed25519_pk_hex TEXT NOT NULL,
        record_json TEXT NOT NULL,
        claim_hash_hex TEXT NOT NULL,
        address_hash_hex TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_claims_tag ON claims(mailbox_tag_hex);
      CREATE INDEX IF NOT EXISTS idx_claims_addrhash ON claims(address_hash_hex);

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

      CREATE TABLE IF NOT EXISTS blobs (
        locator_hex TEXT PRIMARY KEY,
        uploader_hash TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_blobs_uploader ON blobs(uploader_hash, created_at_ms);
      CREATE INDEX IF NOT EXISTS idx_blobs_created ON blobs(created_at_ms);

      CREATE TABLE IF NOT EXISTS org_revocations (
        address TEXT PRIMARY KEY,
        org TEXT NOT NULL,
        min_valid_epoch INTEGER NOT NULL,
        revoked_pk_hex TEXT NOT NULL,
        record_json TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_org_rev_org ON org_revocations(org);

      CREATE TABLE IF NOT EXISTS kt_log (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_type TEXT NOT NULL,
        subject TEXT NOT NULL,
        pk_hex TEXT NOT NULL,
        claim_hash_hex TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        timestamp_ms INTEGER NOT NULL,
        leaf_hash_hex TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_kt_subject ON kt_log(subject, seq);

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
      CREATE INDEX IF NOT EXISTS idx_passes_evict ON passes(spent DESC, registered_at_ms ASC);

      CREATE TABLE IF NOT EXISTS consumed_invites (
        invite_pk_hex TEXT PRIMARY KEY,
        org TEXT NOT NULL,
        address TEXT NOT NULL,
        consumed_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS revoked_mailbox_keys (
        ed25519_pk_hex TEXT PRIMARY KEY,
        address TEXT NOT NULL,
        org TEXT NOT NULL,
        revoked_at_ms INTEGER NOT NULL
      );
    `);

    this.#ensureColumn('claims', 'skeleton_key', "TEXT NOT NULL DEFAULT ''");
    this.#ensureColumn('orgs', 'skeleton_key', "TEXT NOT NULL DEFAULT ''");
    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_claims_skeleton ON claims(skeleton_key);
      CREATE INDEX IF NOT EXISTS idx_orgs_skeleton ON orgs(skeleton_key);
    `);

    if (!this.db.prepare(`SELECT val FROM meta WHERE key = 'deletedOnAckCount'`).get()) {
      this.db
        .prepare(`INSERT INTO meta (key, val) VALUES ('deletedOnAckCount', '0')`)
        .run();
    }

    this.#loadOrCreateKtKey();
    this.#migrateLegacyStateJson();
    this.#backfillSkeletons();
    this.#initKtLogCache();
  }

  #ensureColumn(table, col, defSql) {
    const cols = this.db.prepare(`PRAGMA table_info(${table})`).all();
    if (!cols.some((c) => c.name === col)) {
      this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${col} ${defSql}`);
    }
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
    } catch {
      // Ignore chmod failure on platforms without POSIX modes
    }
  }

  #backfillSkeletons() {
    const claimRows = this.db.prepare(`SELECT address, skeleton_key FROM claims`).all();
    if (claimRows.length > 0) {
      this.db.exec('BEGIN IMMEDIATE');
      try {
        const upd = this.db.prepare(`UPDATE claims SET skeleton_key = ? WHERE address = ?`);
        for (const r of claimRows) {
          try {
            const nextSkel = confusableAddressSkeleton(r.address);
            if (nextSkel !== r.skeleton_key) {
              upd.run(nextSkel, r.address);
            }
          } catch {}
        }
        this.db.exec('COMMIT');
      } catch (err) {
        this.db.exec('ROLLBACK');
        throw err;
      }
    }
    const orgRows = this.db.prepare(`SELECT org, skeleton_key FROM orgs`).all();
    if (orgRows.length > 0) {
      this.db.exec('BEGIN IMMEDIATE');
      try {
        const upd = this.db.prepare(`UPDATE orgs SET skeleton_key = ? WHERE org = ?`);
        for (const r of orgRows) {
          try {
            const nextSkel = confusableOrgSkeleton(r.org);
            if (nextSkel !== r.skeleton_key) {
              upd.run(nextSkel, r.org);
            }
          } catch {}
        }
        this.db.exec('COMMIT');
      } catch (err) {
        this.db.exec('ROLLBACK');
        throw err;
      }
    }
  }

  #initKtLogCache() {
    this.ktEntries = [];
    this.ktLeaves = [];
    this.ktLatestBySubject = new Map();

    const rows = this.db
      .prepare(
        `SELECT seq, entry_type, subject, pk_hex, claim_hash_hex, epoch, timestamp_ms, leaf_hash_hex
         FROM kt_log ORDER BY seq ASC`,
      )
      .all();

    if (rows.length === 0) {
      // Deterministically backfill KT log from pre-existing orgs & claims
      const preEntries = [];
      for (const rec of this.getOrgs()) {
        preEntries.push({
          entryType: 'org_claim',
          subject: `org:${rec.orgClaim.org}`,
          pkHex: rec.orgClaim.orgRootPkHex.toLowerCase(),
          claimHashHex: rec.claimHashHex.toLowerCase(),
          epoch: rec.orgClaim.epoch,
          timestampMs: rec.updatedAtMs || Date.now(),
        });
      }
      for (const rec of this.getClaims()) {
        preEntries.push({
          entryType: 'claim',
          subject: rec.claim.address,
          pkHex: rec.claim.ed25519PkHex.toLowerCase(),
          claimHashHex: rec.claimHashHex.toLowerCase(),
          epoch: rec.claim.epoch,
          timestampMs: rec.updatedAtMs || Date.now(),
        });
      }
      preEntries.sort(
        (a, b) => a.timestampMs - b.timestampMs || a.subject.localeCompare(b.subject),
      );
      for (const e of preEntries) {
        this.appendKtEntry(e);
      }
      this.cachedKtRootHex = bytesToHex(computeKtTreeRoot(this.ktLeaves, 0, this.ktLeaves.length));
      return;
    }

    for (let idx = 0; idx < rows.length; idx++) {
      const r = rows[idx];
      const entry = {
        entryType: r.entry_type,
        subject: r.subject,
        pkHex: r.pk_hex,
        claimHashHex: r.claim_hash_hex,
        epoch: r.epoch,
        timestampMs: r.timestamp_ms,
      };
      this.ktEntries.push(entry);
      this.ktLeaves.push(hexToBytes(r.leaf_hash_hex));
      this.ktLatestBySubject.set(r.subject, idx);
    }
    this.cachedKtRootHex = bytesToHex(computeKtTreeRoot(this.ktLeaves, 0, this.ktLeaves.length));
  }

  #migrateLegacyStateJson() {
    const migratedMarker = `${this.statePath}.migrated`;
    if (!fs.existsSync(this.statePath) || fs.existsSync(migratedMarker)) {
      return;
    }
    const raw = fs.readFileSync(this.statePath, 'utf8');
    const legacy = JSON.parse(raw);
    const now = Date.now();

    const insertOrg = this.db.prepare(
      `INSERT OR REPLACE INTO orgs (org, record_json, claim_hash_hex, updated_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?)`,
    );
    const insertClaim = this.db.prepare(
      `INSERT OR REPLACE INTO claims (address, mailbox_tag_hex, ed25519_pk_hex, record_json, claim_hash_hex, address_hash_hex, updated_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    const insertPass = this.db.prepare(
      `INSERT OR REPLACE INTO passes (mailbox_tag_hex, commitment_hex, spent, registered_at_ms) VALUES (?, ?, ?, ?)`,
    );
    const insertFrame = this.db.prepare(
      `INSERT OR REPLACE INTO frames (seq, mailbox_tag_hex, lane, frame_kind, coarse_ttl_day, created_at_ms, file) VALUES (?, ?, ?, ?, ?, ?, ?)`,
    );
    const insertBlob = this.db.prepare(
      `INSERT OR IGNORE INTO blobs (locator_hex, uploader_hash, created_at_ms, expires_at_ms) VALUES (?, ?, ?, ?)`,
    );

    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const [org, rec] of Object.entries(legacy.orgs ?? {})) {
        insertOrg.run(
          org,
          JSON.stringify(rec),
          rec.claimHashHex ?? '',
          rec.updatedAtMs ?? now,
          rec.expiresAtMs ?? now + 730 * MS_PER_DAY,
        );
      }
      for (const [addr, rec] of Object.entries(legacy.claims ?? {})) {
        insertClaim.run(
          addr,
          rec.claim?.mailboxTagHex?.toLowerCase() ?? '',
          rec.claim?.ed25519PkHex?.toLowerCase() ?? '',
          JSON.stringify(rec),
          rec.claimHashHex ?? '',
          rec.addressHashHex ?? '',
          rec.updatedAtMs ?? now,
          rec.expiresAtMs ?? now + 730 * MS_PER_DAY,
        );
      }
      for (const [tag, box] of Object.entries(legacy.passes ?? {})) {
        for (const [commitHex, info] of Object.entries(box ?? {})) {
          insertPass.run(
            tag.toLowerCase(),
            commitHex.toLowerCase(),
            info?.spent ? 1 : 0,
            info?.registeredAtMs ?? now,
          );
        }
      }
      let maxSeq = Number(legacy.nextSeq ?? 1) - 1;
      for (const [tag, queue] of Object.entries(legacy.mailboxes ?? {})) {
        for (const entry of queue ?? []) {
          const seqNum = Number(entry.seq);
          if (seqNum > maxSeq) maxSeq = seqNum;
          insertFrame.run(
            seqNum,
            tag.toLowerCase(),
            'priority',
            Number(entry.frameKind ?? 0),
            Number(entry.coarseTtlDay ?? Math.floor(now / MS_PER_DAY) + 14),
            now,
            entry.file,
          );
        }
      }
      if (maxSeq > 0) {
        const seqExists = this.db
          .prepare(`SELECT seq FROM sqlite_sequence WHERE name = 'frames'`)
          .get();
        if (seqExists) {
          this.db
            .prepare(`UPDATE sqlite_sequence SET seq = MAX(seq, ?) WHERE name = 'frames'`)
            .run(maxSeq);
        } else {
          this.db
            .prepare(`INSERT INTO sqlite_sequence (name, seq) VALUES ('frames', ?)`)
            .run(maxSeq);
        }
      }
      for (const name of fs.readdirSync(this.blobsDir)) {
        if (!name.endsWith('.bin')) continue;
        const loc = name.slice(0, -4).toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(loc)) continue;
        const st = fs.statSync(path.join(this.blobsDir, name));
        insertBlob.run(loc, 'legacy', st.mtimeMs, st.mtimeMs + this.blobTtlDays * MS_PER_DAY);
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }

    fs.renameSync(this.statePath, migratedMarker);
  }

  getClaims() {
    const rows = this.db.prepare(`SELECT record_json FROM claims`).all();
    return rows.map((r) => JSON.parse(r.record_json));
  }

  getClaim(address) {
    const row = this.db
      .prepare(`SELECT record_json FROM claims WHERE address = ?`)
      .get(address);
    return row ? JSON.parse(row.record_json) : null;
  }

  getClaimsByMailboxTag(mailboxTagHex, nowMs = Date.now()) {
    const rows = this.db
      .prepare(
        `SELECT record_json, expires_at_ms FROM claims WHERE mailbox_tag_hex = ? AND expires_at_ms > ?`,
      )
      .all(mailboxTagHex.toLowerCase(), nowMs);
    return rows.map((r) => JSON.parse(r.record_json));
  }

  getClaimsByAddressHashPrefix(prefixHex, nowMs = Date.now()) {
    const prefix = String(prefixHex || '').toLowerCase();
    if (!/^[0-9a-f]{1,8}$/.test(prefix)) return [];
    const lastCharCode = prefix.charCodeAt(prefix.length - 1);
    const upperBound = prefix.slice(0, -1) + String.fromCharCode(lastCharCode + 1);
    const rows = this.db
      .prepare(
        `SELECT record_json FROM claims
         WHERE address_hash_hex >= ? AND address_hash_hex < ? AND expires_at_ms > ?`,
      )
      .all(prefix, upperBound, nowMs);
    return rows.map((r) => JSON.parse(r.record_json));
  }

  isInviteConsumed(invitePkHex) {
    const pk = String(invitePkHex || '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pk)) return false;
    return !!this.db.prepare(`SELECT 1 FROM consumed_invites WHERE invite_pk_hex = ?`).get(pk);
  }

  markInviteConsumed(invitePkHex, org, address, consumedAtMs = Date.now()) {
    const pk = String(invitePkHex || '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pk)) return;
    this.db
      .prepare(
        `INSERT OR IGNORE INTO consumed_invites (invite_pk_hex, org, address, consumed_at_ms)
         VALUES (?, ?, ?, ?)`,
      )
      .run(pk, org.toLowerCase(), address.toLowerCase(), consumedAtMs);
  }

  isMailboxKeyRevoked(ed25519PkHex) {
    const pk = String(ed25519PkHex || '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pk)) return false;
    return !!this.db.prepare(`SELECT 1 FROM revoked_mailbox_keys WHERE ed25519_pk_hex = ?`).get(pk);
  }

  markMailboxKeyRevoked(ed25519PkHex, address, org, revokedAtMs = Date.now()) {
    const pk = String(ed25519PkHex || '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pk)) return;
    this.db
      .prepare(
        `INSERT OR REPLACE INTO revoked_mailbox_keys (ed25519_pk_hex, address, org, revoked_at_ms)
         VALUES (?, ?, ?, ?)`,
      )
      .run(pk, address.toLowerCase(), org.toLowerCase(), revokedAtMs);
  }

  putClaim(record) {
    const skel = confusableAddressSkeleton(record.claim.address);
    this.db
      .prepare(
        `INSERT OR REPLACE INTO claims (address, mailbox_tag_hex, ed25519_pk_hex, skeleton_key, record_json, claim_hash_hex, address_hash_hex, updated_at_ms, expires_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        record.claim.address,
        record.claim.mailboxTagHex.toLowerCase(),
        record.claim.ed25519PkHex.toLowerCase(),
        skel,
        JSON.stringify(record),
        record.claimHashHex,
        record.addressHashHex,
        record.updatedAtMs,
        record.expiresAtMs,
      );
  }

  findConflictingClaimBySkeleton(skeletonKey, excludeAddress, nowMs = Date.now()) {
    const rows = this.db
      .prepare(
        `SELECT record_json FROM claims WHERE skeleton_key = ? AND address != ? AND expires_at_ms > ?`,
      )
      .all(skeletonKey, excludeAddress, nowMs);
    return rows.map((r) => JSON.parse(r.record_json));
  }

  deleteOrgClaimsByOrg(org, rootPkToEvict = null) {
    const suffix = `@${org.toLowerCase()}`;
    const suffixLen = suffix.length;
    const rows = this.db
      .prepare(
        `SELECT address, record_json FROM claims
         WHERE SUBSTR(address, 1, 2) = 'o:'
           AND LENGTH(address) > ?
           AND SUBSTR(address, -?) = ?`,
      )
      .all(2 + suffixLen, suffixLen, suffix);
    const evictedClaims = [];
    const nowMs = Date.now();
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const delClaim = this.db.prepare(`DELETE FROM claims WHERE address = ?`);
      const markRevokedKey = this.db.prepare(
        `INSERT OR REPLACE INTO revoked_mailbox_keys (ed25519_pk_hex, address, org, revoked_at_ms)
         VALUES (?, ?, ?, ?)`,
      );
      const countByTag = this.db.prepare(
        `SELECT COUNT(*) AS cnt FROM claims WHERE mailbox_tag_hex = ?`,
      );
      const delPrekeys = this.db.prepare(`DELETE FROM prekeys WHERE mailbox_tag_hex = ?`);
      const delPasses = this.db.prepare(`DELETE FROM passes WHERE mailbox_tag_hex = ?`);
      for (const r of rows) {
        const rec = JSON.parse(r.record_json);
        if (!rootPkToEvict || rec.claim.orgRootPkHex === rootPkToEvict) {
          delClaim.run(r.address);
          const tagHex = rec.claim.mailboxTagHex.toLowerCase();
          const pkHex = rec.claim.ed25519PkHex.toLowerCase();
          markRevokedKey.run(pkHex, r.address.toLowerCase(), org.toLowerCase(), nowMs);
          evictedClaims.push({
            address: r.address,
            mailboxTagHex: tagHex,
            ed25519PkHex: pkHex,
          });
          const { cnt } = countByTag.get(tagHex);
          if (cnt === 0) {
            delPrekeys.run(tagHex);
            delPasses.run(tagHex);
          }
        }
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
    return { removed: evictedClaims.length, evictedClaims };
  }

  getOrgs() {
    const rows = this.db.prepare(`SELECT record_json FROM orgs`).all();
    return rows.map((r) => JSON.parse(r.record_json));
  }

  getOrg(org) {
    const row = this.db
      .prepare(`SELECT record_json FROM orgs WHERE org = ?`)
      .get(org);
    return row ? JSON.parse(row.record_json) : null;
  }

  putOrg(record) {
    const skel = confusableOrgSkeleton(record.orgClaim.org);
    this.db
      .prepare(
        `INSERT OR REPLACE INTO orgs (org, skeleton_key, record_json, claim_hash_hex, updated_at_ms, expires_at_ms)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        record.orgClaim.org,
        skel,
        JSON.stringify(record),
        record.claimHashHex,
        record.updatedAtMs,
        record.expiresAtMs,
      );
  }

  findConflictingOrgBySkeleton(skeletonKey, excludeOrg, nowMs = Date.now()) {
    const rows = this.db
      .prepare(`SELECT record_json FROM orgs WHERE skeleton_key = ? AND org != ? AND expires_at_ms > ?`)
      .all(skeletonKey, excludeOrg, nowMs);
    return rows.map((r) => JSON.parse(r.record_json));
  }

  getOrgRevocations() {
    const rows = this.db.prepare(`SELECT record_json FROM org_revocations`).all();
    return rows.map((r) => JSON.parse(r.record_json));
  }

  getOrgRevocation(address) {
    const row = this.db
      .prepare(`SELECT record_json FROM org_revocations WHERE address = ?`)
      .get(address.toLowerCase());
    return row ? JSON.parse(row.record_json) : null;
  }

  putOrgRevocation(revRecord) {
    const addr = revRecord.address.toLowerCase();
    const existingClaim = this.getClaim(addr);
    let evicted = false;
    let evictedClaim = null;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.db
        .prepare(
          `INSERT OR REPLACE INTO org_revocations (address, org, min_valid_epoch, revoked_pk_hex, record_json, updated_at_ms)
           VALUES (?, ?, ?, ?, ?, ?)`,
        )
        .run(
          addr,
          revRecord.org.toLowerCase(),
          revRecord.minValidEpoch,
          revRecord.revokedEd25519PkHex || '*',
          JSON.stringify(revRecord),
          revRecord.timestampMs,
        );
      if (revRecord.revokedEd25519PkHex) {
        this.db
          .prepare(
            `INSERT OR REPLACE INTO revoked_mailbox_keys (ed25519_pk_hex, address, org, revoked_at_ms)
             VALUES (?, ?, ?, ?)`,
          )
          .run(
            revRecord.revokedEd25519PkHex.toLowerCase(),
            addr,
            revRecord.org.toLowerCase(),
            revRecord.timestampMs,
          );
      }
      if (existingClaim) {
        const epMatch = existingClaim.claim.epoch < revRecord.minValidEpoch;
        const pkMatch =
          !revRecord.revokedEd25519PkHex ||
          existingClaim.claim.ed25519PkHex.toLowerCase() ===
            revRecord.revokedEd25519PkHex.toLowerCase();
        if (epMatch || pkMatch) {
          this.db.prepare(`DELETE FROM claims WHERE address = ?`).run(addr);
          const tagHex = existingClaim.claim.mailboxTagHex.toLowerCase();
          const evictedPkHex = existingClaim.claim.ed25519PkHex.toLowerCase();
          this.db
            .prepare(
              `INSERT OR REPLACE INTO revoked_mailbox_keys (ed25519_pk_hex, address, org, revoked_at_ms)
               VALUES (?, ?, ?, ?)`,
            )
            .run(evictedPkHex, addr, revRecord.org.toLowerCase(), revRecord.timestampMs);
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

  appendKtEntry(entry) {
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
    this.db
      .prepare(
        `INSERT INTO kt_log (entry_type, subject, pk_hex, claim_hash_hex, epoch, timestamp_ms, leaf_hash_hex)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        normalized.entryType,
        normalized.subject,
        normalized.pkHex,
        normalized.claimHashHex,
        normalized.epoch,
        normalized.timestampMs,
        leafHashHex,
      );
    const idx = this.ktEntries.length;
    this.ktEntries.push(normalized);
    this.ktLeaves.push(leafHash);
    this.ktLatestBySubject.set(normalized.subject, idx);
    this.cachedKtRootHex = bytesToHex(computeKtTreeRoot(this.ktLeaves, 0, this.ktLeaves.length));
    return { leafIndex: idx, treeSize: this.ktEntries.length, leafHashHex };
  }

  getKtSth(timestampMs = Date.now()) {
    const treeSize = this.ktLeaves.length;
    const rootHex = this.cachedKtRootHex || bytesToHex(computeKtTreeRoot(this.ktLeaves, 0, treeSize));
    return signKtSth(treeSize, rootHex, timestampMs, this.ktPrivKey, this.ktPkHex);
  }

  getKtInclusionProofForSubject(subject) {
    const idx = this.ktLatestBySubject.get(subject);
    if (idx === undefined) return null;
    return buildKtInclusionProof(idx, this.ktLeaves, this.ktEntries[idx]);
  }

  getKtConsistencyProof(fromSize, toSize = this.ktLeaves.length) {
    const m = Number(fromSize);
    const n = Number(toSize);
    if (!Number.isInteger(m) || !Number.isInteger(n) || m < 0 || n > this.ktLeaves.length || m > n) {
      throw Object.assign(new Error('Invalid KT consistency range'), { statusCode: 400 });
    }
    const fromRootHex = bytesToHex(computeKtTreeRoot(this.ktLeaves, 0, m));
    const toRootHex = bytesToHex(computeKtTreeRoot(this.ktLeaves, 0, n));
    const proof = buildKtConsistencyProof(m, n, this.ktLeaves);
    return { fromSize: m, toSize: n, fromRootHex, toRootHex, proof };
  }

  getKtEntries(start = 0, limit = 100) {
    const s = Math.max(0, Number(start) || 0);
    const lim = Math.max(1, Math.min(500, Number(limit) || 100));
    return this.ktEntries.slice(s, s + lim).map((entry, i) => ({
      index: s + i,
      leafHashHex: bytesToHex(this.ktLeaves[s + i]),
      entry,
    }));
  }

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

      const oDel = this.db.prepare(`DELETE FROM orgs WHERE expires_at_ms < ?`).run(nowMs);
      expiredClaims += oDel.changes;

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
    const orgCount = this.db.prepare(`SELECT COUNT(*) AS c FROM orgs`).get().c;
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
    return {
      storageEngine: 'sqlite-wal',
      claimCount,
      orgCount,
      ktTreeSize: this.ktLeaves.length,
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
      } catch {
        // Ignore already-closed database
      }
      this.db = null;
    }
  }
}
