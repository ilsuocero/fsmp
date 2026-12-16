import fs from 'node:fs';
import path from 'node:path';

const MS_PER_DAY = 86_400_000;

/**
 * File-backed blind Zero-Knowledge storage.
 * Only holds signed public NameClaims, opaque 4096-byte frames, blinded pass commitments,
 * and uniform 256 KiB ciphertext chunks. Never stores plaintext messages or sender metadata.
 */
export class RelayStorage {
  constructor(dataDir, options = {}) {
    this.dataDir = path.resolve(dataDir);
    this.blobsDir = path.join(this.dataDir, 'blobs');
    this.framesDir = path.join(this.dataDir, 'frames');
    this.statePath = path.join(this.dataDir, 'state.json');

    this.maxFramesPerMailbox = Number(
      options.maxFramesPerMailbox ?? process.env.FSMP_MAX_FRAMES_PER_MAILBOX ?? 2000,
    );
    this.maxTotalBlobs = Number(options.maxTotalBlobs ?? process.env.FSMP_MAX_BLOBS ?? 8192);
    this.blobTtlDays = Number(options.blobTtlDays ?? process.env.FSMP_BLOB_TTL_DAYS ?? 14);
    this.passTtlDays = Number(options.passTtlDays ?? 30);

    fs.mkdirSync(this.blobsDir, { recursive: true });
    fs.mkdirSync(this.framesDir, { recursive: true });

    this.state = {
      claims: {}, // address -> { claim, claimHashHex, addressHashHex, updatedAtMs, expiresAtMs }
      orgs: {}, // org -> { orgClaim, claimHashHex, updatedAtMs, expiresAtMs }
      mailboxes: {}, // mailboxTagHex -> [ { seq, file, frameKind, coarseTtlDay } ]
      passes: {}, // mailboxTagHex -> { commitmentHex -> { spent: boolean, registeredAtMs } }
      nextSeq: 1,
    };

    if (fs.existsSync(this.statePath)) {
      const raw = fs.readFileSync(this.statePath, 'utf8');
      this.state = JSON.parse(raw);
      if (!this.state.orgs) {
        this.state.orgs = {};
      }
    } else {
      this.#flush();
    }
  }

  #flush() {
    const tmp = `${this.statePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.state, null, 2));
    fs.renameSync(tmp, this.statePath);
  }

  getClaims() {
    return Object.values(this.state.claims);
  }

  getClaim(address) {
    return this.state.claims[address] ?? null;
  }

  putClaim(record) {
    this.state.claims[record.claim.address] = record;
    this.#flush();
  }

  getOrgs() {
    return Object.values(this.state.orgs ?? {});
  }

  getOrg(org) {
    return (this.state.orgs ?? {})[org] ?? null;
  }

  putOrg(record) {
    if (!this.state.orgs) this.state.orgs = {};
    this.state.orgs[record.orgClaim.org] = record;
    this.#flush();
  }

  registerPasses(mailboxTagHex, commitmentsHex) {
    if (!this.state.passes[mailboxTagHex]) {
      this.state.passes[mailboxTagHex] = {};
    }
    const now = Date.now();
    for (const c of commitmentsHex) {
      if (!this.state.passes[mailboxTagHex][c]) {
        this.state.passes[mailboxTagHex][c] = { spent: false, registeredAtMs: now };
      }
    }
    this.#flush();
  }

  consumePass(mailboxTagHex, commitmentHex) {
    const box = this.state.passes[mailboxTagHex];
    if (!box) return false;
    const entry = box[commitmentHex];
    if (!entry || entry.spent) return false;
    entry.spent = true;
    this.#flush();
    return true;
  }

  appendFrame(mailboxTagHex, frameBytes, frameKind, coarseTtlDay) {
    const seq = this.state.nextSeq++;
    const file = `${String(seq).padStart(10, '0')}.bin`;
    fs.writeFileSync(path.join(this.framesDir, file), frameBytes);
    if (!this.state.mailboxes[mailboxTagHex]) {
      this.state.mailboxes[mailboxTagHex] = [];
    }
    const queue = this.state.mailboxes[mailboxTagHex];
    while (queue.length >= this.maxFramesPerMailbox) {
      const oldest = queue.shift();
      if (oldest) {
        fs.rmSync(path.join(this.framesDir, oldest.file), { force: true });
      }
    }
    const entry = { seq, file, frameKind, coarseTtlDay };
    queue.push(entry);
    this.#flush();
    return entry;
  }

  pullFrames(mailboxTagHex, afterSeq = 0, limit = 100) {
    const entries = this.state.mailboxes[mailboxTagHex] ?? [];
    const filtered = entries.filter((e) => e.seq > afterSeq).slice(0, limit);
    return filtered.map((e) => ({
      seq: e.seq,
      frameKind: e.frameKind,
      coarseTtlDay: e.coarseTtlDay,
      dataBase64: fs.readFileSync(path.join(this.framesDir, e.file)).toString('base64'),
    }));
  }

  putBlob(locatorHex, bytes) {
    const blobPath = path.join(this.blobsDir, `${locatorHex}.bin`);
    if (fs.existsSync(blobPath)) {
      return;
    }

    const names = fs
      .readdirSync(this.blobsDir)
      .filter((name) => name.endsWith('.bin'));

    if (names.length >= this.maxTotalBlobs) {
      const existing = names.map((name) => {
        const p = path.join(this.blobsDir, name);
        return { p, mtimeMs: fs.statSync(p).mtimeMs };
      });
      existing.sort((a, b) => a.mtimeMs - b.mtimeMs);
      const toRemove = existing.length - this.maxTotalBlobs + 1;
      for (let i = 0; i < toRemove; i++) {
        fs.rmSync(existing[i].p, { force: true });
      }
    }

    fs.writeFileSync(blobPath, bytes);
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

    for (const [addr, rec] of Object.entries(this.state.claims)) {
      if (typeof rec.expiresAtMs === 'number' && nowMs > rec.expiresAtMs) {
        delete this.state.claims[addr];
        expiredClaims++;
      }
    }

    for (const [org, rec] of Object.entries(this.state.orgs ?? {})) {
      if (typeof rec.expiresAtMs === 'number' && nowMs > rec.expiresAtMs) {
        delete this.state.orgs[org];
        expiredClaims++;
      }
    }

    for (const [tag, queue] of Object.entries(this.state.mailboxes)) {
      const kept = [];
      for (const entry of queue) {
        if (typeof entry.coarseTtlDay === 'number' && entry.coarseTtlDay < currentUtcDay) {
          fs.rmSync(path.join(this.framesDir, entry.file), { force: true });
          expiredFrames++;
        } else {
          kept.push(entry);
        }
      }
      if (kept.length === 0) {
        delete this.state.mailboxes[tag];
      } else if (kept.length !== queue.length) {
        this.state.mailboxes[tag] = kept;
      }
    }

    for (const [tag, commitments] of Object.entries(this.state.passes)) {
      for (const [c, info] of Object.entries(commitments)) {
        const ageMs = nowMs - (info.registeredAtMs ?? nowMs);
        if (ageMs > this.passTtlDays * MS_PER_DAY || (info.spent && ageMs > 7 * MS_PER_DAY)) {
          delete commitments[c];
          expiredPasses++;
        }
      }
      if (Object.keys(commitments).length === 0) {
        delete this.state.passes[tag];
      }
    }

    const blobCutoffMs = this.blobTtlDays * MS_PER_DAY;
    for (const name of fs.readdirSync(this.blobsDir)) {
      if (!name.endsWith('.bin')) continue;
      const p = path.join(this.blobsDir, name);
      const stat = fs.statSync(p);
      if (nowMs - stat.mtimeMs > blobCutoffMs) {
        fs.rmSync(p, { force: true });
        expiredBlobs++;
      }
    }

    if (expiredClaims > 0 || expiredFrames > 0 || expiredPasses > 0) {
      this.#flush();
    }

    return { expiredClaims, expiredFrames, expiredBlobs, expiredPasses };
  }

  stats() {
    let totalFrames = 0;
    for (const q of Object.values(this.state.mailboxes)) {
      totalFrames += q.length;
    }
    return {
      claimCount: Object.keys(this.state.claims).length,
      orgCount: Object.keys(this.state.orgs ?? {}).length,
      mailboxCount: Object.keys(this.state.mailboxes).length,
      totalStoredFrames: totalFrames,
      blobCount: fs.readdirSync(this.blobsDir).length,
      maxTotalBlobs: this.maxTotalBlobs,
      blobCapacityMiB: Math.round((this.maxTotalBlobs * 262144) / 1048576),
    };
  }
}
