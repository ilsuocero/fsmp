import fs from 'node:fs';
import path from 'node:path';

/**
 * File-backed blind Zero-Knowledge storage.
 * Only holds signed public NameClaims, opaque 4096-byte frames, blinded pass commitments,
 * and uniform 256 KiB ciphertext chunks. Never stores plaintext messages or sender metadata.
 */
export class RelayStorage {
  constructor(dataDir) {
    this.dataDir = path.resolve(dataDir);
    this.blobsDir = path.join(this.dataDir, 'blobs');
    this.framesDir = path.join(this.dataDir, 'frames');
    this.statePath = path.join(this.dataDir, 'state.json');

    fs.mkdirSync(this.blobsDir, { recursive: true });
    fs.mkdirSync(this.framesDir, { recursive: true });

    this.state = {
      claims: {}, // address -> { claim, claimHashHex, addressHashHex, updatedAtMs, expiresAtMs }
      mailboxes: {}, // mailboxTagHex -> [ { seq, file, frameKind, coarseTtlDay } ]
      passes: {}, // mailboxTagHex -> { commitmentHex -> { spent: boolean, registeredAtMs } }
      nextSeq: 1,
    };

    if (fs.existsSync(this.statePath)) {
      const raw = fs.readFileSync(this.statePath, 'utf8');
      this.state = JSON.parse(raw);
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
    const entry = { seq, file, frameKind, coarseTtlDay };
    this.state.mailboxes[mailboxTagHex].push(entry);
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
    if (!fs.existsSync(blobPath)) {
      fs.writeFileSync(blobPath, bytes);
    }
  }

  getBlob(locatorHex) {
    if (!/^[0-9a-f]{64}$/.test(locatorHex)) return null;
    const blobPath = path.join(this.blobsDir, `${locatorHex}.bin`);
    if (!fs.existsSync(blobPath)) return null;
    return fs.readFileSync(blobPath);
  }

  stats() {
    let totalFrames = 0;
    for (const q of Object.values(this.state.mailboxes)) {
      totalFrames += q.length;
    }
    return {
      claimCount: Object.keys(this.state.claims).length,
      mailboxCount: Object.keys(this.state.mailboxes).length,
      totalStoredFrames: totalFrames,
      blobCount: fs.readdirSync(this.blobsDir).length,
    };
  }
}
