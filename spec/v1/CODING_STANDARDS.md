# FSMP v1.0 — Coding & Security Engineering Standards

Every file under `v1/` MUST comply with these rules. Compliance is enforced automatically by `v1/scripts/check-rules.sh`.

## 1. Hard 500-Line Limit per Source File

- Every `.rs`, `.sh`, `.toml`, `.yml`, and `Dockerfile` file under `v1/` MUST be **<= 500 lines** (`wc -l <= 500`).
- Target size is **150–350 lines** per module with a single clear responsibility.
- Split files by cohesive domain concern (e.g., `db.rs`, `handlers.rs`, `rate_limit.rs`, `archive_gw.rs`), never by arbitrary line chopping.

## 2. Single Authoritative Cryptographic Core

- ALL cryptographic primitives, KDF labels, AEAD wrappers, signature checks, X-Wing KEM, Feldman VSS, OHTTP, PoW, and PADMÉ live exclusively in `v1/crates/fsmp-crypto`.
- Zero hand-rolled duplicate cryptography in JavaScript, shell scripts, or service binaries.
- `Ed25519` verification MUST always use `verify_strict`.
- Secret key material MUST derive `Zeroize` / `ZeroizeOnDrop` or be wrapped in `Zeroizing<T>`.

## 3. Fail-Closed Error Handling & Zero Production Panics

- Production code in libraries and binaries MUST NOT call `.unwrap()` or `.expect()` (enforced by automated script; allowed only inside `#[cfg(test)]` modules or `tests/` integration crates).
- Use typed `thiserror` enums in libraries and explicit HTTP status mappings in services.
- Security checks fail closed: missing DNSSEC `AD=1`, invalid KT proofs, stale attestations, bad `ArchiveProof` tags, SSRF targets, and non-`.fsmp.alt` SMTP recipients are always rejected.

## 4. Secrets, Storage, and Zero-Logging Hygiene

- Never persist plaintext seeds, root keys, passwords, or decrypted email bodies on disk.
- Write encrypted vault files atomically via temporary file + rename with mode `0600` on Unix.
- Never log email addresses, message contents, raw client IP addresses, or bearer/pass tokens. Use ephemeral HMAC-keyed buckets (`FSMP_IP_HMAC_SECRET`) in memory for rate limiting.

## 5. Compiler & Static Analysis Gates

Run inside the reproducible non-root Rust container (`rust:1-bookworm`):

```bash
bash v1/scripts/check-rules.sh
```

Required passing gates:
1. File line count audit (`<= 500` lines for all code/config files in `v1/`).
2. Zero production `.unwrap()`/`.expect()` check.
3. `cargo fmt --all -- --check`
4. `cargo clippy --workspace --all-targets -- -D warnings`
5. `cargo test --workspace`
