# RFC-0003 — Blind Transport, OHTTP, Anti-Spam & Mixnet Readiness

**Status:** Draft Standard (`0.10.0`)  
**Scope:** Split-plane service separation, Blind Dropbox API, OHTTP single-hop relay, Privacy Pass / Argon2id PoW isolated lanes, IP-privacy rate limiting, and Level 3 mixnet adapter interface.

## 1. Strict Split-Plane Separation

FSMP v1.0 enforces hard runtime and data separation between four roles:

1. **Key Directory (`fsmp-directory`):** Stores domain manifest, signed user/device directory records, revocations, and deterministic KT log.
   - **Forbidden endpoints:** NO `/export` bulk dump, NO `/presence` endpoint, NO message frame storage.
   - Lookup (`POST /v1/lookup`) accepts **exact `subject_hash`** (`BLAKE3::derive_key("FSMP-V1-LOOKUP-HASH", domain || ":" || local)`), never wildcards or prefixes.
2. **Witness (`fsmp-witness`):** Stores only `(domain, tree_size, root_hash)` checkpoints and emits `WitnessCosignature` or `EquivocationProof`.
3. **Blind Dropbox (`fsmp-dropbox`):** Stores opaque `mailbox_id`, single-use public OTKs, fixed `4096 B` frames, and `256 KiB` encrypted chunks.
   - **Forbidden dependencies:** MUST NEVER query a Key Directory, MUST NEVER require or store `.fsmp.alt` email addresses, MUST NEVER accept client-supplied TTLs.
   - Owner authentication (`upload`, `poll`, `ack`) uses Ed25519 challenge/bearer signatures bound strictly to `mailbox_auth_pk` (never email).
   - Server enforces a **uniform fixed TTL of 14 days** (`14 * 86400` seconds) for every stored frame.
4. **OHTTP Relay (`fsmp-ohttp`):** Terminates outer client TLS/TCP and strips client IP headers before forwarding X-Wing encapsulated inner HTTP requests to allowed Directory or Dropbox endpoints.

## 2. Oblivious HTTP (RFC 9458-Style X-Wing Encapsulation)

- Relay publishes `OhttpConfig { key_id, xwing_pk }` at `GET /v1/ohttp-config`.
- Client encapsulates `{ method, target_url, headers, body }` into an X-Wing `ct` + XChaCha20-Poly1305 request box (`seal_request`), and posts binary/JSON envelope to `POST /v1/relay`.
- Relay opens the request (`open_request`), validates `target_url` against strict `SsrfPolicy` (blocks private/loopback/link-local/metadata IPs unless explicitly enabled for local tests, disables HTTP redirects), strips all client-identifying headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`), executes the inner request, and returns the sealed response (`seal_response`) encrypted under a response key derived from the same ephemeral KEM secret.
- Trust guarantee: without collusion between `fsmp-ohttp` and the destination service, the destination cannot learn the client IP, and the OHTTP relay cannot learn the inner path, recipient hash, or body.

## 3. Atomic Single-Use OTK Claiming

- `POST /v1/otk/upload`: device uploads `(mailbox_id, mailbox_auth_pk, otks: Vec<{ otk_id, xwing_pk }>, sig)` (bound to this Dropbox only).
- `POST /v1/otk/claim`: sender requests one OTK for `mailbox_id`. The Dropbox executes an **atomic SQLite transaction** deleting and returning one available OTK. If empty, returns `200 OK` with `otk: null` so the sender falls back gracefully to `SPK` (`key_selector = 0`).

## 4. Isolated Anti-Spam Quota Lanes

Frame deposit (`POST /v1/frames`) accepts two mutually exclusive admission proofs:

- **`pass` lane (Trusted contacts / Replies):** Valid single-use Ed25519-signed `BlindPass` token issued for `mailbox_id` (`token_id` marked spent atomically to block replay). Unlinkable to the sender's identity.
- **`pow` lane (First-contact / Unknown senders):** Valid memory-hard `Argon2id` proof-of-work over `mailbox_id || BLAKE3(frame)`.

Storage caps are **partitioned per lane** (`pass_lane_cap`, `pow_lane_cap`) so a botnet flooding PoW frames can never evict frames in the `pass` lane. Blobs enforce separate per-lane quotas as well.

## 5. Zero-Logging Privacy Rate Limiting

- Services MUST NOT log raw client IPs, recipient addresses, or frame metadata.
- In-memory rate limiters derive bucket keys as `HMAC-BLAKE3(FSMP_IP_HMAC_SECRET, client_ip_bytes)[0..16]`. If `FSMP_IP_HMAC_SECRET` is unset, services generate a fresh 32-byte CSPRNG secret at startup and never persist it to disk.

## 6. SSRF Guard (`SsrfPolicy`)

All outbound HTTP clients (Directory, OHTTP Relay, Bridge, DoH resolver) MUST:
- Disable automatic HTTP redirects (`Policy::none()`).
- Reject non-HTTPS schemes (except explicit `allow_loopback_for_tests` mode in test suites).
- Reject loopback, RFC 1918 private, link-local (`169.254.0.0/16`), multicast, and IPv6 ULA/link-local addresses.

## 7. Level 3 Mixnet Readiness (`TransportAdapter`)

All client send/lookup calls pass through the `TransportAdapter` trait:
- **v1.0 default:** `OhttpTransport` (single-hop oblivious relay, Level 2 anti-profiling).
- **v1.1 extension:** `SphinxMixnetTransport` (multi-hop Sphinx onion packets over fixed-size `4096 B` payloads with Poisson loop delays and constant-rate cover traffic, Level 3 GPA protection) requires zero changes to `RFC-0001` or `RFC-0002`.
