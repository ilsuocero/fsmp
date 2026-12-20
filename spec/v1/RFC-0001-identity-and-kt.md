# RFC-0001 — Addressing (`.fsmp.alt`), Identity & Deterministic Key Transparency

**Status:** Draft Standard (`0.10.0`)  
**Scope:** Namespace grammar, DNSSEC anchoring, domain rotation, short-lived membership attestations, self-certifying cards, deterministic RFC 6962 Key Transparency, and witness co-signing.

## 1. Address Grammar (RFC 9476)

All FSMP v1.0 addresses MUST end in `.fsmp.alt`. Non-`.fsmp.alt` addresses MUST be rejected by parsers and local SMTP bridges. The legacy `v0.9` 20-bit `open` domain class (`base-tag4.fsmp`) is forbidden.

Two valid address classes exist:

1. **Domain-Anchored:** `<local>@<fqdn>.fsmp.alt`
   - `<local>`: 1–64 ASCII lowercase characters matching `[a-z0-9._+-]+`, no leading/trailing `.`, no `..`.
   - `<fqdn>`: valid DNS domain with at least two dot-separated labels (e.g., `acme.com`, `interno.gov.it`), lowercase ASCII `[a-z0-9-]+`, total length `<= 253`, excluding reserved/special-use suffixes (`.alt`, `.local`, `.internal`, `.localhost`, `.test`, `.invalid`, `.example`).
2. **Self-Certifying Pure:** `<local>@[<hint>.]<key_id_26b32>.key.fsmp.alt`
   - `<key_id_26b32>`: lowercase RFC 4648 base32 (no padding) encoding of the 128-bit key ID:
     `key_id = BLAKE3::derive_key("FSMP-V1-SELF-KEYID", user_root_pk)[0..16]` (26 base32 chars).
   - Optional `<hint>`: non-authoritative display label matching `[a-z0-9-]+` (1–32 chars). Routing and verification MUST depend solely on `<key_id_26b32>`.

## 2. DNSSEC Domain Anchor (`_fsmp.<fqdn>`)

A Domain-Anchored domain publishes a TXT record at `_fsmp.<fqdn>` with canonical key-value pairs separated by `; `:

```text
v=fsmp1; k=<domain_root_pk_hex>; dir=<https_dir_url>; policy=<org_only|open_provider>; compliance=<model_a|archive_required>; ak=<archive_pk_hex_optional>; w=<witness_pk_csv>; q=<quorum_u8>
```

- `k`: 64-hex Ed25519 domain root public key (`K_domain`).
- `dir`: canonical `https://` base URL of the domain's Key Directory.
- `policy`: `org_only` (only domain-attested members) or `open_provider` (users own portable `K_user_root`).
- `compliance`: `model_a` (no org escrow) or `archive_required` (Model B; requires `ak`).
- `ak`: 1216-byte X-Wing archive public key in hex (required when `compliance=archive_required`, forbidden otherwise).
- `w`: comma-separated Ed25519 witness public keys (hex).
- `q`: witness quorum threshold (`1 <= q <= len(w)`).

### Client-Side Verification Rules (Dual-Tier DNS Trust)

- **Tier 1 — Gold (`DNSSEC AD=1`):** Clients query `_fsmp.<fqdn>` via DNS-over-HTTPS (DoH) across **at least two independent resolvers** when `--strict-dnssec` (`require_dnssec=true`) is enabled, requiring unanimous `AD=1` (DNSSEC Authenticated Data) and identical parsed anchor values.
- **Tier 2 — Silver (`Multi-DoH TOFU`, default when DNSSEC is absent):** To remain adoptable for real-world domains whose registrars charge for or omit `DS`/DNSSEC, clients running without `--strict-dnssec` MUST query **at least three independent `https://` DoH resolvers** (default: Cloudflare, Google, `doh.sb`), require unanimous agreement on the parsed anchor, pin it in `PinnedDomainAnchor` with `dnssec_verified = false`, and surface distinct TOFU trust statuses (`verified-org-tofu-no-dnssec` / `verified-open-provider-tofu-no-dnssec`) so a TOFU domain never masquerades as DNSSEC-verified.
- **Anti-downgrade & Anti-overwrite:** Once a domain is pinned with `dnssec_verified = true`, clients MUST reject any downgrade to `AD=0`. A TOFU pin automatically upgrades to `dnssec_verified = true` when all resolvers unanimously return `AD=1` for the same key. A previously pinned anchor MUST NOT be overwritten silently by a different key unless authorized by a valid `DomainRootRotation` signed by the old `K_domain` OR an explicit user-confirmed emergency recovery.
- Clients MUST NEVER trust a relay-supplied `"dns-verified"` flag.
- There is NO `pending-dns` global state: a domain claim without verified DNS/DoH consensus is never persisted globally or allowed to block the legitimate domain owner.

## 3. Domain Root Rotation

`DomainRootRotation` contains `{ fqdn, old_root_pk, new_root_pk, seq, rotated_at_s, reason, sig_by_old_root, sig_by_new_root }`.

- **Planned rotation:** Signed by both `old_root_pk` and `new_root_pk`; DNSSEC TXT is updated to `new_root_pk`. Clients update the pin automatically after verifying both signatures and KT inclusion.
- **Emergency rotation** (compromised/lost `old_root_pk`): Domain owner updates DNSSEC TXT to `new_root_pk`. Clients surface a loud key-change alert and require explicit re-pin confirmation (fail-closed until confirmed).

## 4. Short-Lived Membership Attestations (`<= 72h`)

For `policy=org_only`, every active employee obtains a short-lived `MembershipAttestation` signed by `K_domain`:

- Fields: `{ fqdn, address, user_root_pk, issued_at_s, expires_at_s, serial, sig_by_domain }`.
- Hard validity rule: `expires_at_s > issued_at_s` and `expires_at_s - issued_at_s <= 72 * 3600` (259,200 seconds).
- Clients staple the fresh attestation *inside* the encrypted `InnerEnvelope` so recipients verify active employment **without contacting the sender's domain directory**.
- Recipients MUST verify `issued_at_s <= now <= expires_at_s` (bounded clock skew allowance max 300s) and `sig_by_domain` on every received message—never trusting an infinite `verified_claims` cache.
- Revoked employees are immediately denied attestation renewal and recorded in KT as `KtEntryKind::UserRevocation`.

## 5. Portable User Keys (`policy=open_provider`)

Users on `open_provider` domains own an offline `K_user_root` (Ed25519). The provider signs initial binding and optional directory attestations, but rotations and device grants are signed by `K_user_root`. If the provider becomes hostile or shuts down, the user migrates their verified `K_user_root` to another domain or `.key.fsmp.alt`.

## 6. Device Grants and Revocations

`K_user_root` stays offline/protected and is **never** transmitted during pairing or copied to secondary devices.

- `DeviceGrant`: `{ user_root_pk, device_id, device_sign_pk, device_xwing_pk, dropbox_url, issued_at_s, expires_at_s, sig_by_user_root }`.
- `RevokeDevice`: `{ user_root_pk, device_id, revoked_at_s, sig_by_user_root }`.
- Compromising a secondary device only exposes that device's signing/KEM keys; revoking it invalidates future grants and removes it from future recipient fan-out immediately.

## 7. Self-Certifying Contact Cards (`.key.fsmp.alt`)

No DNS or directory is used:

- `ContactCard`: `{ address, user_root_pk, devices: Vec<DeviceGrant>, dropbox_urls: Vec<String>, issued_at_s, expires_at_s, sig_by_user_root }`.
- Encoded for QR / invite URIs as `fsmp1://card/<base64url(canonical_cbor(ContactCard))>`.
- `DropboxUpdate`: signed by `K_user_root` allowing a user to rotate Dropbox endpoints without losing verified contacts.
- Users assign local `PetnameEntry` labels stored encrypted inside their local vault.

## 8. Deterministic Key Transparency & Witness Quorum

Each domain operates an independent RFC 6962 binary Merkle log (`KtLog`).

- **Zero local wall-clock:** Leaf hashes MUST be strictly deterministic over canonical CBOR:
  - `leaf_hash(entry) = BLAKE3(0x00 || canonical_cbor(KtEntry))`
  - `node_hash(l, r) = BLAKE3(0x01 || l || r)`
  - Empty root = `BLAKE3(b"FSMP-V1-KT-EMPTY")`
- `KtEntry` variants: `DomainGenesis`, `DomainRotation`, `UserRegistration`, `DeviceGrantUpdate`, `UserRevocation`, `DeviceRevocation`.
- `KtEntry` includes `domain`, `seq` (strictly monotonic per domain), `logical_time_s` (supplied by the signing author, never server `Date.now()`), and `kind`.
- `SignedTreeHead` (`STH`): `{ domain, tree_size, root_hash, published_at_s, sig_by_domain }`.
- Independent **Witnesses** maintain per-domain last checkpoint `(tree_size, root_hash)`. Before co-signing a new STH:
  - Reject if `new_tree_size < prev_tree_size`.
  - If `new_tree_size == prev_tree_size` and `new_root != prev_root`: emit signed `EquivocationProof` (`409 Conflict`).
  - If `new_tree_size > prev_tree_size`: verify RFC 6962 `ConsistencyProof` from `prev` to `new`; if invalid, emit signed `EquivocationProof` (`409 Conflict`).
  - Otherwise persist checkpoint and return signed `WitnessCosignature`.
- Clients verify `InclusionProof` for every looked-up record, verify `>= q` valid `WitnessCosignature`s over the STH, and verify `ConsistencyProof` against their locally pinned STH (handling *both* equal `tree_size` and shifted `tree_size`).
