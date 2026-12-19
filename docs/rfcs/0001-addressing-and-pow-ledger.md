# RFC-0001: Universal `.fsmp` Addressing, Cryptographic Domain Servers (CDS) & Key Transparency

- **Status:** Implemented in `v0.9.0` *(Supersedes `v0.7.0` flat `p:` / `o:` addressing)*
- **Date:** 2026-12-18
- **License:** CC0 1.0 Universal (Public Domain)
- **Related ADRs:** [ADR-0001](../adr/0001-cryptographic-domains-and-fsmp-addressing.md), [ADR-0002](../adr/0002-strict-open-vs-dns-org-domains-and-mandatory-cds-setup.md)
- **Test Vectors:** [`tests/vectors/fsmp-v0.9-vectors.json`](../../tests/vectors/fsmp-v0.9-vectors.json)

---

## 1. Address Grammar, Normalization & Anti-Phishing Rules

FSMP v0.9.0 uses a single universal RFC 5322-compatible address format across native clients, the local IMAP/SMTP loopback bridge, QR codes, and `mailto:` links:

```abnf
fsmp-address      = local-part "@" domain-part ".fsmp"
local-part        = label *( "." label )
domain-part       = sovereign-domain / dns-domain
sovereign-domain  = base-label "-" dom-tag4
dns-domain        = label 1*( "." label )
base-label        = ALPHA 3*23( ALPHA / DIGIT / "-" ) ; 4..=24 chars, ends alnum, no "--", not reserved
label             = 1*( ALPHA / DIGIT / "-" / "_" )   ; max 64 chars per label
dom-tag4          = 4( "a"-"z" / "2"-"7" )            ; lowercase RFC 4648 base32 (20 bits)
```

Canonical normalization trims leading/trailing whitespace (and optional `<` / `>` brackets), lowercases all ASCII characters, and rejects any non-ASCII, control, whitespace, or malformed label characters. Total normalized address length MUST NOT exceed `254` octets.

### 1.1 Deterministic Sovereign Domain Tag (`dom-tag4`)
For single-label sovereign domains (`<base>-<tag4>.fsmp`, e.g. `roby@celeste-k4m2.fsmp`), the 4-character suffix `dom-tag4` MUST match the first 20 bits of:

```text
tag_digest = BLAKE3("FSMP-DOM-TAG-v1" || domain_ed25519_pk_bytes[32])
```

encoded as 4 lowercase RFC 4648 base32 characters (`alphabet = "abcdefghijklmnopqrstuvwxyz234567"`):
- `char[0] = alphabet[(b[0] >> 3) & 0x1f]`
- `char[1] = alphabet[((b[0] & 0x07) << 2) | ((b[1] >> 6) & 0x03)]`
- `char[2] = alphabet[(b[1] >> 1) & 0x1f]`
- `char[3] = alphabet[((b[1] & 0x01) << 4) | ((b[2] >> 4) & 0x0f)]`

Any claim whose `<base>-<tag4>` suffix does not match `domain_ed25519_pk` MUST be rejected (`400 Bad Request`). Note that `dom-tag4` binds the **domain** to `K_domain` (never the individual user's address to a user key), so users keep `roby@celeste-k4m2.fsmp` across unlimited user key rotations.

### 1.2 Homoglyph Skeletons & Reserved Brand/System Blocklist
Every node computes the deterministic ASCII/homoglyph skeleton `label_skeleton(s)`:
1. Lowercase ASCII; retain `[a-z0-9]`.
2. Fold common visual confusables: `'0' -> 'o'`, `'1' -> 'l'`, `"rn" -> "m"`, `"vv" -> "w"`.

For `sovereign-domain`:
- Nodes MUST reject any `base-label` whose `label_skeleton(base-label)` collides with the versioned compiled multilingual blocklist **`FSMP-RESERVED-SKELETONS-v1`** (3,641 entries covering top global email providers, major consumer/financial brands, ICANN TLDs, protocol terms, and civic/governmental/postal/banking/police/judicial/tax/healthcare/diplomatic terms across **35+ languages** such as `gmail`, `google`, `unicredit`, `posta`, `poste`, `bank`, `banca`, `gov`, `ministero`, `comune`, `finanzamt`, `gendarmerie`, `ayuntamiento`, `shurta`, `zhengfu`, `keisatsu`, `admin`, `security`, `fsmp`, `root`). Exact skeleton matching allows creative fantasy compounds such as `postalibera`.
- Nodes MUST reject two distinct active `base-label` registrations with the same `label_skeleton` only when they share the exact `<base>-<tag4>` domain identifier (or via local `local_skeleton` deduplication inside the same domain's mailbox namespace).

### 1.3 Strict 1:1 Domain Class Separation & Non-DNS `.fsmp` Routing (`ADR-0002`)
- **1 label before `.fsmp` (`roby@celeste-k4m2.fsmp`):** Always a sovereign cryptographic domain (`sovereign-domain`) and **MUST** use `mode = "open"` (`default_policy_tag = "model-a"`). Claiming `mode = "org"` on a sovereign `<base>-<tag4>.fsmp` domain MUST be rejected (`400` / `InvalidPolicy`). No DNS lookup is performed or permitted.
- **2+ labels before `.fsmp` (`info@company.it.fsmp`):** Always a DNS-anchored domain (`dns-domain`) and **MUST** use `mode = "org"`. Claiming `mode = "open"` on a DNS `<fqdn>.fsmp` domain MUST be rejected (`400` / `InvalidPolicy`). Accepted by relays and clients **only** when cryptographic DNS `TXT` verification on `_fsmp.<fqdn>` succeeds (`/.well-known/fsmp-domain.json` is an optional secondary reinforcement).
- **Non-DNS isolation:** Conformant clients and local bridges MUST treat `*.fsmp` strictly as an internal protocol identifier (analogous to RFC 9476 special-use suffixes) and MUST NEVER leak `*.fsmp` queries to system or ISP DNS resolvers. Legacy non-`.fsmp` addresses route only if an explicit SMTP bridge is configured (see RFC-0005).
- **Sender Class Transparency:** Local IMAP bridges MUST emit `X-FSMP-Sender-Class: org-dns-verified; domain=<fqdn>` for DNS-anchored organizational senders and `X-FSMP-Sender-Class: personal-open; domain=<base>-<tag4>` for sovereign open senders.

---

## 2. Level-1 Global Domain Registry (`DomainRootClaim`) & `1-Relay-1-CDS` Lifecycle

The Level-1 registry binds `<domain>.fsmp` to its root Ed25519 key `K_domain` (`domain_pk_hex`), governance `mode`, optional enterprise escrow policy, and sponsoring origin relay. Because each entry is compact (~300–450 bytes), every relay maintains a full replica of Level-1 state in SQLite.

### 2.1 `DomainRootClaim` Payload (`FSMP-DOMAIN-ROOT-v2`)
```text
FSMP-DOMAIN-ROOT-v2|<domain>|<domain_pk_hex>|<mode>|<default_policy_tag>|<origin_relay_pk_hex>|<epoch>|<created_at_ms>|<pow_nonce>
```
Where:
- `<domain>` is normalized `<base>-<tag4>` or `<fqdn>` (without `.fsmp`).
- `<mode>` is strictly `"open"` or `"org"`.
- If `<mode> == "open"`, `<default_policy_tag>` MUST be `"model-a"`.
- `<origin_relay_pk_hex>` is the 32-byte Ed25519 identity key of the sponsoring relay.
- `claim_hash = BLAKE3(canonical_utf8_bytes)` MUST meet `domain_pow_bits` (sovereign domains require higher PoW than individual mailboxes, e.g. `claim_pow_bits + 6`), and `sig_hex` MUST be a valid strict `Ed25519` signature by `K_domain` over `claim_hash`.
- To prevent front-running of `<domain>` during network propagation, sovereign domain registration MAY use a two-step **Commit-Reveal** (`BLAKE3("FSMP-DOM-COMMIT-v1" || salt32 || domain || domain_pk_hex)` submitted before revealing the full `DomainRootClaim`).

### 2.2 Anti-Abuse: `1 Relay = max 1 Sovereign CDS` & State Machine
To prevent Sybil proliferation of sovereign domains:
1. **1-to-1 Relay Binding:** Each active public relay (`origin_relay_pk_hex`, verified reachable via HTTPS and subject to distinct `/24` IPv4 or `/48` IPv6 subnet uniqueness) MAY sponsor **at most 1** active sovereign `DomainRootClaim`. (DNS-anchored `<fqdn>.fsmp` domains are exempt from the 1-per-relay limit because ownership is already gated by ICANN DNS).
2. **Domain Lifecycle States:**
   - `PROBATION`: Newly registered sovereign domains enter a burn-in probation period (e.g., `24 hours` in production; configurable in local testnets) during which relays verify continuous origin reachability before promoting the domain to `ACTIVE`.
   - `ACTIVE`: Eligible for public discovery and mailbox registration.
   - `FROZEN`: If the origin CDS goes offline for a domain with `tree_size > 0` (at least 1 registered mailbox), the domain transitions to `FROZEN`. No new genesis (`epoch = 1`) mailboxes can be created, **but network mirrors continue serving existing mailboxes, user-signed key rotations (`epoch > 1`), and `AddressRedirect` migrations indefinitely.**
   - `PRUNED / TOMBSTONED`: If a `PROBATION` or `ACTIVE` sovereign domain remains empty (`tree_size == 0`) after its grace window and its origin relay disappears, relays prune its state and record a permanent tombstone. **Tombstoned domains MUST NEVER be recycled.**

### 2.3 DNS-Anchored Verification (`dns-domain`)
For `<fqdn>.fsmp` (`2+` labels before `.fsmp`, `mode = "org"` ONLY):
- The domain owner **MUST** publish:
  1. **Mandatory DNS TXT record** at `_fsmp.<fqdn>`: `v=fsmp1; domain=<fqdn>; mode=org; pk=<domain_pk_hex>; sig=<sig_hex>`
- The domain owner **MAY optionally** also publish:
  2. **Optional HTTPS JSON reinforcement** at `https://<fqdn>/.well-known/fsmp-domain.json`: `{ "domain": "<fqdn>", "domainPkHex": "<domain_pk_hex>", "mode": "org", "sigHex": "<sig_hex>" }`
- `sigHex` signs `BLAKE3("FSMP-DOM-DNS-v2|" + fqdn + "|" + domain_pk_hex + "|org")`.
- A valid DNS `TXT` signature alone is **mandatory and sufficient** (`method: "dns-txt"`); a matching `.well-known` JSON upgrades the recorded audit method to `"dns-txt+well-known"`. Relays MUST validate SSRF rules (rejecting private/loopback/link-local IPs and HTTP redirects) before fetching `.well-known/fsmp-domain.json`.

### 2.4 Open Domain Discovery & Random Selection
Relays expose `GET /api/v1/cds/domains?mode=open&status=active` returning verified `ACTIVE` `mode = "open"` domains (`domain`, `domainPkHex`, `treeSize`, `createdAtMs`). Clients onboarding a new personal mailbox MUST present this catalog and offer a **CSPRNG uniform random domain picker** alongside manual choice.

---

## 3. Level-2 Domain Directory (`MailboxClaim`), Non-Custodial Sovereignty & Epidemic Mirroring

Each domain maintains its own isolated mailbox namespace (`<local>@<domain>.fsmp`) and its own append-only RFC 6962 Key Transparency log (`DomainKtLog`).

### 3.1 `MailboxClaim` Payload (`FSMP-MAILBOX-CLAIM-v2`)
```text
FSMP-MAILBOX-CLAIM-v2|<address>|<ed25519_pk_hex>|<x25519_pk_hex>|<mlkem768_pk_hex>|<mailbox_tag_hex>|<policy_tag>|<epoch>|<prev_pk_hex_or_empty>|<pow_nonce>
```
Invariants enforced by every CDS, mirror, and client:
1. `mailbox_tag_hex` MUST equal `hex(BLAKE3("FSMP-MBOX-TAG-v1" || ed25519_pk))`.
2. `claim_hash = BLAKE3(canonical_utf8_bytes)` MUST satisfy `claim_pow_bits` and carry strict `Ed25519` signature `sig_hex` by `ed25519_pk_hex`.
3. `policy_tag` MUST conform to the domain's `DomainRootClaim.default_policy_tag` (and MUST be `"model-a"` for `mode = "open"`).

### 3.2 Authority Rules by Domain Mode (`open` vs. `org`)
- **In `mode = "open"` (Non-Custodial Sovereignty):**
  - **Genesis (`epoch == 1`):** `prev_pk_hex` MUST be empty. The claim MUST carry a CDS genesis countersignature `cds_bind_sig_hex` from `K_domain` over `BLAKE3("FSMP-CDS-BIND-v1|" + address + "|" + ed25519_pk_hex + "|1")`. This proves the CDS admitted `<local>` as unique at birth.
  - **User Key Rotation (`epoch > 1`):** `cds_bind_sig_hex` MUST NOT be required (or relied upon to override keys). Instead, `prev_pk_hex` MUST equal the currently active `ed25519_pk_hex` for `<address>` at `epoch - 1`, and the claim MUST carry `prev_sig_hex`: a strict `Ed25519` signature by `prev_pk_hex` over `claim_hash`. **The CDS CANNOT forge `prev_sig_hex`, cannot rotate an `open` user's key, and cannot issue `DomainMailboxRevocation`.**
  - **Signed Migration (`AddressRedirect`, `FSMP-REDIRECT-v1`):** A user MAY publish a signed redirect `FSMP-REDIRECT-v1|<old_address>|<new_address>|<old_pk_hex>|<new_pk_hex>|<timestamp_ms>` signed by both `old_pk` and `new_pk`, enabling seamless migration if a domain is `FROZEN` or untrusted.
- **In `mode = "org"` (Custodial Enterprise Governance):**
  - `epoch == 1` (and any new key issuance) MUST carry a valid bounded `cert2:` delegation or single-use `invite2:` voucher signed by `K_domain` (`org_cert_sig_hex`, see RFC-0004).
  - `DomainMailboxRevocation` (`FSMP-ORG-REVOKE-v1`) signed by `K_domain` is valid only for `mode = "org"` domains and raises `minValidEpoch` while evicting revoked keys.

### 3.3 Per-Domain Key Transparency (`DomainKtLog`) & Automatic Epidemic Mirroring
- Every mutation inside `<domain>` (`genesis`, `rotation`, `redirect`, `org_revoke`, `domain_claim`) appends a leaf (`0x00 || "FSMP-KT-LEAF-v1|<entryType>|<subject>|<pkHex>|<claimHashHex>|<epoch>|<timestampMs>"`) to that domain's **RFC 6962 `DomainKtLog`**, producing a signed `SignedTreeHead` (`FSMP-KT-STH-v2|<domain>|<tree_size>|<root_hex>|<timestamp_ms>` signed by the mirror's `relayKtPkHex`).
- **Founder-Independent Mirroring via Rendezvous Hashing (HRW):**
  - Active public relays deterministically compute the `K = 5` primary mirrors for `<domain>` by sorting all active relays on `BLAKE3("FSMP-MIRROR-v1" || domain || relay_pk_bytes)` and selecting the top `K` belonging to **distinct `/24` IPv4 (or `/48` IPv6) subnets** (using all distinct-subnet relays when fewer than `K` exist).
  - Any relay selected as a mirror (and any voluntary caching mirror) pulls the domain's `DomainKtLog` entries, verifies every signature (`DomainRootClaim`, `cds_bind_sig_hex` / `prev_sig_hex` / `cert2:`), verifies the RFC 6962 consistency proof against its pinned STH, and serves read queries (`GET /api/v1/cds/domain/:domain/bucket/:prefix4hex`, `GET /api/v1/cds/domain/:domain/kt/sth`, `GET /api/v1/cds/domain/:domain/kt/consistency`).
  - Because every `MailboxClaim` and `AddressRedirect` is self-authenticating under `K_domain` (for `epoch = 1` / `org`) and `K_user` (for `epoch > 1`), mirrors **cannot forge** mailbox keys; at worst an offline or dishonest mirror withholds updates, which clients detect by querying another HRW mirror and checking STH consistency.
- **No Silent Conflicts:** Whenever a relay or mirror receives two divergent `DomainRootClaim`s, conflicting `epoch = 1` `cds_bind_sig_hex` bindings for the same `<local>@<domain>.fsmp`, or divergent `SignedTreeHead` roots at the same `tree_size`, it **MUST NOT** silently drop the conflict. It MUST persist the evidence in `cds_conflicts`, expose it on `GET /api/v1/cds/conflicts`, and clients MUST surface an explicit security warning and refuse unverified delivery.

---

## 4. Split-Plane Boundary: Pure CDS vs. Mail Transport

The CDS plane and the mail transport plane MUST remain cryptographically and operationally decoupled:

1. **Prohibited CDS Fields:** `DomainRootClaim`, `MailboxClaim`, and `DomainKtLog` entries **MUST NOT** contain IP addresses, P2P `directEndpoint` URLs, preferred inbox relay URLs, online status, or mail routing metadata.
2. **Opaque Transport Addressing:** Mail delivery (`FSMP02`), live cut-through, offline parking, PQXDH prekeys, and presence heartbeats operate strictly on the 32-byte `mailbox_tag` (never on `<local>@<domain>.fsmp`).
3. **First-Contact Transport Rendezvous:** For an unknown recipient with no cached `ContactPass`, senders and recipients compute the deterministic transport rendezvous set of `R = 3` relays using `HRW("FSMP-TRANSPORT-v1" || mailbox_tag)` across active relays in distinct `/24` subnets. Once a `ContactPass` is exchanged (E2E encrypted inside `FSMP02`), peers may negotiate any private or preferred relays out-of-band without notifying any CDS.

---

## 5. Security Considerations

1. **Zooko's Triangle & Split-Brain Resistance:** Global consensus is reduced from unbounded individual handles to a small, slowly changing Level-1 domain catalog (`*.fsmp`), while `<base>-<tag4>.fsmp` eliminates cross-relay name races between independent founders picking the same base word.
2. **Brand Phishing & Reverse DNS Collision:** Syntactic separation (`1` label vs `2+` labels before `.fsmp`), mandatory DNS+HTTPS verification for `<fqdn>.fsmp`, and the homoglyph-folded `FSMP-RESERVED-SKELETONS-v1` blocklist prevent attackers from registering `unicredit.it.fsmp` or `unicredit-k4m2.fsmp`, while guaranteeing that future ICANN registrations of `<base>.com` never collide with existing `<base>-<tag4>.fsmp` domains.
3. **Rogue or Vanishing CDS Operator:** In `mode = "open"`, `K_domain` signs only `epoch = 1`. A compromised or malicious CDS cannot hijack an existing `open` mailbox because `epoch > 1` rotations require `prev_sig_hex` under `K_user`. Equivocation at `epoch = 1` or STH split-view is detectable via RFC 6962 consistency proofs across independent HRW mirrors and surfaced via `/api/v1/cds/conflicts`. If the origin CDS vanishes, mirrors preserve `FROZEN` domains indefinitely so users keep receiving mail and can publish signed `AddressRedirect`s.
4. **Sybil Relay & Domain Flooding:** Enforcing `1 Relay = max 1 Sovereign CDS`, `/24` IPv4 (`/48` IPv6) subnet diversity for HRW mirrors, `PROBATION` uptime burn-in, and pruning of `tree_size == 0` abandoned domains prevents trivial 1-host multi-domain spam. An adversary controlling multiple distinct `/24` prefixes and relays can still mint multiple domains at higher operational cost; domain-level reputation and client blocklists remain effective because reputation scopes cleanly to `<domain>.fsmp`.
5. **Proof-of-Work Limits:** `BLAKE3` PoW raises the marginal cost of single-host Sybil spam and cold-contact floods, **not** a botnet with large GPU/CPU capacity. Rate limits, `priority` vs `pow` lane isolation, `Requests` quarantine, and domain-level throttling remain essential complementary defenses.
6. **Metadata Isolation:** Separating CDS lookups (public-key discovery) from `HRW("FSMP-TRANSPORT-v1" || mailbox_tag)` (mail drop/pickup) ensures a CDS operator cannot learn which transport relays a user polls or when mail arrives—though a Global Passive Adversary (GPA) observing ISP links can still correlate network timing until multi-hop mixnet routing ships.

---

## 6. IANA / RFC 6761 Special-Use TLD & DNS Name-Collision Considerations

- **No Public DNS Resolution for `*.fsmp`:** Conformant FSMP clients, loopback bridges, and CDS-Relays **MUST NOT** query the public DNS for `*.fsmp` `A`/`AAAA`, `MX`, `SRV`, or remote `autoconfig.*.fsmp` endpoints. Public DNS queries are permitted solely on the parent `<fqdn>` via `_fsmp.<fqdn>` `TXT` during `mode = "org"` ownership verification.
- **Closed Native-Only Boundary & Fail-Closed Legacy Behavior:** FSMP operates as a closed native-only network (`FSMP02` ↔ `FSMP02`); loopback SMTP bridges reject non-`.fsmp` addresses (`550`), and no external legacy SMTP gateway is part of the core protocol. Because `.fsmp` is not currently delegated in the DNS root zone, mistaken sends from legacy webmail clients fail closed with `NXDOMAIN` without exposing plaintext to third parties.
- **Unreserved Status & No Mailbox Hijack Risk:** `.fsmp` is currently an unreserved pseudo-TLD in IANA. Even if ICANN were to delegate `.fsmp` in a future *New gTLD* round, native FSMP mailboxes remain cryptographically immune: discovery and routing ignore DNS, and FSMP has no email-based password-reset or account-recovery flow (custody depends strictly on user keys, `Argon2id` vaults, and Shamir shares). The residual exposure is confined to the legacy boundary (accidental non-FSMP SMTP sends resolving to an ICANN registrant instead of bouncing, and unconfigured MUA Autodiscover probes prior to setting `127.0.0.1`).
- **Standardization Track (`RFC 6761`):** Maintainers monitor ICANN *New gTLD* Reveal Days for *Community / Name Collision Objections*. Once multi-implementation community adoption matures, the project intends to seek **IETF `RFC 6761` (*Special-Use Domain Name*)** reservation for `.fsmp` — following the **`.onion` (`RFC 7686`)** precedent for self-authenticating cryptographic namespaces (`dom-tag4` bound to `K_domain`) — instructing standard DNS resolvers to return local `NXDOMAIN` permanently.

---

## 7. Future Work

- **Multi-Witness / Sigsum-Style Notarization:** External independent witness co-signing of Level-1 domain roots and Level-2 `DomainKtLog` `SignedTreeHead` checkpoints.
- **Post-Quantum Signatures:** Hybrid `Ed25519 + ML-DSA-65` signatures for `DomainRootClaim`, `MailboxClaim`, `DomainKtLog` STHs, and `FSMP-CDS-BIND-v1`.
- **Threshold Domain Governance (`FROST` RFC 9591):** Optional distributed threshold `K_domain` signing across organizational administrators or community stewards without full key reconstruction.
