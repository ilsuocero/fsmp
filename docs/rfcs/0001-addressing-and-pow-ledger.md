# RFC-0001: Self-Sovereign Addressing, PoW Name Ledger & Key Transparency

- **Status:** Draft `v0.7.0`
- **License:** CC0 1.0 Universal (Public Domain)

## 1. Address Grammar

FSMP eliminates mandatory DNS landlords and central Certificate Authorities by binding human-readable handles directly to cryptographic keys:

```abnf
fsmp-address   = personal-addr / org-addr
personal-addr  = "p:" label *( "." label ) [ "#" mnemonic-tag ]
org-addr       = "o:" label *( "." label ) "@" org-label *( "." org-label )
label          = 1*( ALPHA / DIGIT / "-" / "_" )
mnemonic-tag   = 4ALPHA 2DIGIT
```

Examples:
- `p:alice`
- `p:caio#stel42`
- `o:bob@acme`
- `o:legal@acme`

Canonical normalization trims surrounding whitespace and lowercases all ASCII characters before hashing or ledger lookup.

### 1.1 Deterministic 4-Char Mnemonic Key Tags
When an alias collides (`409 Conflict`), clients derive a deterministic pronounceable tag from `BLAKE3("FSMP-TAG-v1" || ed25519_pk)` using uniform 4-letter syllables + two decimal digits `00..99` (e.g., `#stel42`), keeping full abnf alignment (`4ALPHA 2DIGIT`).

### 1.2 Unicode Confusable Skeleton Guard
Ledger nodes compute deterministic ASCII/confusable skeletons (`confusableAddressSkeleton`, `confusableOrgSkeleton`) for every handle and organization. Claims whose skeleton collides with a different active registration are rejected (`409 Conflict`).

## 2. Legacy Client Compatibility Mapping (`.fsmp`)
Because legacy MUAs enforce `local@domain.tld` syntax, local loopback bridges translate:
- `<alias>@p.fsmp` (and `<alias>.<tag>@p.fsmp`) ↔ `p:<alias>` (or `p:<alias>#<tag>`)
- `<handle>@<org>.o.fsmp` ↔ `o:<handle>@<org>`

## 3. Zero-Coin Proof-of-Work `NameClaim`

To deter Sybil squatting without tokens or fees, registering or updating a claim requires a `BLAKE3` Proof-of-Work over the canonical UTF-8 payload:

```text
FSMP-CLAIM-v1|<canonical_address>|<ed25519_pk_hex>|<x25519_pk_hex>|<mlkem768_pk_hex>|<mailbox_tag_hex>|<policy_tag>|<epoch>|<pow_nonce>
```

1. `claim_hash = BLAKE3(canonical_utf8_bytes)`.
2. `claim_hash` MUST contain at least `difficulty_bits` leading zero bits (`14` in fast testnets, `18–22` in production).
3. The claimant signs the 32-byte `claim_hash` with their master `Ed25519` private key (`sig_hex`).

## 4. Binary Merkle Ledger, Dual-Tier DNS & RFC 6962 Key Transparency

- **Merkle Tree (`NameLedger`):** Active entries are sorted by `BLAKE3(canonical_address)` into a binary Merkle tree. Lookups (single or `16-bit` `k`-anonymous prefix buckets via `GET /api/v1/ledger/bucket/:prefix4hex`) return compact `InclusionProof` structures verified locally against `merkle_root`.
- **Dual-Tier Organization Anchoring (`o:`):** Organizations default to `"sovereign-pow"`, and may optionally verify domain ownership via HTTPS `https://<domain>/.well-known/fsmp-org.json` + DNS TXT `_fsmp-org.<domain>` signed with `FSMP-ORG-DNS-v1` (`POST /api/v1/ledger/org-verify-dns`) to earn `anchorTier: "dns-verified"`.
- **Append-Only Key Transparency (`kt_log`):** Every `org_claim`, `claim`, `org_revoke`, and `org_dns_verify` appends an RFC 6962 leaf to `kt_log`. Relays expose `GET /api/v1/kt/sth`, `GET /api/v1/kt/consistency`, and `GET /api/v1/kt/entries`. Clients pin each relay's latest `(treeSize, rootHex)` Signed Tree Head (`STH`) and verify logarithmic consistency proofs across updates.
- **Anti-Squatting Expiry:** Unrenewed claims expire after `730` days; signed Heartbeats (`POST /api/v1/ledger/heartbeat`) renew expiration.

## 5. Future Extensions
- Multi-relay witness co-signing / gossip notarization of Key Transparency `STH` checkpoints.
- Hybrid `Ed25519` + `ML-DSA` claim signatures.
