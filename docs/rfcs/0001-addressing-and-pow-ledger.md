# RFC-0001: Self-Sovereign Addressing & Zero-Coin PoW Name Ledger

- **Status:** Draft `v0.1`
- **License:** CC0 1.0 Universal (Public Domain)

## 1. Address Grammar

FSMP eliminates DNS registrars and central Certificate Authorities by binding human-readable handles directly to cryptographic identities:

```abnf
fsmp-address   = personal-addr / org-addr
personal-addr  = "p:" label *( "." label ) [ "#" mnemonic-tag ]
org-addr       = "o:" label *( "." label ) "@" org-label *( "." org-label )
label          = 1*( ALPHA / DIGIT / "-" / "_" )
mnemonic-tag   = 4ALPHA 2DIGIT
```

Examples:
- `p:alice`
- `p:caio#vela42`
- `o:bob@acme`
- `o:legal@acme`

Canonical normalization lowercases all ASCII characters and trims surrounding whitespace before hashing or ledger lookup.

### 1.1 Mnemonic Key Tags
When two individuals share a desired alias, the client deterministically derives a pronounceable tag from `BLAKE3("FSMP-TAG-v1" || ed25519_pk)` (64 four-letter syllables + two decimal digits `00..99`), producing short memorable tags such as `#vela42` without exposing raw 52-character fingerprints to end users.

## 2. Legacy Client Compatibility Mapping (`.fsmp`)
Because legacy MUAs (Thunderbird Desktop & Thunderbird/K-9 Android) enforce `local@domain.tld` syntax in recipient fields, local loopback bridges translate cleanly:
- `<alias>@p.fsmp` (and `<alias>.<tag>@p.fsmp`) ↔ `p:<alias>` (or `p:<alias>#<tag>`)
- `<handle>@<org>.o.fsmp` ↔ `o:<handle>@<org>`
- Any standard ICANN domain (e.g., `.com`, `.it`, `.org`) → routed to the **Legacy SMTP Bridge** (`RFC-0005`).

## 3. Zero-Coin Proof-of-Work `NameClaim`

To prevent Sybil name-squatting without cryptocurrencies or fees, claiming or updating an address requires solving a `BLAKE3` Proof-of-Work over the canonical UTF-8 payload:

```text
FSMP-CLAIM-v1|<canonical_address>|<ed25519_pk_hex>|<x25519_pk_hex>|<mlkem768_pk_hex>|<mailbox_tag_hex>|<policy_tag>|<epoch>|<pow_nonce>
```

1. `claim_hash = BLAKE3(canonical_utf8_bytes)`.
2. `claim_hash` MUST contain at least `difficulty_bits` leading zero bits (`14` in fast testnets, `18–22` in production).
3. The claimant signs the 32-byte `claim_hash` with their master `Ed25519` private key (`sig_hex`).

## 4. Merkle Tree Ledger & Heartbeat Expiry

- Ledger nodes sort active entries by `BLAKE3(canonical_address)` and compute a deterministic binary Merkle tree.
- Lookup responses return the `NameClaim` plus an `InclusionProof` (`siblings: [{ side: "left" | "right", hash_hex }]`) verified locally by light clients against the current `merkle_root`.
- **Anti-Squatting Expiry:** Claims require a signed zero-PoW or low-PoW **Heartbeat** (`POST /api/v1/ledger/heartbeat`) at least once every `365` days. Unrenewed claims expire after **`730` days (2 years)**, returning unused names to the commons.
