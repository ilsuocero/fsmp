# RFC-0004: Organizational Governance, Bounded Delegations & Transparent Escrow

- **Status:** Implemented in `v0.9.0` *(aligned with `RFC-0001` `.fsmp` domains)*
- **Date:** 2026-12-18
- **License:** CC0 1.0 Universal (Public Domain)
- **Test Vectors:** [`tests/vectors/fsmp-v0.9-vectors.json`](../../tests/vectors/fsmp-v0.9-vectors.json) (`domainRootClaim`, `mailboxClaimsAndRedirects`)

---

## 1. Organizational Domain Authority (`mode = "org"`)

Organizations operate **strictly** under DNS-verified `<local>@<fqdn>.fsmp` domains (`mode = "org"` in `DomainRootClaim`, per [ADR-0002](../adr/0002-strict-open-vs-dns-org-domains-and-mandatory-cds-setup.md)), proving ownership via a signed `_fsmp.<fqdn>` DNS `TXT` record (`FSMP-DOM-DNS-v2`; HTTPS `/.well-known/fsmp-domain.json` is optional). Sovereign `<base>-<tag4>.fsmp` domains are permanently forbidden from using `mode = "org"`. An organizational CDS-Relay serves CDS exclusively for its own `<fqdn>.fsmp` domain while participating in blind `mailbox_tag` relay transport. Governance uses an offline domain root key `K_domain` (`FSMP-ORG-ROOT-SK-v1` in `.fsmp-org` vaults, optionally split via `3-of-5` `.fsmp-share` Shamir recovery):

1. **Bounded Direct Delegation (`cert2:`):**
   - Format: `cert2:<maxEpoch>:<expiresAtMs>:<sigHex>` signing `FSMP-ORG-CERT-v2|<address>|<ed25519PkHex>|<domainPkHex>|<policyTag>|<maxEpoch>|<expiresAtMs>`.
2. **Non-Custodial Collaborator Invite (`invite2:`):**
   - Admin issues `FSMP-ORG-INVITE-v2|<address>|<invitePkHex>|<domainPkHex>|<policyTag>|<maxEpoch>|<expiresAtMs>`.
   - Collaborator generates a private 32-byte seed locally and binds `FSMP-INVITE-BIND-v2|<address>|<mailboxEd25519PkHex>|<invitePkHex>|<maxEpoch>|<expiresAtMs>`, submitting `invite2:<invitePk>:<maxEpoch>:<expiresAtMs>:<grantSig>:<bindSig>`. CDS relays mark redeemed invite keys single-use and reject replays (`409`/`403`).
3. **Custodial Mailbox Revocation (`FSMP-ORG-REVOKE-v1`):**
   - Admins revoke credentials via `DomainMailboxRevocation` (`POST /api/v1/cds/org-revoke` over `FSMP-ORG-REVOKE-v1|<address>|<domainPkHex>|<minValidEpoch>|<revokedPkOrStar>|<timestampMs>`).
   - **Protocol Guard:** Relays and clients **MUST** reject (`403`) custodial revocation requests targeting `mode = "open"` domains.

---

## 2. Explicit Governance Models (`Model A` vs. `Model B`)

- **Model A (`model-a`, default):** Strictly recipient-key decryption only.
- **Model B (`model-b:<threshold>-of-<total>:<x25519_pk>:<mlkem768_pk>`):**
  - Declared publicly on `DomainRootClaim.defaultPolicyTag` and verified on every `MailboxClaim` (`epoch` claims may not strip mandatory Model B policies).
  - Sending clients wrap the ephemeral `content_key` (`FSMP02-ESCROW-KEYWRAP`) inside bytes `[2904..4096]` of `FSMP02`, bind `[2904..4096]` into AEAD AAD (`header || BLAKE3(frame[2904..4096])`), and set `complianceAudited = true` visibly in UI and IMAP headers.

---

## 3. Security Considerations

1. **No Silent Escrow:** Because `header || BLAKE3(escrow_block)` is authenticated in the Model B AEAD AAD and verified against `complianceAudited`, an intermediary relay cannot inject or strip an escrow ciphertext block without breaking AEAD verification.
2. **Invite Replay & Expiry:** CDS mirrors reject expired `cert2:`/`invite2:` vouchers and track redeemed `invite2:` `invitePkHex` values to prevent single-use token reuse.

---

## 4. Future Work

- **OpenMLS (RFC 9420)** departmental shared team mailboxes (`sales@company.it.fsmp`) with forward-secret group member removal.
- **FROST (RFC 9591)** distributed threshold signing of `K_domain` across multiple administrators so no single device ever holds `K_domain`.
