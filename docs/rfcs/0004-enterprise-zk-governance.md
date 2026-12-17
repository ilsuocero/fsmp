# RFC-0004: Enterprise Zero-Knowledge Relay & Transparent Legal Governance

- **Status:** Draft `v0.7.0`
- **License:** CC0 1.0 Universal (Public Domain)

## 1. Organizational Authority, Bounded Delegations & Revocation

Organizational identities (`o:<handle>@<org>`) derive authority from an organization's root key `K_org_root`, held offline (and backed up via `Argon2id` `.fsmp-org` + `3-of-5` `.fsmp-share` Shamir kits):

1. **Root Claim (`FSMP-ORG-ROOT-v1`):** Published to `POST /api/v1/ledger/org-claim` binding `<org>` to `orgRootPkHex` and its governance policy (`model-a` or `model-b:<threshold>-of-3:<escrow_pk_hex>`) with `claim_pow_bits + 2` PoW, recorded in `kt_log`.
2. **Bounded Delegations (`cert2:` & `invite2:`):**
   - Direct issuance (`cert2:<maxEpoch>:<expiresAtMs>:<sigHex>`) signs `FSMP-ORG-CERT-v2|<address>|<ed25519PkHex>|<orgRootPkHex>|<policyTag>|<maxEpoch>|<expiresAtMs>`.
   - Zero-knowledge collaborator invites (`invite2:<invitePkHex>:<maxEpoch>:<expiresAtMs>:<grantSigHex>:<bindSigHex>`) allow an employee to generate their private mailbox seed locally while honoring the org's `maxEpoch` and expiration ceiling.
   - Relays enforce expiration timestamps unconditionally on renewals and key rotations (retaining read support for legacy `v1` delegations during migration).
3. **Explicit Revocation (`FSMP-ORG-REVOKE-v1`):** An org admin signs an `OrgMailboxRevocation` (`POST /api/v1/ledger/org-revoke`) specifying `minValidEpoch` and optional `revokedEd25519PkHex`. Relays immediately evict non-compliant claims, append a `kt_log` revocation entry, and block stale certificates below `minValidEpoch`.

## 2. Two Explicit Governance Models

### 2.1 Model A: Pure Zero-Knowledge (Mandatory Default)
- `policy_tag = "model-a"` in the signed `OrgRootClaim` and employee `NameClaim`.
- Individual mailboxes (`o:bob@acme`) are strictly decryptable only by Bob's authorized devices.

### 2.2 Model B: Transparent Threshold Legal Escrow (Opt-In Only)
Where statutory compliance requires organizational continuity:
- The organization declares `policy_tag = "model-b:<threshold>-of-3:<escrow_xwing_pk_hex>"` on its `OrgRootClaim` and employee certificates.
- Sending clients verify the policy and wrap a copy of the message's ephemeral `content_key` (`1192 B` escrow block inside `FSMP02`) to the declared org-level threshold escrow key.
- **Mandatory UI Disclosure:** Both sender and recipient clients expose `compliance_audited = true` whenever Model B escrow applies. Silent backdoors are rejected at the protocol layer.

## 3. Future Extensions
- **OpenMLS (RFC 9420)** departmental shared mailboxes (`o:orders@acme`, `o:legal@acme`) with instant member removal commits.
- **FROST (RFC 9591)** distributed `K_org_root` threshold signing without reconstructing the root seed on one device.
