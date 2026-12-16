# RFC-0004: Enterprise Zero-Knowledge Relay & Transparent Legal Governance

- **Status:** Draft `v0.1`
- **License:** CC0 1.0 Universal (Public Domain)

## 1. Organizational Authority & Key Transparency

Organizational identities (`o:<handle>@<org>`) derive authority from an organization's root key `K_org_root`, which is held **offline** (3-of-5 Shamir shares via `fsmp-org init`, or **FROST `M`-of-`N` threshold signatures**, RFC 9591).

1. **Root Claim (`FSMP-ORG-ROOT-v1`):** The organization publishes an `OrgRootClaim` (`POST /api/v1/ledger/org-claim`) binding `<org>` to `orgRootPkHex` with higher PoW (`claim_pow_bits + 2`).
2. **Mandatory Mailbox Delegation (`FSMP-ORG-CERT-v1`):** Relays MUST reject (`403 Forbidden`) any `o:<handle>@<org>` `NameClaim` that lacks a valid `Ed25519` signature from `K_org_root` over `FSMP-ORG-CERT-v1|<canonical_address>|<ed25519_pk_hex>|<org_root_pk_hex>|<policy_tag>`.

The online **Enterprise `ZK-Relay`** never holds `K_org_root` and never holds employee private decryption keys. To prevent split-view MITM substitution attacks by a compromised server, all employee claims and enterprise policy flags are anchored in a signed Merkle Tree (`NameLedger` / Key Transparency Tree) audited continuously by client devices. See [../ENTERPRISE_GUIDE.md](../ENTERPRISE_GUIDE.md) for operator deployment instructions.

## 2. Two Explicit Governance Models

### 2.1 Model A: Pure Zero-Knowledge (Mandatory Default)
- `policy_tag = "model-a"` in the signed `NameClaim`.
- Individual mailboxes (`o:bob@acme`) are strictly decryptable only by Bob's authorized device/chip keys.
- Operational continuity for shared business roles (`o:orders@acme`, `o:legal@acme`) is implemented through **OpenMLS Team Mailboxes**: authorized staff share the team epoch key; employee offboarding executes an MLS `Remove` commit without granting server access to any plaintext.

### 2.2 Model B: Transparent 3-Trustee Legal Escrow (Opt-In Only)
Where statutory compliance explicitly requires organizational continuity over individual mailboxes:
- The organization MUST declare `policy_tag = "model-b:<threshold>-of-3:<escrow_pub_hex>"` in its signed `NameClaim` / Key Transparency entry.
- Sending clients verify the policy and wrap a copy of the per-message random symmetric key to the **3-Trustee Threshold Public Key** (e.g., `2-of-3` split among *Executive + Legal/DPO + Worker Representative* using `RFC-0005` Verifiable Shamir / FROST).
- **Mandatory UI Disclosure:** Both sender and recipient clients MUST display an unmistakable compliance badge (`Model B — 3-Trustee Legal Audit Active`) whenever communicating with a Model B address. Silent or unadvertised key escrow is rejected at the protocol layer.
