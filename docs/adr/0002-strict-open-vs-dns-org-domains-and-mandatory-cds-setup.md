# ADR-0002: Strict Open vs DNS-Verified Org Domains, Mandatory First-Install CDS Setup, and Anti-Phishing Sender Classes

- **Status:** Accepted
- **Date:** 2026-12-18
- **Refines:** [ADR-0001](./0001-cryptographic-domains-and-split-plane-cds.md)
- **Specs:** [RFC-0001](../rfcs/0001-addressing-and-pow-ledger.md), [RFC-0004](../rfcs/0004-enterprise-zk-governance.md)

## Context

`ADR-0001` introduced `.fsmp` cryptographic domains and split-plane CDS/relay operation, allowing both sovereign `<base>-<tag4>.fsmp` and DNS-anchored `<fqdn>.fsmp` domains to carry either `mode = "open"` or `mode = "org"`. In practice, allowing a sovereign fantasy name like `acme-dc73.fsmp` to operate as `mode = "org"`, or allowing a DNS domain like `example.org.fsmp` to operate as `mode = "open"`, weakens anti-phishing clarity for end users and leaves server operators with an ambiguous first-boot state.

Furthermore, small businesses and associations often own a DNS domain (`casadelcuscinetto.it`) without hosting a public web server capable of serving `/.well-known/fsmp-domain.json`, yet they can easily publish a DNS `TXT` record.

## Decision

### 1. Strict 1:1 Domain Class ↔ Mode Separation

Domain syntax and governance mode are permanently bound 1:1 and enforced across Rust (`fsmp-identity`), Node (`server-node`), and Web/Android (`android-app/web`):

| Domain Syntax | `mode` | Policy | Authority / Proof | Meaning to Users |
| --- | --- | --- | --- | --- |
| `<base>-<tag4>.fsmp` (1 label before `.fsmp`) | `"open"` **only** | `"model-a"` **only** | Sovereign PoW + `FSMP-DOM-TAG-v1` + `1-Relay-1-CDS` | Personal / public community node. **Never** an organization. |
| `<fqdn>.fsmp` (2+ labels before `.fsmp`) | `"org"` **only** | `"model-a"` or `"model-b:..."` | Mandatory `_fsmp.<fqdn>` DNS `TXT` (`FSMP-DOM-DNS-v2`); `/.well-known/fsmp-domain.json` optional secondary reinforcement | Verified official DNS organization. |

Any claim attempting `mode = "org"` on a `<base>-<tag4>.fsmp` sovereign domain, or `mode = "open"` on a `<fqdn>.fsmp` DNS domain, MUST be rejected with HTTP `400` / `PolicyViolation`.

### 2. Common-Sense Sovereign Base Rules

For public `<base>-<tag4>.fsmp` domains:
- Length: `4..=24` ASCII characters (previously `3..=32`).
- Must start with an ASCII lowercase letter `[a-z]`, end with `[a-z0-9]`, and contain only `[a-z0-9-]` with no consecutive `--`.
- `label_skeleton(base)` MUST NOT appear in the multilingual institutional, civic, financial, postal, judicial, healthcare, diplomatic, protocol, and brand blocklist (`FSMP-RESERVED-SKELETONS-v1`).
- Exact skeleton matching is used (not substring matching), so reserved terms such as `posta`, `poste`, `banca`, `ministero`, `comune`, `finanzamt`, `gendarmerie`, `shurta`, `zhengfu`, and `keisatsu` are blocked, while creative fantasy compounds such as `postalibera` remain allowed.

### 3. Mandatory First-Install CDS-Relay Setup (`/setup` and `npm run setup`)

A fresh production `server-node` starts in a locked setup-required state protected by a single-use random 256-bit `setup_token` persisted with mode `0600` at `<dataDir>/setup_token` and printed to startup logs. Normal relay/CDS write endpoints return HTTP `503` until setup completes via either the Web wizard (`GET /setup`) or the CLI wizard (`npm --prefix server-node run setup`).

Question 1 is explicit:
> *"Is this server dedicated to an organization (company, public institution, professional firm, or association with an official DNS domain)? [Yes / No]"*

- **No — Public Community CDS-Relay (`mode = "open"`):** The operator chooses one fantasy `<base>` (`<base>-<tag4>.fsmp`), which immediately becomes available for non-custodial user registrations worldwide under `1-Relay-1-CDS`.
- **Yes — Organizational CDS-Relay (`mode = "org"`):** The operator provides an official DNS `<fqdn>`, generates the offline `K_domain` vault (Argon2id `.fsmp-org` + `3-of-5` `.fsmp-share` kit — 100% client-side in browser RAM on `/setup`), publishes the signed `_fsmp.<fqdn>` DNS `TXT` record, and verifies ownership. This server acts as founding CDS **exclusively** for its own `<fqdn>.fsmp` domain (never opens a public `open` domain), while still participating as a blind `mailbox_tag` transport relay and signed mirror.

Once setup completes, `setup_token` is deleted and `/setup`, `/setup/fsmp-cert.js`, and `/api/v1/setup/*` permanently return HTTP `404`.

### 4. DNS `TXT` Proof of Ownership as Mandatory & Sufficient

`verifyDnsDomainAnchor` accepts a valid `FSMP-DOM-DNS-v2` signature published in `_fsmp.<fqdn>` DNS `TXT` records as both mandatory and sufficient (`method: "dns-txt"`). An optional matching `https://<fqdn>/.well-known/fsmp-domain.json` upgrades the recorded audit method to `"dns-txt+well-known"`. Organizations without a public web server on `<fqdn>` are no longer blocked from verification.

### 5. Visual Anti-Phishing Sender Trust Classes

Every client and the local IMAP loopback bridge surface the cryptographic domain class unambiguously on every received message:
- **IMAP Header (`bins/fsmpd/src/imap.rs`):**
  - `X-FSMP-Sender-Class: org-dns-verified; domain=<fqdn>` for `<local>@<fqdn>.fsmp`
  - `X-FSMP-Sender-Class: personal-open; domain=<base>-<tag4>` for `<local>@<base>-<tag4>.fsmp`
- **UI Badges (`fsmpd` Web UI & Android Web UI):**
  - Emerald pill: `Verified Org (<fqdn>)`
  - Amber pill: `Personal / Public Node`

This guarantees that an attacker registering a convincing personal account on a community node cannot pass as a verified company or institution.

## Consequences

- **Positive:** Immediate visual anti-phishing distinction; zero-confusion mapping between DNS ownership and organizational badges; small organizations without HTTPS web servers can verify via DNS `TXT` alone; every new public relay deterministically expands the open CDS namespace.
- **Negative / Trade-offs:** Organizations without a DNS domain cannot obtain the verified `mode = "org"` badge (they must register or purchase an official DNS domain or use a public `<base>-<tag4>.fsmp` community domain). Existing v0.9 pre-release test fixtures using `<base>-<tag4>` with `mode = "org"` must be migrated to `<fqdn>.example`.
