# ADR-0001: Universal `.fsmp` Addressing, Cryptographic Domain Servers (CDS), and Split-Plane Separation

- **Status:** Accepted (Target: `v0.9.0` clean-slate network reset)
- **Date:** 2026-12-18
- **License:** CC0 1.0 Universal (Public Domain)
- **Supersedes:** Flat `p:<alias>` / `o:<handle>@<org>` addressing (`v0.7.0`–`v0.8.1`)

---

## 1. Context

In `FSMP v0.7.0`–`v0.8.1`, personal addresses (`p:alice`) lived in a single flat global namespace backed by Proof-of-Work `NameClaim` gossip across relays, while organizational addresses (`o:bob@acme`) were anchored to an `OrgRootClaim` (optionally verified via DNS). A pre-launch security and architecture review exposed five structural flaws in that model:

1. **Zooko's Triangle without global consensus (silent cross-relay split-brain):** When two relays received competing claims for `p:alice` concurrently, `syncWithPeer` / `importExternalClaim` resolved only local state and silently discarded conflicting external claims in a `catch {}` block. Different senders querying different relays could silently resolve `p:alice` to different public keys.
2. **Speculative squatting & GPU dictionary capture:** Short dictionary words (`p:mario`, `p:info`, `p:bank`) are scarce global assets. Pure PoW (`BLAKE3`) provides weak defense against GPU-equipped bots claiming entire dictionaries on launch.
3. **Brand phishing & reverse DNS collisions:**
   - Even if multi-label enterprise names required DNS (`o:bob@unicredit.it`), single-label names (`p:unicredit` or `unicredit.fsmp`) could still be claimed via PoW by an attacker.
   - Conversely, even if a bare single-label name (`celeste.fsmp`) were checked against existing DNS domains at registration time, a third party could legitimately register `celeste.it` or `celeste.com` in ICANN DNS years later. Allowing DNS preemption would enable $1 domain theft against sovereign FSMP users, while forbidding it leaves unavoidable name confusion.
4. **Unsafe address recycling & permanent key-loss:** Expiring unclaimed `p:` handles after 730 days reintroduces silent mail misdelivery to a new owner; conversely, losing a private key without backups permanently loses the handle because no domain authority exists.
5. **Dual-syntax friction (`p:`/`o:` vs `.p.fsmp`/`.o.fsmp`):** Legacy mail clients enforce RFC 5322 `local@domain` syntax. Maintaining separate native (`p:bob#stel42`) and loopback-bridge (`bob.stel42@p.fsmp`) representations complicated UIs, deep links, vCards, and documentation. Meanwhile, the 4-char/2-digit mnemonic key-tag (`#stel42`) provided only $\approx 12.6$ bits of entropy (`64 * 100 = 6,400` combinations, brute-forceable in under 20 ms on consumer hardware) and broke if a user rotated their identity key.

---

## 2. Decision

For **`v0.9.0`** (executed as a clean-slate reset of the pre-launch test network), FSMP replaces `p:`/`o:` addressing with a **unified RFC 5322 `.fsmp` namespace** built on **two syntactically disjoint domain classes**, **signed domain governance policies**, **strict CDS-vs-transport split-plane isolation**, and **automatic epidemic mirroring**.

### 2.1 Unified `.fsmp` Syntax (Retiring `p:`, `o:`, and Mnemonic Key-Tags)
- Every FSMP address uses standard RFC 5322 format: `<local>@<domain>.fsmp`.
- Native apps, the local IMAP/SMTP loopback bridge, QR onboarding, and HTML `<input type="email">` fields use the **exact same address string** with zero syntactic translation.
- `.fsmp` acts as a non-DNS protocol sentinel (consistent with RFC 9476 special-use namespace isolation): FSMP clients NEVER emit plaintext DNS UDP/53 queries for `*.fsmp` addresses.
- 12.6-bit user mnemonic key-tags (`#stel42`) are removed from addresses so identity key rotation never invalidates a user's email address; out-of-band contact verification uses full cryptographic key fingerprints / QR safety numbers.

### 2.2 Disjoint Domain Classes: Sovereign `<base>-<tag4>.fsmp` vs. DNS-Anchored `<fqdn>.fsmp`
To eliminate brand impersonation and reverse DNS collisions simultaneously without a central authority:

1. **Sovereign Cryptographic Domains (`<base>-<tag4>.fsmp`, single label before `.fsmp`):**
   - Example: `roby@celeste-k4m2.fsmp`.
   - `tag4` is 4 lowercase RFC 4648 base32 characters (`[a-z2-7]`, 20 bits) deterministically derived from `BLAKE3("FSMP-DOM-TAG-v1" || domain_ed25519_pk)`.
   - **Why this solves both problems:**
     - **No global name race / split-brain:** Two independent founders picking `celeste` derive distinct domains (`celeste-k4m2.fsmp` and `celeste-m8r1.fsmp`).
     - **No reverse DNS collision or expropriation:** `celeste-k4m2.fsmp` is syntactically distinct from `celeste.it.fsmp` or `celeste.com.fsmp`; neither party can ever collide with or expropriate the other.
     - **Zero squatting ROI:** Appending a key-derived `-<tag4>` destroys speculative resale value of generic words.
   - **Compiled Reserved Brand & System Skeleton Blocklist (`FSMP-RESERVED-SKELETONS-v1`):** Even with `-<tag4>`, attackers could try `gmail-k4m2.fsmp` or `un1cred1t-9x2p.fsmp` to phish non-technical recipients. Every node enforces a compiled homoglyph-folded (`label_skeleton`) blocklist covering major global domains/email providers, financial/institutional brands (`gmail`, `google`, `outlook`, `icloud`, `proton`, `unicredit`, `poste`, etc. — top 1,000–10,000 globally used domains/brands), ICANN TLDs, and reserved system terms (`admin`, `security`, `bank`, `banca`, `fsmp`, `support`).

2. **DNS-Anchored Domains (`<fqdn>.fsmp`, 2+ labels before `.fsmp`):**
   - Example: `info@unicredit.it.fsmp`, `roby@narrasite.com.fsmp`.
   - Admitted **only** upon cryptographic verification of both DNS TXT `_fsmp.<fqdn>` and `https://<fqdn>/.well-known/fsmp-domain.json` signed by `K_domain`.
   - Organizations and individuals who own a real DNS domain get clean, tagless `<fqdn>.fsmp` addresses with cryptographic proof of domain control.

### 2.3 Signed Domain Governance Policy (`mode = "open"` vs. `mode = "org"`)
The distinction between personal and organizational mailboxes moves from an address prefix (`p:` / `o:`) into a **signed, immutable policy field** on the `DomainRootClaim`:

- **`mode = "open"` (Non-Custodial Community CDS):**
  - Open user registration (`epoch = 1`) countersigned by the CDS solely to guarantee local `<local>` uniqueness within that domain.
  - **Protocol-enforced `Model A` (Pure Zero-Knowledge):** `Model B` escrow is forbidden (`400`/`403` if attempted).
  - **Self-Sovereign User Ownership (`epoch > 1`):** After genesis (`epoch = 1`), the CDS **cannot** revoke, reassign, or rotate an `open` mailbox. Every key rotation (`epoch > 1`) and `AddressRedirect` (`old@domainA.fsmp -> new@domainB.fsmp`) MUST be signed by the user's previous key `K_user(epoch - 1)`.
  - If the origin CDS goes permanently offline, network mirrors keep the signed directory **frozen-alive**: existing mailboxes continue receiving mail, rotating keys, or migrating away with their own signatures.

- **`mode = "org"` (Custodial Enterprise Domain):**
  - Closed admission requiring `cert2:` delegations or single-use `invite2:` vouchers signed by `K_domain`.
  - Supports `DomainMailboxRevocation` (`minValidEpoch`) and opt-in transparent `Model B` threshold escrow declared on `DomainRootClaim`.

### 2.4 Pure CDS vs. Transport Split-Plane & `1-Relay-1-CDS` Anti-Abuse
- **Pure CDS Boundary:** A Cryptographic Domain Server (CDS) guarantees mailbox uniqueness at creation and serves the verifiable public-key directory (`DomainKtLog`). CDS records **MUST NOT** store inbox relay preferences, network IP endpoints, or online presence—preventing directory observers from learning where a recipient collects mail.
- **Transport Plane:** Mail delivery (`FSMP02`) and PQXDH prekey/presence rendezvous operate solely on the opaque 32-byte `mailbox_tag = BLAKE3("FSMP-MBOX-TAG-v1" || user_ed25519_pk)`:
  - First-contact / cold discovery uses deterministic Rendezvous Hashing (`HRW("FSMP-TRANSPORT-v1" || mailbox_tag)`) across active transport relays.
  - Subsequent correspondence uses E2E-encrypted `ContactPass` tokens/endpoints exchanged inside `FSMP02` payloads.
- **`1 Relay = max 1 Own Sovereign CDS` & Lifecycle Guard:**
  - Each public relay (`origin_relay_pk`, subject to distinct `/24` IPv4 or `/48` IPv6 network diversity checks) may host/sponsor **at most 1** sovereign `DomainRootClaim`.
  - New sovereign domains enter a **burn-in `PROBATION` window** before becoming `ACTIVE`, must remain reachable, and domains whose origin CDS disappears while `tree_size == 0` (zero mailboxes) are pruned. Domains with `tree_size > 0` transition to **`FROZEN`** (surviving on network mirrors without accepting new genesis registrations).
  - Abandoned or tombstoned domain identifiers (`<base>-<tag4>` or `<fqdn>`) are **never recycled**.
- **Automatic Founder-Independent Mirroring & Visible Conflicts:**
  - Level-1 (`DomainRootClaim` catalog) is small (~300 B/domain) and replicated across all relays.
  - Level-2 (`DomainKtLog` + `MailboxClaim`s) replicates automatically and epidemically across relays using deterministic Rendezvous Hashing (`HRW("FSMP-MIRROR-v1" || domain || relay_pk)` across distinct `/24` IPv4 / `/48` IPv6 subnets) with a minimum mirror target (`K = 5`, or all active relays when `N < 5`). The founder cannot hand-pick or restrict mirrors.
  - Conflicting claims or STH equivocations are **never** silently ignored: relays persist them and expose `/api/v1/cds/conflicts`, and clients surface explicit security warnings.

### 2.5 Personal Onboarding Discovery (`Open` Domain Catalog & Random Picker)
- Relays expose an index of `ACTIVE`, `mode = "open"` domains (`GET /api/v1/cds/domains?mode=open&status=active`).
- Client onboarding lets personal users browse the full list of active `open` domains or select one uniformly at random via CSPRNG—avoiding concentration on a single central provider.

---

## 3. Alternatives Considered

1. **Keep flat global `p:<alias>` (`v0.8.1`):** Rejected. Unsolvable Zooko's Triangle without global consensus; silent cross-relay divergence; acute dictionary squatting; 730-day recycling risk.
2. **Bare `roby@stel42.panda` (without `.fsmp`, user key-tag in address):** Rejected. Collides with ICANN delegated gTLDs (`.panda`, `.club`, `.tech`), leaks DNS queries, and ties the address string to a static key (breaking key rotation).
3. **Bare single-label `roby@celeste.fsmp` (without `-<tag4>`) + dynamic DNS conflict rejection:** Rejected. Leaves brand phishing open (`sicurezza@unicredit.fsmp`) and creates an unsolvable reverse-collision trap if `celeste.com` is registered later in DNS.
4. **Founder-selected mirrors + `MX`-style relay hints inside CDS records:** Rejected. Allows founder+mirror Sybil collusion against Key Transparency and leaks recipient transport metadata to directory scrapers.

---

## 4. Consequences

### Positive
- Eliminates global mailbox name consensus: global consensus shrinks from billions of user addresses to a compact, slowly changing domain catalog (`Level 1`).
- Unifies native FSMP and RFC 5322 bridge addressing (`roby@celeste-k4m2.fsmp` everywhere).
- Prevents silent brand impersonation and reverse DNS domain collisions by construction.
- Guarantees user self-sovereignty in `open` domains (`epoch > 1` rotations and redirects require `K_user`, never `K_domain`).
- Keeps mail routing (`mailbox_tag`) blind to domain directories.

### Negative / Trade-offs
- **Breaking wire & identity reset (`v0.9.0`):** Incompatible with `v0.8.x` `p:`/`o:` claims and `.fsmpid`/`.fsmp-vault` v1/v2 identities. Because the project is pre-launch, existing test relays will be wiped and rebuilt from scratch rather than carrying legacy dual-format complexity.
- **5-character suffix on sovereign domains:** `celeste-k4m2.fsmp` is slightly less minimal than `celeste.fsmp`, which is the deliberate cryptographic cost for collision-free, non-squattable, brand-safe decentralized naming without a central registrar.
- **Blocklist maintenance:** `FSMP-RESERVED-SKELETONS-v1` must be versioned deterministically across Rust and Node clients so all nodes agree on rejected brand/system skeletons.
