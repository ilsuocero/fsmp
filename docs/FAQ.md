# Frequently Asked Questions (`FSMP v0.9.0`)

---

### 1. Why build FSMP instead of just using Delta Chat / Autocrypt / PGP over SMTP?
Delta Chat and Autocrypt do an admirable job bringing OpenPGP encryption onto legacy SMTP/IMAP servers without changing mail infrastructure. Their trade-off is that **legacy mail servers still keep control**: SMTP envelopes expose plaintext `From` / `To` / `Subject` / timestamps / exact attachment byte sizes, inboxes still sit on stateful IMAP servers, names remain tied to rented registrar domains or webmail providers, and OpenPGP/SMTP workflows largely use classical cryptography. FSMP experiments with replacing the *server storage and addressing model* outright (`FSMP02` `4096 B` frames, `PADMÉ` `256 KiB` chunks, split-plane CDS vs. opaque `mailbox_tag` transport, IETF `X-Wing`, and client-side CRDT sync) while keeping a local IMAP/SMTP loopback bridge so Thunderbird / K-9 Mail still work out of the box.

### 2. Why not just use Signal, SimpleX, or Matrix?
- **Signal & SimpleX** excel at synchronous E2E chat, not asynchronous long-form email with human-readable organizational domains, 25 MiB attachments, RFC 5322 Thunderbird/K-9 interoperability, multi-device offline CRDT history without a phone online, or non-repudiable origin/delivery proofs.
- **Matrix** is built around federated stateful room servers that store full encrypted room history DAGs and synchronize state server-to-server across homeservers. FSMP keeps mailbox state **strictly local** (CRDT across the user's own devices) and uses relays solely as short-lived blind dropboxes deleted on verified ACK.

### 3. Why not Proton Mail or Tuta?
Proton Mail and Tuta offer strong commercial security today, especially for users wanting hosted convenience. However, they are still **centralized service providers**: you trust their client distribution/key server view by default, addresses without a custom domain belong to their proprietary ecosystem, and mail rests in provider-managed server databases. FSMP separates cryptographic naming (`K_domain` + Key Transparency mirrors) from blind transport relays that anyone can self-host or switch using signed `AddressRedirect`s.

### 4. How does `<base>-<tag4>.fsmp` navigate Zooko's Triangle without a blockchain?
Zooko's Triangle asks for names that are *human-meaningful, decentralized, and secure* all at once:
1. We narrow global coordination from billions of individual accounts to a small catalog of Level-1 `.fsmp` domains (`DomainRootClaim`), secured without tokens via `1-Relay-1-CDS`, burn-in probation, and `/24` HRW mirror replication (`RFC-0001`).
2. Within sovereign single-founder domains, `<base>-<tag4>.fsmp` cryptographically binds 20 bits of `BLAKE3("FSMP-DOM-TAG-v1" || domain_pk)` (`tag4` base32), eliminating name races if two independent people both run servers called `celeste`.
3. Major global brands/providers (`3,099` homoglyph-folded entries in `FSMP-RESERVED-SKELETONS-v1`) are blocked from sovereign names (`403`) and pushed to DNS-anchored `<fqdn>.fsmp` (`_fsmp.<fqdn>` + `.well-known`), eliminating reverse-DNS collisions if someone later registers `<base>.com`.
- **Honest trade-off:** `-tag4` adds a 4-character suffix (`celeste-mja2.fsmp`) instead of bare global `celeste.fsmp`, and while `20` bits prevents accidental collisions and casual lookalike spoofing cleanly together with `FSMP-RESERVED-SKELETONS-v1`, strong anti-phishing still depends on Key Transparency (`FSMP-KT-STH-v2`) and local address pinning rather than trusting bare display prefixes.

### 5. What happens if the founder of an `open` domain (`celeste-mja2.fsmp`) turns off their server or goes rogue?
- **Turned off (`FROZEN`):** HRW mirrors (`K = 5` across distinct `/24` subnets) automatically mark the un-heartbeated domain as `frozen` instead of deleting it. New `epoch = 1` registrations stop (`423`), **but all existing users keep receiving mail**, can continue rotating their own keys (`epoch > 1` uses `prevSigHex` signed solely by `K_user`, never `K_domain`), and can migrate cleanly to another domain via dual-signed `AddressRedirect` (`FSMP-REDIRECT-v1`).
- **Gone rogue:** Because `mode = "open"` forbids custodial revocation (`403`) and `epoch > 1` rotations never accept `K_domain` signatures, the founder **cannot** overwrite an existing user's keys or read their mail. Any conflicting `epoch = 1` equivocation or STH split-view triggers persistent entries in `/api/v1/cds/conflicts` and client conflict warnings. *(Note: external Sigsum-style witness cosigning in Milestone 2 will close even the all-mirrors-collude window.)*

### 6. Why use micro-Proof-of-Work (`BLAKE3`), and doesn't a GPU botnet beat it easily?
Yes — **a dedicated CPU/GPU botnet can compute `BLAKE3` PoW far cheaper per frame than a smartphone.** We state this explicitly in [docs/SECURITY_AND_THREAT_MODEL.md](SECURITY_AND_THREAT_MODEL.md). Micro-PoW (`FSMP-STAMP-v2`) only raises marginal spam cost above zero for unauthenticated cold contacts; real DoS and spam protection comes from **single-use Blind Contact Passes (`priority` lane)**, **strict `pow`-first queue eviction**, **per-IP sliding rate limits**, **cold-contact `Requests` quarantine**, and **`1-Relay-1-CDS` domain probation/reputation**.

### 7. Does `SignedNonRepudiable` + `SignedDeliveryReceipt` give FSMP legal PEC / eIDAS qualified mail validity?
**No.** Legal presumptions under regimes such as Italian PEC or EU eIDAS depend on statutory accreditation as a **Qualified Trust Service Provider (QTSP)**, regulated registries, and qualified electronic timestamps. FSMP provides the *cryptographic* foundation (end-to-end signatures covering body + decrypted `plaintext_blake3` attachments, plus a recipient-signed receipt generated after real decryption) and leaves an explicit `IdentityAttestation` field inside `FSMP-ENVELOPE-DIGEST-v2` if accredited institutions ever wish to layer statutory attestations on top.
