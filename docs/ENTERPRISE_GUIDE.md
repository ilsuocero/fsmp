# FSMP Enterprise & Domain Administration Guide (`v0.9.0`)

> Deploying `server-node` relays, founding a sovereign (`acme-dc73.fsmp`) or DNS-anchored (`company.it.fsmp`) `mode = "org"` domain, issuing bounded `cert2:` / `invite2:` delegations, auditing Model B escrow, and revoking credentials cleanly.

---

## 1. Domain Authority & Split-Plane Guarantees

Unlike legacy mail servers (`Postfix`, `Dovecot`, `Exchange`), FSMP CDS/relay servers **never hold plaintext email, IMAP folders, or employee private keys**:

1. **Domain Root (`K_domain` + `DomainRootClaim`):**
   - Sovereign `org` domains (`<base>-<tag4>.fsmp`, e.g., `acme-dc73.fsmp`) bind `tag4` via `BLAKE3("FSMP-DOM-TAG-v1" || domainPk)` and check 3,099 homoglyph-folded reserved skeletons (`FSMP-RESERVED-SKELETONS-v1`).
   - DNS-anchored `org` domains (`<fqdn>.fsmp`, e.g., `company.it.fsmp`) prove ownership of a real DNS domain via **both** DNS TXT (`_fsmp.<fqdn>`) and HTTPS (`https://<fqdn>/.well-known/fsmp-domain.json`) signed with `FSMP-DOM-DNS-v2`.
2. **Governance Modes:**
   - **Model A (`model-a`, default):** Only employee/role keys can decrypt inbox mail.
   - **Model B (`model-b:<threshold>-of-<total>:<x25519_pk>:<mlkem768_pk>`):** Explicit statutory archival/escrow policy declared in `DomainRootClaim.defaultPolicyTag`. Senders attach an extra `1192 B` escrow wrap and set `complianceAudited = true` visibly in headers and UI.

---

## 2. Step 1 — Deploy Redundant Relay / CDS Nodes

Follow [server-node/deploy/DEPLOY_VPS.md](../server-node/deploy/DEPLOY_VPS.md) for Node.js `>= 22.5.0` behind Nginx or Apache 2.4 (`127.0.0.1:7700` -> `443` TLS/WSS).

| Env Variable | Default | Production Note |
| :--- | :--- | :--- |
| `FSMP_SELF_URL` | *(empty)* | Public canonical HTTPS URL (`https://relay1.example.org`) |
| `FSMP_PEERS` | *(empty)* | Comma-separated peer relay URLs (`https://relay2.example.org`) |
| `FSMP_CDS_BASE` | *(empty)* | Optional: enables sponsoring 1 sovereign `open` domain on this relay |
| `FSMP_CDS_SEED_HEX` | *(empty)* | 64-hex seed deriving `K_domain` via `FSMP-DOMAIN-ROOT-SK-v2` (required with `FSMP_CDS_BASE`) |
| `FSMP_REQUIRE_DOMAIN_COMMIT` | `1` (prod) / `0` (if disabled) | Enforces front-running protection via `/api/v1/cds/domain-commit` |
| `FSMP_ALLOW_PRIVATE_PEERS` | `0` | **Must stay `0` in production** (SSRF guard against RFC1918/loopback) |
| `FSMP_POW_BITS` / `FSMP_STAMP_BITS` | `14` / `12` | Claim & cold-contact micro-PoW difficulty; `DomainRootClaim` uses `FSMP_DOMAIN_POW_BITS` (`16` default) |

---

## 3. Step 2 — Found Your `org` Domain (`fsmp-org init` or `/org-admin`)

Generate `K_domain` locally on an admin workstation (keep `.fsmp-org` vaults `0600` outside Git), or open `https://relay1.example.org/org-admin` locally in your browser:

```bash
fsmp-org init \
  --org acme \
  --relay https://relay1.example.org \
  --out ./acme.fsmp-org \
  --policy model-a
```

Check domain status, `kt/sth`, and any logged conflicts anytime:

```bash
curl -fsS https://relay1.example.org/api/v1/cds/domain/acme-dc73
curl -fsS https://relay1.example.org/api/v1/cds/domain/acme-dc73/kt/sth
curl -fsS https://relay1.example.org/api/v1/cds/conflicts
```

### Optional: Found or Verify a DNS-Anchored Domain (`company.it.fsmp`)

1. Publish JSON at `https://company.it/.well-known/fsmp-domain.json`:
   ```json
   {
     "domain": "company.it",
     "domainPkHex": "<64-hex>",
     "mode": "org",
     "sigHex": "<128-hex-FSMP-DOM-DNS-v2>"
   }
   ```
2. Publish DNS TXT at `_fsmp.company.it`:
   ```text
   v=fsmp1; domain=company.it; mode=org; pk=<64-hex>; sig=<128-hex-FSMP-DOM-DNS-v2>
   ```
3. Submit `POST /api/v1/cds/domain-verify-dns` (via `fsmp-org` or `/org-admin`) so peers validate both records (with public-IP SSRF checks) and mark `anchorTier: "dns-verified"`.

---

## 4. Step 3 — Issue Bounded Collaborator & Role Mailboxes (`fsmp-org issue`)

All `v0.9.0` delegations encode `maxEpoch` and expiration (`expiresAtMs`):

- **Non-custodial Collaborator Invite (`invite2:`):** Generate a `.fsmp-invite` voucher (`fsmp-org-invite-v2`) via `/org-admin` so employees generate their own 32-byte mailbox seed locally and redeem single-use `invite2:` credentials without ever revealing their private keys to admins.
- **Managed Role Mailbox (`cert2:` via `fsmp-org issue`):**
  ```bash
  fsmp-org issue \
    --vault ./acme.fsmp-org \
    --handle info \
    --ttl-days 365 \
    --max-epoch 10 \
    --out ./info.json
  ```

Configure `fsmpd` with the resulting `address` (e.g., `info@acme-dc73.fsmp`), seed, and `fsmpOrgCert`:

```yaml
environment:
  FSMP_ADDRESS: "info@acme-dc73.fsmp"
  FSMP_SEED_HEX: "<seedHex>"
  FSMP_ORG_CERT: "<fsmpOrgCert>"
  FSMP_RELAY_URL: "https://relay1.example.org"
  FSMP_CLAIM_EPOCH: "1"
```

---

## 5. Step 4 — Revocation (`FSMP-ORG-REVOKE-v1`)

To revoke an offboarded collaborator or compromised role key immediately:

```bash
fsmp-org revoke \
  --vault ./acme.fsmp-org \
  --handle info \
  --min-valid-epoch 2
```

This posts a `DomainMailboxRevocation` (`FSMP-ORG-REVOKE-v1`) to `POST /api/v1/cds/org-revoke` (note: custodianship applies **strictly** to `mode = "org"` domains; relays reject revocations on `mode = "open"` domains with `403 Forbidden`).

---

## 6. Connecting Thunderbird / K-9 Mail on Loopback

Connect **Mozilla Thunderbird** or **Thunderbird for Android / K-9 Mail** to `127.0.0.1:1143` (IMAP4rev1) and `127.0.0.1:1025` (ESMTP) using the exact native `.fsmp` address (`info@acme-dc73.fsmp`) and the account's CSPRNG `localPassword`. Multi-account `fsmpd` isolates each inbox/Sent/Requests store cleanly while multiplexing one IMAP/SMTP bridge.
