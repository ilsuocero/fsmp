# FSMP Enterprise & Domain Administration Guide (`v0.9.0`)

> Deploying an organizational `server-node` CDS-Relay in a DMZ, configuring Intranet `fsmpd` bridges with **zero inbound firewall ports**, founding a DNS-verified `<fqdn>.fsmp` (`mode = "org"`) domain (`acme.example.fsmp` / `company.it.fsmp`), issuing bounded `cert2:` / `invite2:` delegations, auditing Model B escrow, and revoking credentials cleanly.

---

## 1. Domain Authority & Split-Plane Guarantees (`ADR-0002`)

Unlike legacy mail servers (`Postfix`, `Dovecot`, `Exchange`), FSMP CDS/relay servers **never hold plaintext email, IMAP folders, or employee private keys**:

1. **Strict Organizational Domain Class (`<fqdn>.fsmp`, `mode = "org"` ONLY):**
   - Verified organizations **must** use an official DNS domain (`2+` labels before `.fsmp`, e.g., `acme.example.fsmp`, `casadelcuscinetto.it.fsmp`). Sovereign `<base>-<tag4>.fsmp` domains are reserved exclusively for open public community nodes (`mode = "open"`).
   - Ownership is proven via a **mandatory DNS `TXT` record** at `_fsmp.<fqdn>` signed with `FSMP-DOM-DNS-v2`. HTTPS `https://<fqdn>/.well-known/fsmp-domain.json` is an **optional secondary reinforcement** (so small businesses without a public web server on `<fqdn>` can still verify via DNS alone).
   - An organizational server acts as founding CDS **exclusively** for its own verified `<fqdn>.fsmp` domain (never opens a public `open` domain), while still participating as a blind `mailbox_tag` transport relay and passive mirror.
2. **Governance Modes:**
   - **Model A (`model-a`, default):** Only employee/role keys can decrypt inbox mail.
   - **Model B (`model-b:<threshold>-of-<total>:<x25519_pk>:<mlkem768_pk>`):** Explicit statutory archival/escrow policy declared in `DomainRootClaim.defaultPolicyTag`. Senders attach an extra `1192 B` escrow wrap and set `complianceAudited = true` visibly in headers and UI.

---

## 1.5 Enterprise Network Positioning, DMZ & Intranet Firewall Architecture

Because `server-node` holds **zero plaintext and zero private mailbox keys**, it is designed to sit on the **public Internet / DMZ**, while corporate `fsmpd` bridges and the offline `.fsmp-org` admin vault remain strictly inside the **private Intranet** with **zero inbound ports** opened into the LAN:

```mermaid
flowchart LR
    EXT["External Internet<br/>(Public Relays & External Clients)"]
    PFW["Perimeter Firewall<br/>Inbound: tcp/443 ONLY"]
    subgraph DMZ["DMZ (Public Server)"]
      PROXY["TLS Reverse Proxy<br/>(Nginx / Apache :443 HTTPS+WSS)"]
      RELAY["server-node<br/>127.0.0.1:7700<br/>ZERO plaintext, ZERO K_domain"]
    end
    IFW["Internal Firewall<br/>Inbound to LAN: NONE (DENY ALL)<br/>Outbound LAN→DMZ: tcp/443"]
    subgraph LAN["Corporate Intranet (Private LAN)"]
      CLI["Workstations running fsmpd<br/>Loopback 127.0.0.1:1143 (IMAP)<br/>& 127.0.0.1:1025 (SMTP)<br/>Thunderbird / Outlook Bridge"]
      ADMIN["Admin Workstation / Vault<br/>Holds .fsmp-org + 3-of-5 USB shares<br/>(/org runs 100% in browser RAM)"]
    end

    EXT <-->|"tcp/443 HTTPS + WSS"| PFW
    PFW <-->|"tcp/443"| PROXY
    PROXY <-->|"127.0.0.1:7700"| RELAY
    RELAY -.->|"No inbound connection into LAN!"| IFW
    CLI -->|"Outbound tcp/443 WSS / Live Cut-Through"| IFW
    IFW -->|"Outbound tcp/443"| PROXY
    ADMIN -->|"Outbound tcp/443 (signed claims only)"| IFW
```

### Firewall & Port Matrix

| Zone / Path | Direction | Protocol / Port | Purpose | Security Requirement |
| :--- | :--- | :--- | :--- | :--- |
| Internet → DMZ | Inbound | `tcp/443` (HTTPS/WSS) | Gossip, CDS directory lookups, encrypted `FSMP02` delivery, `/api/v1/relay/live/:tag` | Strict TLS cert; overwrite `X-Forwarded-For`/`X-Real-IP`; disable HTTP access logs |
| Internet → DMZ | Inbound | `tcp/80` (optional) | ACME / Certbot HTTP-01 redirect to `443` | Redirect only; no app traffic |
| DMZ (`server-node`) | Internal | `127.0.0.1:7700` | Node.js loopback backend | **Never** expose `7700` publicly |
| DMZ → Corporate Intranet | Inbound to LAN | **NONE (`DENY ALL`)** | Not needed — Intranet bridges initiate outbound sessions | Zero inbound firewall holes in the corporate LAN |
| Intranet (`fsmpd`) → DMZ / Internet | Outbound | `tcp/443` (HTTPS/WSS) | Outbound mail, key resolution, KT checks, and **Zero-Disk Live Cut-Through** | When Direct P2P (`:7790`) is blocked by NAT/firewall, `fsmpd` falls back transparently to outbound WSS/HTTPS (`:443`) |
| Workstation Local Apps → `fsmpd` | Loopback | `127.0.0.1:1143` (IMAP), `127.0.0.1:1025` (SMTP), `127.0.0.1:7780` (UI) | Thunderbird / K-9 Mail / local Web UI | Loopback-only (`127.0.0.1`) with Bearer/Host/Origin guards |

> **Custody Rule:** After completing the First-Install Setup Wizard, move/keep your `.fsmp-org` encrypted vault and `3-of-5` `.fsmp-share` USB drives strictly offline or inside the Intranet. The `/org` portal executes all `K_domain` signing strictly client-side inside the administrator's browser RAM.

---

## 2. Step 1 — Deploy Redundant Relay / CDS Nodes

Follow [server-node/deploy/DEPLOY_VPS.md](../server-node/deploy/DEPLOY_VPS.md) for Node.js `>= 22.5.0` behind Nginx or Apache 2.4 (`127.0.0.1:7700` -> `443` TLS/WSS).

| Env Variable | Default | Production Note |
| :--- | :--- | :--- |
| `FSMP_SELF_URL` | *(empty)* | Public canonical HTTPS URL (`https://relay1.example.org`) |
| `FSMP_PEERS` | *(empty)* | Comma-separated peer relay URLs (`https://relay2.example.org`) |
| `FSMP_CDS_BASE` | *(empty)* | Optional: pre-configures 1 sovereign `open` domain (`mode=open`, `<base>-<tag4>.fsmp`) |
| `FSMP_ORG_DOMAIN` | *(empty)* | Optional: pre-configures this relay as dedicated `mode=org` CDS for `<fqdn>.fsmp` |
| `FSMP_REQUIRE_SETUP` | `1` (prod) | Forces First-Install Wizard (`/setup` or `npm run setup`) with single-use `setup_token` until completed |
| `FSMP_CDS_SEED_HEX` | *(empty)* | 64-hex seed deriving `K_domain` via `FSMP-DOMAIN-ROOT-SK-v2` (required with `FSMP_CDS_BASE`) |
| `FSMP_REQUIRE_DOMAIN_COMMIT` | `1` (prod) / `0` (if disabled) | Enforces front-running protection via `/api/v1/cds/domain-commit` |
| `FSMP_ALLOW_PRIVATE_PEERS` | `0` | **Must stay `0` in production** (SSRF guard against RFC1918/loopback) |
| `FSMP_POW_BITS` / `FSMP_STAMP_BITS` | `14` / `12` | Claim & cold-contact micro-PoW difficulty; `DomainRootClaim` uses `FSMP_DOMAIN_POW_BITS` (`16` default) |

---

## 3. Step 2 — Found Your Verified DNS Org Domain (`/setup`, `fsmp-org init`, or `/org`)

On a fresh production server, visit `https://relay1.example.org/setup` (with the single-use `setup_token` from startup logs) and select **YES — Organizational CDS-Relay**, **or** run the CLI wizard (`npm --prefix server-node run setup -- --data-dir ./data --mode org --fqdn company.it --out-dir ./org-kit`), **or** run `fsmp-org init`:

```bash
fsmp-org init \
  --org acme.example \
  --relay https://relay1.example.org \
  --vault ./acme.example.fsmp-org \
  --policy model-a
```

Check domain status, `kt/sth`, and any logged conflicts anytime:

```bash
curl -fsS https://relay1.example.org/api/v1/cds/domain/acme.example
curl -fsS https://relay1.example.org/api/v1/cds/domain/acme.example/kt/sth
curl -fsS https://relay1.example.org/api/v1/cds/conflicts
```

### DNS Proof of Ownership (`company.it.fsmp`)

1. **Mandatory:** Publish the printed DNS `TXT` record at `_fsmp.company.it`:
   ```text
   v=fsmp1; domain=company.it; mode=org; pk=<64-hex>; sig=<128-hex-FSMP-DOM-DNS-v2>
   ```
2. **Optional secondary reinforcement:** Publish JSON at `https://company.it/.well-known/fsmp-domain.json`:
   ```json
   {
     "domain": "company.it",
     "domainPkHex": "<64-hex>",
     "mode": "org",
     "sigHex": "<128-hex-FSMP-DOM-DNS-v2>"
   }
   ```
3. Run `fsmp-org verify-dns --vault ./company.it.fsmp-org` (or click **Verify DNS** in `/setup` / `/org`) to mark `anchorTier: "dns-verified"` (`method: "dns-txt"` or `"dns-txt+well-known"`).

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

Configure `fsmpd` with the resulting `address` (e.g., `info@acme.example.fsmp`), seed, and `fsmpOrgCert`:

```yaml
environment:
  FSMP_ADDRESS: "info@acme.example.fsmp"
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

Connect **Mozilla Thunderbird** or **Thunderbird for Android / K-9 Mail** to `127.0.0.1:1143` (IMAP4rev1) and `127.0.0.1:1025` (ESMTP) using the exact native `.fsmp` address (`info@acme.example.fsmp`) and the account's CSPRNG `localPassword`. Multi-account `fsmpd` isolates each inbox/Sent/Requests store cleanly while multiplexing one IMAP/SMTP bridge. Every incoming message carries `X-FSMP-Sender-Class` (`org-dns-verified; domain=<fqdn>` vs `personal-open; domain=<base>-<tag4>`).
