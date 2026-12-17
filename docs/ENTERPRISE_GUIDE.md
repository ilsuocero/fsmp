# FSMP Enterprise Organization & Server Guide (`v0.7.0`)

> How to deploy one or more Zero-Knowledge relays, anchor your organization's sovereign root key (`K_org_root`), optionally bind your DNS domain, issue bounded employee mailboxes (`cert2:` / `invite2:`), and revoke compromised credentials without ever exposing plaintext email to servers.
>
> See also **[MAILBOX_WORKFLOWS.md](MAILBOX_WORKFLOWS.md)** for visual workflows and unified `3-of-5` Shamir `.fsmp-share` recovery.

---

## 1. How FSMP Enterprise Infrastructure Works

Unlike legacy Exchange, Postfix, or Dovecot servers, an FSMP enterprise relay **never holds plaintext emails, IMAP folders, or employee decryption keys**:

1. **Blind ZK-Relay (`server-node` on Node.js 22+ SQLite WAL):**
   - Parks `4096`-byte `FSMP02` encrypted frames (`priority` & `pow` queues) only when direct P2P and zero-disk live cut-through are unavailable, deleting parked frames immediately upon recipient ACK (`/api/v1/relay/ack`).
   - Can operate simultaneously as a public community relay and an enterprise domain host (`POST /api/v1/peers/announce`).
   - **High Availability & Sovereign Resurrection:** Because authority flows from `K_org_root` (offline / `3-of-5` `.fsmp-share` kit) rather than server-bound secrets, an administrator can spin up secondary relays (`fsmp2.example.com`) for redundancy or recover the entire organization on new hardware using their offline keys.
2. **Cryptographic Root Authority (`K_org_root` + Bounded Delegations):**
   - Anchored via `OrgRootClaim` (`POST /api/v1/ledger/org-claim`, `FSMP-ORG-ROOT-v1`) in the RFC 6962 Key Transparency Log (`kt_log`).
   - Relays reject (`403 Forbidden`) any `o:<handle>@<org>` registration lacking a valid, unexpired, unrevoked delegation (`cert2:` or `invite2:` signed by `K_org_root`).

---

## 2. Step 1 — Deploy or Scale Your Enterprise ZK-Relay

`server-node` requires **Node.js `>= 22.5.0`** (for built-in `node:sqlite` WAL storage). Follow [server-node/deploy/DEPLOY_VPS.md](../server-node/deploy/DEPLOY_VPS.md) to deploy behind **Nginx or Apache 2.4 (`2.4.41+`) + Let's Encrypt TLS** while satisfying all **6 mandatory (`MUST`) reverse-proxy and federation invariants** (strict matching `443` SSL cert, preserved Certbot `443` blocks on config updates, loopback `X-Real-IP` anti-spoofing overwrite with `FSMP_TRUST_PROXY=1`, `/ws` WebSocket upgrade + `>= 90s` proxy timeout, zero-logging `access_log off` / `CustomLog /dev/null`, and disabled body rewriters with `1–2 MiB` body caps).

| Environment Variable | Default | Recommended Production / Enterprise | Purpose |
| :--- | :--- | :--- | :--- |
| `FSMP_SELF_URL` | *(empty)* | **`https://fsmp.<domain>`** | Canonical HTTPS base URL advertised to federation peers |
| `FSMP_PEERS` | *(empty)* | **`https://<peer1>,https://<peer2>`** | Comma-separated trusted peer relay URLs for bidirectional gossip |
| `FSMP_MAX_BLOBS` | `8192` (`2 GiB`) | **`65536`** (`16 GiB`) | Uniform `256 KiB` attachment chunk quota (with per-uploader caps) |
| `FSMP_MAX_FRAMES_PER_MAILBOX` | `2000` | **`10000`** | Max `priority` encrypted `4096 B` frames per mailbox |
| `FSMP_MAX_TOTAL_FRAMES` | *(unlimited/config)* | **`50000`** | Global frame cap (`pow`-lane eviction protects `priority` mail first) |
| `FSMP_MAX_POW_FRAMES_PER_MAILBOX` | `256` | `256`–`512` | Isolated `pow` lane cap protecting against cold-contact flooding |
| `FSMP_BLOB_TTL_DAYS` | `14` | `14`–`30` | Maximum encrypted chunk TTL (clamped to `30` days) |
| `FSMP_POW_BITS` / `FSMP_STAMP_BITS` | `14` / `12` | **`14` / `14`** *(internet-facing)* | Claim ledger & anti-spam PoW difficulty (`OrgRootClaim` uses `FSMP_POW_BITS + 2`) |
| `FSMP_RATE_LIMIT_10S` / `FSMP_WRITE_RATE_LIMIT_10S` | `240` / `80` | **`200` / `50`** | Per-IP 10-second read and write sliding-window rate limits |
| `FSMP_MAX_STREAMS_PER_IP` | `24` | **`24`** | Concurrent WebSocket (`/ws`) + long-poll waiter cap per IP key |

---

## 3. Step 2 — Found Your Organization (`fsmp-org init` or `/org`)

Run `fsmp-org` on a trusted admin machine (keeping vault files `chmod 0600` strictly outside any Git repository), or use the browser-local `https://<relay>/org` portal:

```bash
mkdir -p ~/.config/fsmp-orgs/acme && chmod 700 ~/.config/fsmp-orgs/acme

docker run --rm --user "$(id -u):$(id -g)" \
  -v ~/.config/fsmp-orgs/acme:/orgs \
  newemail-bob-acme:latest \
  fsmp-org init \
    --org acme \
    --relay https://fsmp.acme.example \
    --vault /orgs/org-root-vault.json \
    --policy model-a
```

Verify the organization and its Key Transparency inclusion proof anytime:

```bash
curl -s https://fsmp.acme.example/api/v1/ledger/org/acme
curl -s https://fsmp.acme.example/api/v1/kt/sth
```

---

## 4. Step 3 — Optional Dual-Tier Domain Anchoring (`dns-verified`)

Organizations can optionally bind a DNS domain (e.g., `acme.com` for `#acme`) to upgrade `anchorTier` from `"sovereign-pow"` to `"dns-verified"`:

1. Host a JSON document at `https://<domain>/.well-known/fsmp-org.json` containing `{ "org": "acme", "orgRootPkHex": "<64-hex>" }`.
2. Publish a DNS TXT record at `_fsmp-org.<domain>` containing `v=fsmp1; org=acme; pk=<orgRootPkHex>`.
3. Trigger verification signed by `K_org_root` (`FSMP-ORG-DNS-v1`) via `POST /api/v1/ledger/org-verify-dns` (or the `/org` portal).

---

## 5. Step 4 — Issue Bounded Employee & Role Mailboxes (`fsmp-org issue`)

All new issuances default to bounded `cert2:` / `invite2:` delegations carrying explicit expiration (`--ttl-days`, default `365` days) and maximum epoch (`--max-epoch`) limits:

### Mode A: Strict Zero-Knowledge Onboarding (`--mailbox-pubkey-hex` or `.fsmp-invite`)
The employee generates their own 256-bit seed locally and shares only `ed25519PkHex` (or redeems a bounded `.fsmp-invite` from `/org`):

```bash
fsmp-org issue \
  --vault ~/.config/fsmp-orgs/acme/org-root-vault.json \
  --handle alice \
  --mailbox-pubkey-hex <EMPLOYEE_64_HEX_PUBKEY> \
  --ttl-days 365 \
  --max-epoch 10
```

### Mode B: Managed Role Provisioning (e.g., `o:info@acme`, `o:support@acme`)
Omit `--mailbox-pubkey-hex` to generate a dedicated seed + bounded `cert2:` string saved with `0600` permissions:

```bash
fsmp-org issue \
  --vault ~/.config/fsmp-orgs/acme/org-root-vault.json \
  --handle info \
  --ttl-days 365 \
  --max-epoch 10 \
  --out /orgs/info.json
```

Start a dedicated or multi-account `fsmpd` instance (recommended: encrypted `.fsmpid` import with `FSMP_CERT_FILE` + `FSMP_CERT_PASSPHRASE` and a strong `FSMP_LOCAL_PASSWORD`):

```yaml
environment:
  FSMP_ADDRESS: "o:info@acme"
  FSMP_SELF_SYNC_SEED_HEX: "<mailboxSeedHex from info.json>"
  FSMP_ORG_CERT: "<fsmpOrgCert from info.json>"
  FSMP_RELAY_URL: "https://fsmp.acme.example"
  FSMP_ORG_POLICY: "model-a" # or declared "model-b:<threshold>-of-3:<escrow_pk_hex>"
  FSMP_CLAIM_EPOCH: "1"
```

---

## 6. Revocation & Key Rotation (`fsmp-org revoke`)

To offboard an employee or cut off a leaked mailbox credential immediately:

```bash
fsmp-org revoke \
  --vault ~/.config/fsmp-orgs/acme/org-root-vault.json \
  --handle alice \
  --min-valid-epoch 2 \
  --reason "offboarded"
```

This signs an `OrgMailboxRevocation` (`FSMP-ORG-REVOKE-v1`) submitted to `POST /api/v1/ledger/org-revoke` (also available in `/org`), immediately evicting older claims on the relay ledger, recording the revocation in `kt_log`, and blocking prior `cert2:` / `invite2:` tokens below `minValidEpoch`.

---

## 7. Connecting Traditional Clients (Gmail, Mozilla Thunderbird, K-9 Mail, Outlook)

A single `fsmpd` daemon can host personal (`p:`) and multiple organizational (`o:`) mailboxes concurrently via `accounts.json` / `POST /api/accounts`. Connect **Mozilla Thunderbird**, **Gmail** mobile IMAP, **K-9 Mail**, or **Outlook** to `127.0.0.1:1143` (IMAP) and `127.0.0.1:1025` (SMTP) using each account's bridge address and unique CSPRNG `localPassword` (`PLAIN` auth on both IMAP and SMTP). Whenever logging in or sending to peers from traditional clients, specify `.fsmp` bridge addresses rather than native `p:`/`o:` prefixes (`bob@p.fsmp` for `p:bob`, `info@acme.o.fsmp` for `o:info@acme`).
