# FSMP Enterprise Organization & Server Guide

> How to deploy an enterprise Zero-Knowledge relay, anchor your organization's cryptographic root authority (`K_org_root`), and provision employee mailboxes (`o:<user>@<org>`) without giving any server access to plaintext email.
>
> See also **[MAILBOX_WORKFLOWS.md](MAILBOX_WORKFLOWS.md)** for the full visual workflows (browser `/org` admin portal, two-actor `.fsmp-invite` vouchers, `.fsmpid` backups, and house-fire recovery).

---

## 1. How an FSMP "Enterprise Server" Works

Unlike legacy Exchange, Postfix, or Dovecot servers, an FSMP enterprise node **never holds plaintext emails, IMAP folders, or employee decryption keys**. It splits responsibility across two planes:

1. **Public/Private Enterprise Blind ZK-Relay (`server-node`):**
   - Guarantees 24/7 availability for incoming `4096`-byte `X-Wing` frames (`X25519 + ML-KEM-768`) and `256 KiB` PADMÉ attachment blobs.
   - Federates with the public FSMP testnet (e.g. `https://fsmp.narrasite.com`) via `POST /api/v1/peers/announce`.
   - Even if compromised at the OS level, an attacker sees only random-padded `4096 B` ciphertext frames and content-addressed `BLAKE3` chunks.
2. **Cryptographic Root Authority (`K_org_root` + `FSMP-ORG-CERT-v1`):**
   - Held **offline** (and split via 3-of-5 Shamir Secret Sharing by default in `fsmp-org init`).
   - Anchored on the ledger via `OrgRootClaim` (`POST /api/v1/ledger/org-claim`, `FSMP-ORG-ROOT-v1`).
   - **Once `<org>` is claimed, all relays reject (`403 Forbidden`) any `o:<handle>@<org>` mailbox registration unless it carries a valid `Ed25519` delegation certificate signed by `K_org_root`.**

---

## 2. Step 1 — Deploy or Scale Your Enterprise ZK-Relay

Follow [server-node/deploy/DEPLOY_VPS.md](../server-node/deploy/DEPLOY_VPS.md) to run `server-node` behind Nginx + Let's Encrypt TLS (`access_log off`).

For enterprise attachment workloads (`25 MiB` real limit per message = `100` chunks of `256 KiB`), configure capacity in `server-node/deploy/ecosystem.config.cjs`:

| Environment Variable | Default | Recommended Enterprise (`16 GiB`) | Purpose |
| :--- | :--- | :--- | :--- |
| `FSMP_MAX_BLOBS` | `8192` (`2 GiB`) | **`65536`** (`16 GiB`) | Uniform `256 KiB` attachment chunk quota |
| `FSMP_MAX_FRAMES_PER_MAILBOX` | `2000` | **`10000`** | Max queued encrypted `4096 B` frames per mailbox |
| `FSMP_BLOB_TTL_DAYS` | `14` | `14`–`30` | Automatic encrypted chunk garbage collection |
| `FSMP_POW_BITS` / `FSMP_STAMP_BITS` | `14` / `12` | `14` / `12` | Claim ledger & anti-spam PoW difficulty (`OrgRootClaim` uses `FSMP_POW_BITS + 2`) |

---

## 3. Step 2 — Found Your Organization (`fsmp-org init`)

Run `fsmp-org` (built alongside `fsmpd` or inside the Docker image) on a trusted admin machine. Keep the generated JSON vault (`chmod 0600`) **strictly outside any Git repository**:

```bash
mkdir -p ~/.config/fsmp-orgs/acme && chmod 700 ~/.config/fsmp-orgs/acme

docker run --rm --user "$(id -u):$(id -g)" \
  -v ~/.config/fsmp-orgs/acme:/orgs \
  newemail-bob-acme:latest \
  fsmp-org init \
    --org acme \
    --relay https://fsmp.narrasite.com \
    --vault /orgs/org-root-vault.json \
    --policy model-a
```

This creates `/orgs/org-root-vault.json` containing `orgRootSeedHex`, its `3-of-5` Shamir shares, and submits the PoW-mined `OrgRootClaim` to `POST /api/v1/ledger/org-claim`. Verify anytime via:

```bash
curl -s https://fsmp.narrasite.com/api/v1/ledger/org/acme
```

---

## 4. Step 3 — Issue Employee & Role Mailboxes (`fsmp-org issue`)

### Mode A: Strict Zero-Knowledge Onboarding (`--mailbox-pubkey-hex`)
The employee generates their own `256`-bit seed locally on their PC/Android device and gives the admin **only their public `Ed25519` key** (`ed25519PkHex`). The organization never learns the employee's private decryption keys:

```bash
fsmp-org issue \
  --vault ~/.config/fsmp-orgs/acme/org-root-vault.json \
  --handle alice \
  --mailbox-pubkey-hex <EMPLOYEE_64_HEX_PUBKEY>
```

### Mode B: Managed Role Provisioning (e.g., `o:info@acme`, `o:support@acme`)
Omit `--mailbox-pubkey-hex` to generate a dedicated `256`-bit mailbox seed and delegation cert (`FSMP_ORG_CERT`) saved securely with `0600` permissions:

```bash
docker run --rm --user "$(id -u):$(id -g)" \
  -v ~/.config/fsmp-orgs/acme:/orgs \
  newemail-bob-acme:latest \
  fsmp-org issue \
    --vault /orgs/org-root-vault.json \
    --handle info \
    --out /orgs/info.json
```

Pass the issued credentials to a dedicated `fsmpd` container (or enter `FSMP_ORG_CERT` directly in **FSMP Bridge** on Android `v0.5.0-alpha+`):

```yaml
environment:
  FSMP_ADDRESS: "o:info@acme"
  FSMP_SELF_SYNC_SEED_HEX: "<mailboxSeedHex from info.json>"
  FSMP_ORG_CERT: "<fsmpOrgCert from info.json>"
  FSMP_RELAY_URL: "https://fsmp.narrasite.com"
  FSMP_ORG_POLICY: "model-a" # or "model-b" for 2-of-3 legal compliance escrow
  FSMP_CLAIM_EPOCH: "1"
```

---

## 5. Rotating Role Keys & Offboarding

When rotating custody of a shared organizational address (e.g. `o:support@acme`), issue a new seed and cert with `fsmp-org issue`, increment `FSMP_CLAIM_EPOCH` (`epoch > previous`), and restart that `fsmpd` instance. The relay verifies the valid `K_org_root` delegation signature (`FSMP-ORG-CERT-v1`) and updates the Merkle tree to the new keypair while cutting off the old device.

---

## 6. Connecting Thunderbird & Gmail for Android

For every provisioned organizational mailbox, connect any standard MUA to the `fsmpd` loopback ports:
- **Email / Login Address:** `<handle>@<org>.o.fsmp` (e.g., `info@acme.o.fsmp`)
- **Incoming (IMAP):** `127.0.0.1`, security `None`, password `fsmp` (or any local non-empty string)
- **Outgoing (SMTP):** `127.0.0.1`, security `None`, `PLAIN`/`LOGIN`
