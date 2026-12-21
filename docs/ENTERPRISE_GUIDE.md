# FSMP Enterprise & Domain Administration Guide (`v0.11.0`)

Deploying and operating an **`org_only`** organization server (`acme.com.fsmp.alt`), managing offline `K_domain` custody with 3-of-5 Feldman VSS, enforcing server-verified **RFC 6238 TOTP 2FA**, issuing single-use QR invites, and optionally enabling **Model B WORM Archive Compliance**.

---

## 1. Architecture: DMZ vs. Zero-Inbound-Port Intranet

Unlike legacy mail servers (`Postfix`, `Exchange`), FSMP server daemons **never store plaintext emails, IMAP folders, or employee private keys**. All 4 Rust daemons run behind a zero-log TLS reverse proxy in your DMZ (`tcp/443` only), while employees' `FSMP Mail` / `fsmp-bridge` apps and the isolated **`FSMP Domain Admin`** console stay strictly inside your Intranet with **zero inbound ports**:

```mermaid
flowchart LR
    EXT["External Internet<br/>(Other FSMP Domains & Clients)"]
    PFW["Perimeter Firewall<br/>Inbound: tcp/443 ONLY"]
    subgraph DMZ["DMZ (Public VPS)"]
      PROXY["Zero-Log TLS Proxy<br/>(Nginx / Apache :443)"]
      DIR["fsmp-directory :8101"]
      WIT["fsmp-witness :8102"]
      DBX["fsmp-dropbox :8103"]
      OHTTP["fsmp-ohttp :8104"]
    end
    IFW["Internal Firewall<br/>Inbound to LAN: DENY ALL<br/>Outbound: tcp/443"]
    subgraph LAN["Corporate Intranet"]
      CLI["Workstations (FSMP Mail / fsmp-bridge)<br/>Loopback 127.0.0.1:1143 (IMAP) / :1025 (SMTP)"]
      ADM["Admin Console (FSMP Domain Admin)<br/>Isolated org.fsmp.admin + TOTP 2FA<br/>Offline K_domain vault & 3-of-5 VSS shares"]
    end

    EXT <-->|"tcp/443 HTTPS"| PFW
    PFW <-->|"tcp/443"| PROXY
    PROXY --> DIR
    PROXY --> WIT
    PROXY --> DBX
    PROXY --> OHTTP
    DIR <-->|"KT cosign"| WIT
    OHTTP -->|"IP stripped"| DBX
    CLI -->|"Outbound tcp/443"| IFW
    ADM -->|"Outbound tcp/443 + Bearer + X-FSMP-TOTP"| IFW
    IFW --> PROXY
```

---

## 2. Offline `K_domain` Custody & 3-of-5 Feldman VSS

1. Initialize the domain vault **offline** in `FSMP Domain Admin` (**Setup & Connect → 1. New Domain Setup Wizard**) or via CLI:
   ```bash
   fsmp-admin init-domain \
     --vault ./acme.com.fsmp-vault \
     --fqdn acme.com \
     --dir-url https://dir.acme.com \
     --policy org_only \
     --compliance model_a \
     --witness <WITNESS_PK_HEX> \
     --quorum 1
   ```
2. Split `K_domain` into **individually encrypted** guardian shares (never writes a combined plaintext file):
   ```bash
   fsmp-admin split-vss \
     --vault ./acme.com.fsmp-vault \
     --out-dir ./acme-guardians \
     --threshold 3 \
     --guardian-pass "<pass1>" --guardian-pass "<pass2>" \
     --guardian-pass "<pass3>" --guardian-pass "<pass4>" \
     --guardian-pass "<pass5>"
   ```
3. **DNS Proof of Ownership:** Publish the `A` records (`dir`, `w`, `dbx`, `ohttp`) and `_fsmp.<fqdn>` `TXT` record as detailed in [docs/INSTALL.md](INSTALL.md#step-3--configure-dns-records).

---

## 3. Enforcing Server-Verified RFC 6238 TOTP 2FA

Every administrative endpoint on `fsmp-directory` and every `/v1/ops/*` endpoint on all 4 daemons validates:
1. `Authorization: Bearer <FSMP_ADMIN_TOKEN>` (constant-time compare)
2. When `FSMP_ADMIN_TOTP_SECRET` is configured, `X-FSMP-TOTP: <6-digit code>` with **single-use replay protection** inside the current 30-second window.

Generate or rotate a TOTP secret from **FSMP Domain Admin → Managed Domains → 2FA TOTP** or via CLI:
```bash
fsmp-admin gen-totp --fqdn acme.com --issuer "FSMP Domain Admin"
```
Paste the `FSMP_ADMIN_TOTP_SECRET=...` line into `directory.env` (and optionally `witness.env`, `dropbox.env`, `ohttp.env`), then restart the services (`sleep 2` before checking `/v1/health`).

---

## 4. Onboarding, Attestations & Revocation

1. **One-Time QR Invites:** In **FSMP Domain Admin → Managed Domains → Users, Revocation & QR Invites**, enter `john.doe@acme.com.fsmp.alt`, choose TTL (1–168h), and click **Generate One-Time Invite + QR**. Invites are single-use and expire automatically.
2. **Short-Lived Membership Attestations (`<= 72h`):** Recipients verify `org_only` senders against an unexpired `MembershipAttestation`. Active employee devices auto-renew via `/v1/attest/self-renew` signed by their `user_root` key (no admin interaction needed).
3. **Revocation:** Click **Revoke** next to a member in **FSMP Domain Admin**. Revoked members are immediately blocked from renewing attestations; existing attestations expire within `<= 72h`.

---

## 5. Model B WORM Archive Gateway (Optional Compliance)

Organizations legally required to archive inbound mail can initialize the domain with `--compliance archive_required` (Model B). Every frame deposited to `fsmp-dropbox` must then carry a valid `ArchiveProof` encrypted to `archive_pk` (fail-closed: missing or tampered proofs are rejected before storage). Authorized auditors inspect the hash-chained log via `GET /v1/archive/log` (`Bearer <FSMP_ADMIN_TOKEN>`).

---

## 6. Operational Health, Logs & Live Tuning

From **FSMP Domain Admin → Managed Domains → Node Operations, Resources & Logs**:
- Monitor uptime, process RAM (`VmRSS`), SQLite DB size, disk free %, KT tree size, witness cosigs, equivocation count (`0` = healthy), queue depth, and rate-limit counters.
- Run **Dropbox GC + Vacuum** on demand to purge expired frames/blobs and reclaim disk space.
- Tune `FSMP_MIN_POW_M_KIB`, `FSMP_MIN_POW_T_COST`, `FSMP_MIN_POW_BITS`, and per-minute rate limits **live with zero restart**.
