# Free Sovereign Mail Protocol (`FSMP`)

> **Experimental Alpha (`v0.11.0`) — Not Independently Audited**
> The FSMP protocol specifications and this Rust reference implementation have **not** yet undergone an independent cryptographic security audit. Do not use FSMP for high-risk, legal, medical, or life-safety communications.

[![Specs: CC0-1.0](https://img.shields.io/badge/specs-CC0%201.0-blue.svg)](LICENSE-SPEC-CC0)
[![Code: MIT/Apache-2.0](https://img.shields.io/badge/code-MIT%20%2F%20Apache--2.0-green.svg)](LICENSE-MIT)

---

## 1. What Is FSMP `v0.11.0`?

FSMP is an open, post-quantum hybrid encrypted mail protocol and **pure-Rust** reference implementation (`v1/`) designed as a sovereign alternative to plaintext `SMTP / IMAP / DNS-MX`. It uses the **RFC 9476 Special-Use suffix `.fsmp.alt`** so encrypted FSMP mail never collides with legacy SMTP email.

### Three Address Types (Strict Fail-Closed Grammar)
- **Public Community Node (`open_provider`):** `alice@example.org.fsmp.alt` — user-sovereign accounts registered directly from `FSMP Mail` with a user-signed proof. The server operator runs the infrastructure and monitors **zero-PII Ops telemetry** (`RAM`, `disk`, `DB`, `PoW`, sanitized logs) — **never** the people: invites, revocations, attestations, and user listings return **`403 Forbidden`**, and no plaintext email address is stored in the directory DB.
- **Verified Organization (`org_only`):** `john.doe@acme.com.fsmp.alt` — invite-only domains managed via the isolated **`FSMP Domain Admin`** app with offline `K_domain` vault, single-use QR invites, `<= 72h` auto-renewing membership attestations, revocation, and server-verified **RFC 6238 TOTP 2FA**.
- **Self-Certifying (Zero Domain):** `alice@example.<key_id>.key.fsmp.alt` — zero DNS required; exchanged directly via signed QR `ContactCard`.

### Strict Split-Plane Architecture (4 Rust Daemons)
| Daemon | Default Loopback Port | Role | Sees Plaintext / Email? |
| :--- | :--- | :--- | :--- |
| `fsmp-directory` | `127.0.0.1:8101` | Key Directory + RFC 6962 Key Transparency (KT) log | No email bodies. On `open_provider`, stores **zero** plaintext addresses |
| `fsmp-witness` | `127.0.0.1:8102` | Independent KT cosigner detecting split-view equivocation | No |
| `fsmp-dropbox` | `127.0.0.1:8103` | Blind `4096 B` `FSM1` frame & `256 KiB` PADMÉ blob queue (delete-on-ACK, 14-day TTL) | No — opaque `mailbox_id` only |
| `fsmp-ohttp` | `127.0.0.1:8104` | Single-hop Oblivious HTTP (X-Wing) relay stripping client IPs | No — never logs IPs or target URLs |

---

## 2. Privacy in Plain Language

| Observer | Cannot See | Remains Visible |
| :--- | :--- | :--- |
| **Key Directory (`fsmp-directory`)** | Mail bodies, subjects, attachments, traffic timing, client IPs (behind zero-log proxy), mailbox queues | KT Merkle tree leaves (`subject_hash` on `open_provider`; addresses only on `org_only` for admin revocation) |
| **Blind Dropbox (`fsmp-dropbox`)** | Content, subject, sender, attachment names/real sizes (`4096 B` frames + PADMÉ chunks) | Opaque 32-byte `mailbox_id`, queue counts, uniform 14-day expiry |
| **OHTTP Relay (`fsmp-ohttp`)** | Request payload, target mailbox content, email addresses | Client IP transiently during TLS (stripped before forwarding upstream; HMAC rate-limiting only, zero disk logs) |
| **Global Passive Adversary (GPA)** | Plaintext content & PQ keys (`X-Wing` = `X25519 + ML-KEM-768`) | Traffic timing/volume correlation across links until multi-hop Sphinx mixnet ships |

---

## 3. Applications & SDK

- **`FSMP Mail` (Desktop & Android):** Multi-account mail client with encrypted async Outbox, Reply/Forward, 25 MiB PADMÉ attachments, bidirectional Desktop↔Phone QR pairing, password & 3-of-5 Shamir recovery, and a **multi-account loopback bridge** (`127.0.0.1:1143` IMAP4rev1 with `IDLE`/`MOVE`/`APPEND`/`BODY.PEEK` + `127.0.0.1:1025` SMTP with `AUTH PLAIN`/`LOGIN`, MIME attachments, and fail-closed `550`).
- **`FSMP Domain Admin` (Desktop, strictly isolated from `FSMP Mail`):** Separate `org.fsmp.admin` data vault, offline `K_domain` setup wizard (generates DNS records, Witness key, TOTP 2FA QR, and ready-to-edit `.env` files), 2-tab console (**Managed Domains** + **Setup & Connect**), zero-PII Ops telemetry/logs/GC/live anti-spam tuning for **both** `open_provider` and `org_only`, plus user/QR invite management exclusively on `org_only`.
- **Developer SDK ([docs/SDK_AND_INTEGRATION.md](docs/SDK_AND_INTEGRATION.md)):** Pure-Rust [`fsmp-client`](v1/crates/fsmp-client/src/lib.rs) crate and linkable C-ABI / UniFFI library [`fsmp-ffi`](v1/crates/fsmp-ffi/src/lib.rs) (`libfsmp.so`, `libfsmp.a`, `fsmp.h`, `fsmp.udl`).

---

## 4. Quick Start

Full step-by-step instructions live in **[docs/INSTALL.md](docs/INSTALL.md)**, and prebuilt binaries are published on **[GitHub Releases (`v0.11.0`)](https://github.com/ilsuocero/fsmp/releases/latest)**.

### Users (Desktop Linux & Android)
```bash
# Ubuntu / Debian (.deb from GitHub Releases)
curl -fsSLO https://github.com/ilsuocero/fsmp/releases/download/v0.11.0/fsmp-mail_0.11.0_amd64.deb
curl -fsSLO https://github.com/ilsuocero/fsmp/releases/download/v0.11.0/fsmp-admin_0.11.0_amd64.deb
sudo apt install -y ./fsmp-mail_0.11.0_amd64.deb ./fsmp-admin_0.11.0_amd64.deb

# Any Linux distro (self-compiling, zero root needed)
git clone https://github.com/ilsuocero/fsmp.git && cd fsmp
bash scripts/install-linux.sh --all

# Android (download on phone from GitHub Releases or sideload via adb)
curl -fsSLO https://github.com/ilsuocero/fsmp/releases/download/v0.11.0/FSMP-Mail-v0.11.0.apk
adb install -r ./FSMP-Mail-v0.11.0.apk
```

### Server Operators (Linux VPS — Public `open_provider` Node or Organization `org_only` Server)
**Requirements:** A **Linux** server or VPS (Ubuntu, Debian, Fedora, Arch, etc. — prebuilt static `x86_64` binaries run on any Linux distro with zero compiler; `arm64` / other Linux via self-compile or Docker Compose), a public IP, a domain you control, and **Nginx** or **Apache 2.4** + Certbot.

```bash
# On the Linux VPS: download prebuilt static x86_64 server binaries (no compiler needed)
mkdir -p ~/fsmp-v1/bin
curl -fsSL https://github.com/ilsuocero/fsmp/releases/download/v0.11.0/fsmp-server-v0.11.0-linux-x86_64.tar.gz \
  | tar -xz -C ~/fsmp-v1/bin
chmod 0755 ~/fsmp-v1/bin/{fsmp-directory,fsmp-witness,fsmp-dropbox,fsmp-ohttp}

# Or self-compile on any Linux VPS (x86_64 or arm64; zero root needed)
git clone https://github.com/ilsuocero/fsmp.git ~/fsmp-src && cd ~/fsmp-src
bash scripts/install-linux.sh --server --prefix ~/fsmp-v1
```

1. On your workstation, launch **FSMP Domain Admin** (`fsmp-admin ui --open-browser`) and open **New Domain Setup Wizard (Offline)**.
2. Choose **`open_provider`** (blind public node) or **`org_only`** (invite-only company/org), generate your offline vault, Witness key, TOTP QR, DNS records, and `.env` files.
3. Follow **[docs/INSTALL.md](docs/INSTALL.md)** Part 2 to publish DNS (`A` + `_fsmp.<fqdn>` `TXT`), upload your vault and `.env` files, enable the 4 `systemd` units, configure **Nginx** ([v1/docker/nginx-zero-log.conf](v1/docker/nginx-zero-log.conf)) or **Apache 2.4** ([v1/docker/apache-zero-log.conf](v1/docker/apache-zero-log.conf)) with Certbot TLS, and connect the node inside **FSMP Domain Admin**.

---

## 5. Build & Verification (`v1/scripts/check-rules.sh`)

Every change in `v1/` must pass all 5 automated gates:
1. `<= 500` lines per file under `v1/` (and UI files)
2. Zero `.unwrap()` / `.expect()` in production Rust code
3. `cargo fmt --all -- --check`
4. `cargo clippy --workspace --all-targets -- -D warnings`
5. `cargo test --workspace` (crypto, KT, `inv_01`–`inv_23`, Thunderbird MIME/IDLE, Ops zero-PII, SDK + C-ABI FFI E2E)

```bash
./v1/scripts/check-rules.sh
```

---

## 6. Documentation Map

- [docs/INSTALL.md](docs/INSTALL.md) — Complete client & VPS server installation guide (Public + Org, Nginx + Apache 2.4 + Docker)
- [docs/ENTERPRISE_GUIDE.md](docs/ENTERPRISE_GUIDE.md) — DMZ/Intranet topology, offline `K_domain` + 3-of-5 Feldman VSS, TOTP 2FA, Model B archive gateway
- [docs/MAILBOX_WORKFLOWS.md](docs/MAILBOX_WORKFLOWS.md) — Account types, Outbox, 25 MiB attachments, QR pairing, backups, Thunderbird bridge
- [docs/SDK_AND_INTEGRATION.md](docs/SDK_AND_INTEGRATION.md) — Rust `fsmp-client`, C-ABI `libfsmp.so` / `fsmp.h`, UniFFI, Python `ctypes`, Thunderbird bridge
- [docs/LIVE_DNS_TEST_GUIDE.md](docs/LIVE_DNS_TEST_GUIDE.md) — Live DNS & cross-domain federation verification runbook
- [docs/SECURITY_AND_THREAT_MODEL.md](docs/SECURITY_AND_THREAT_MODEL.md) — Threat model, trust levels, honest residual limits
- [docs/SECURITY_INVARIANTS.md](docs/SECURITY_INVARIANTS.md) — Mapping of invariants `inv_01`–`inv_23` and E2E tests
- [docs/FAQ.md](docs/FAQ.md) — Protocol & architecture FAQ
