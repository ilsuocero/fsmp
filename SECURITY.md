# Security Policy (`FSMP`)

> **⚠️ Experimental Alpha Notice:** FSMP (`v0.9.0`) is under active pre-audit development and has **not** yet undergone an independent cryptographic security audit. Please help us find flaws early—we welcome skeptical review of protocol specifications, Rust crates, Node.js relay code, and client bridges.

## Supported Versions

| Version | Status | Security Fixes |
| :--- | :--- | :--- |
| `0.9.x` | Experimental Alpha (`main`) | Yes (critical & high priority) |
| `<= 0.8.x` | Pre-reset Legacy (`p:` / `o:`) | No (superseded by `v0.9.0` `.fsmp` domains) |

## Reporting a Vulnerability (Private Disclosure)

**Please do NOT open a public GitHub Issue for security vulnerabilities, key-extraction bugs, KT bypasses, or remote DoS vectors.**

1. **Preferred Channel — GitHub Security Advisories:**  
   Submit a private report at [`https://github.com/ilsuocero/fsmp/security/advisories/new`](https://github.com/ilsuocero/fsmp/security/advisories/new). *(Maintainer action before launch: ensure Private Vulnerability Reporting is toggled ON in Repository Settings -> Code security & analysis.)*
2. **Encrypted Email Fallback:**  
   Maintainer security contact: `security@<project-domain>` (replace with active maintainer security contact & OpenPGP fingerprint prior to public launch).

Please include:
- Affected component (`crates/fsmp-*`, `bins/fsmpd`, `server-node`, `android-app`, `desktop-tauri`, or RFC specification);
- Reproduction steps, failing test vector, or proof-of-concept script;
- Estimated impact against [docs/SECURITY_INVARIANTS.md](docs/SECURITY_INVARIANTS.md) and [docs/SECURITY_AND_THREAT_MODEL.md](docs/SECURITY_AND_THREAT_MODEL.md).

## Response Targets

- **Acknowledgment:** within **72 hours** of report receipt.
- **Initial triage & severity assessment:** within **7 days**.
- **Patch & coordinated disclosure:** we aim for a fix + regression test + cross-language vector update within **30 days** for confirmed vulnerabilities (crediting reporters unless anonymity is requested).

## In Scope vs. Out of Scope

- **In Scope:** Cryptographic flaws in IETF X-Wing combination, `FSMP02` AEAD/AAD binding, `DeniableConfidential` 2-DH authentication, `SignedNonRepudiable` canonical digests, per-domain KT verification & consistency checks, `Argon2id`/Shamir recovery, relay authentication (`FSMP-RELAY-AUTH-v2`), SSRF, loopback CSRF/DNS-rebinding, IMAP/SMTP injection, and Android/WebView boundary escapes.
- **Out of Scope (Known Pre-Audit Design Limits):** Global Passive Adversary timing correlation (mixnet is M4 roadmap), GPU PoW cost asymmetry (documented in [docs/SECURITY_AND_THREAT_MODEL.md](docs/SECURITY_AND_THREAT_MODEL.md)), and post-quantum authentication until `ML-DSA` ships (M3).

## Safe Harbor

Good-faith security research tested only against your own local containers/relays (`127.0.0.1` Docker lab or self-hosted instances) and reported privately without accessing third-party user data or disrupting public relays will be treated as authorized research.
