# FSMP 0.11.0 — SDK, C-ABI Library & Thunderbird Integration Guide

FSMP exposes three standard integration paths for mail clients, desktop/mobile apps, and third-party contributors.

## 1. Local Loopback Bridge (Thunderbird, Apple Mail, K-9 Mail, Evolution)

Works immediately with **any unmodified email client** that speaks IMAP4rev1 and SMTP:

- **IMAP server:** `127.0.0.1:1143` (Connection security: `None`, Authentication: `Normal password` / `PLAIN`)
  - Capabilities: `IMAP4rev1`, `IDLE`, `AUTH=PLAIN`, `MOVE`, `UIDPLUS`, `NAMESPACE`, `SPECIAL-USE`, `ID`
  - Folders: `INBOX`, `Outbox`, `Sent` (`\Sent`), `Drafts` (`\Drafts`), `Archive` (`\Archive`), `Trash` (`\Trash`)
  - Supports multi-account isolation by full `.fsmp.alt` username, `BODY.PEEK[]` (never marks `\Seen`), `BODY.PEEK[HEADER.FIELDS (...)]`, MIME attachments from encrypted local cache, `APPEND`, `COPY`/`MOVE`, `UID EXPUNGE`, and live `IDLE` notifications.
- **SMTP server:** `127.0.0.1:1025` (Connection security: `None`, Authentication: `PLAIN` or `LOGIN`)
  - Strictly fail-closed: any non-`.fsmp.alt` recipient is immediately rejected with `550 5.1.1`.
  - Full RFC 5322 + MIME parser (folded headers, RFC 2047 UTF-8 encoded-words, nested `multipart/mixed` & `multipart/alternative`, `base64`, `quoted-printable`, binary attachments up to 25 MiB).
  - Submits directly into the encrypted-at-rest asynchronous `Outbox`, releasing the client immediately.

Copy each account's username and generated `local_password` from **FSMP Mail → Settings → Thunderbird / K-9 Mail Loopback Bridge**.

## 2. Native Rust SDK (`v1/crates/fsmp-client`)

For Rust projects (including future native Thunderbird/Gecko Rust components):

```toml
[dependencies]
fsmp-client = { path = "v1/crates/fsmp-client" }
```

Core entry point: `fsmp_client::FsmpClient` (zero HTTP UI, zero CLI, zero `axum` dependencies). Provides encrypted vault storage, address validation, self-certifying & `open_provider` account lifecycle, DNSSEC/KT/Witness verification, OHTTP transport, PADMÉ chunked attachments, mailbox operations, and password / 3-of-5 Shamir backups.

## 3. Linkable Shared / Static Library (`v1/crates/fsmp-ffi` → `libfsmp.so` / `libfsmp.a`)

Built artifacts in `dist/sdk/`:
- `libfsmp.so` — dynamically linkable C-ABI shared library (Linux ELF; equivalent to `libfsmp.dylib` on macOS, `fsmp.dll` on Windows)
- `libfsmp.a` — static library
- `fsmp.h` — C99/C++11 header matching every exported symbol 1:1
- `fsmp.udl` — Mozilla UniFFI interface definition for Kotlin (Android), Swift (iOS/macOS), and Python bindings

### C / C++ Example

```bash
gcc -Wall -Wextra -I dist/sdk \
  v1/crates/fsmp-ffi/examples/c_smoke_test.c \
  -L dist/sdk -lfsmp -Wl,-rpath,'$ORIGIN' \
  -o fsmp_c_smoke
LD_LIBRARY_PATH=dist/sdk ./fsmp_c_smoke
```

### Python (`ctypes`) Example

```python
import ctypes

lib = ctypes.CDLL("./dist/sdk/libfsmp.so")
lib.fsmp_abi_version.restype = ctypes.c_uint32
lib.fsmp_validate_address.argtypes = [ctypes.c_char_p]
lib.fsmp_validate_address.restype = ctypes.c_void_p
lib.fsmp_string_free.argtypes = [ctypes.c_void_p]

assert lib.fsmp_abi_version() == 1
ptr = lib.fsmp_validate_address(b"john.doe@acme.com.fsmp.alt")
print(ctypes.cast(ptr, ctypes.c_char_p).value.decode())
lib.fsmp_string_free(ptr)
```

Every `char*` returned by `fsmp_*` is heap-allocated UTF-8 JSON (`{"ok":true,...}` or `{"ok":false,"error":"..."}`) and **must** be released via `fsmp_string_free()`. All Rust panics are trapped with `catch_unwind` before crossing the C ABI.
