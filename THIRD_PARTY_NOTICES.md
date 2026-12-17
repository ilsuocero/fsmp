# Third-Party Open-Source Notices & Credits

FSMP (**Free Sovereign Mail Protocol**) is dedicated to the open-source commons:
- Protocol specifications and documentation (`FSMP_MANIFESTO.md`, `DESIGN_DOC.md`, `docs/*`) are released under **CC0 1.0 Universal (`CC0-1.0`)** ([LICENSE-SPEC-CC0](LICENSE-SPEC-CC0)).
- Original FSMP reference software (`crates/*`, `bins/fsmpd`, `desktop-tauri`, `server-node`, `android-app`) is dual-licensed under **`MIT OR Apache-2.0`** ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).

Binary distributions (`FSMP-Mail-*.apk`, `fsmp-mail_*.deb`, desktop bundles) and source builds incorporate or link against the open-source third-party libraries listed below. We are deeply grateful to their authors and maintainers.

---

## 1. Rust Cryptographic & Core Libraries

### `ed25519-dalek` & `x25519-dalek` (BSD-3-Clause)
Copyright (c) 2017–2024 Isis Agora Lovecruft, Henry de Valence, and dalek-cryptography contributors.  
Licensed under the **BSD 3-Clause License**:

> Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:
> 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.
> 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.
> 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products derived from this software without specific prior written permission.
>
> THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

### Other Rust Cryptographic Primitives
- **`fips203`** — FIPS 203 ML-KEM-768 post-quantum KEM implementation (`MIT OR Apache-2.0`)
- **`blake3`** — BLAKE3 cryptographic hash function (`CC0-1.0 OR Apache-2.0`)
- **`argon2`** — Argon2id password-hashing & KDF, RustCrypto (`MIT OR Apache-2.0`)
- **`chacha20poly1305`** — XChaCha20-Poly1305 AEAD cipher, RustCrypto (`MIT OR Apache-2.0`)
- **`sha3`** — SHA-3 / Keccak hash functions, RustCrypto (`MIT OR Apache-2.0`)
- **`rand`** — Cryptographic random number utilities (`MIT OR Apache-2.0`)

---

## 2. Rust Networking, Serialization & Desktop Shell

- **`tokio`** — Asynchronous runtime for Rust (`MIT`)
- **`axum`** — Local HTTP/JSON bridge & UI API router (`MIT`)
- **`reqwest`** — HTTP client library (`MIT OR Apache-2.0`)
- **`rustls`** — Pure-Rust TLS implementation (`Apache-2.0 OR ISC OR MIT`)
- **`serde` & `serde_json`** — Serialization framework (`MIT OR Apache-2.0`)
- **`ciborium`** — CBOR codec (`Apache-2.0`)
- **`qrcode`** — QR code encoder & SVG renderer (`MIT OR Apache-2.0`)
- **`base64`, `hex`, `uuid`, `chrono`, `thiserror`, `tracing`, `tracing-subscriber`** (`MIT OR Apache-2.0`)
- **`tauri` & `tauri-build` (v2)** — Native desktop application wrapper by The Tauri Programme within The Commons Conservancy (`Apache-2.0 OR MIT`)
  - On Linux desktops, the compiled desktop binary dynamically links system **`WebKitGTK`** and **`GTK 3`** libraries provided by the host distribution (`LGPL-2.1+`).

---

## 3. JavaScript & Node.js Relay Dependencies

- **`@noble/curves`**, **`@noble/hashes`**, **`@noble/ciphers`**, **`@noble/post-quantum`** — Zero-dependency audited JavaScript cryptography (Ed25519, X25519, BLAKE3, SHA-3, Argon2id, XChaCha20-Poly1305, ML-KEM-768) by Paul Miller (`MIT`)
- **`ws`** — WebSocket server/client for Node.js (`MIT`)
- **`esbuild`** — Build-time JS bundler (`MIT`)
