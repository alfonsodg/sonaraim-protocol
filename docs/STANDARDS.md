# Development Standards — sonaraim-protocol

> Engineering, security, and verification standards for the Sonaraim protocol crate.

## Language & Toolchain

- **Language**: Rust (latest stable, `edition = "2021"`).
- **Dependencies**: Audited cryptographic crates only — `ed25519-dalek`,
  `x25519-dalek` (with `static_secrets`), `chacha20poly1305`,
  `curve25519-dalek` (ristretto255 OPRF group operations, no hashing traits),
  `hmac`, `hkdf`, `sha2`, `rand` (+ `rand_core`, `getrandom`/`OsRng`),
  `subtle`, `zeroize`, plus `wasm-bindgen` on the opt-in `wasm` target only.
  Home-made SHA-256, HMAC, AEAD, and signature constructions are forbidden;
  OpenMLS stays **deferred** (adoption evaluated with evidence in issue #15;
  re-evaluated on 2026-12-04 in issue #16 against `openmls` 0.9.2 / `openmls_rust_crypto` 0.6.0 —
  the provider still pins `ed25519-dalek ^2.0`, `sha2 ^0.11`, `hkdf`/`hmac ^0.13`) and the group module is honestly named
  "Sonaraim Group Ratchet".
  `sha2`, `rand` (+ `rand_core`, `getrandom`/`OsRng`), `subtle`, `zeroize`. Home-made SHA-256,
  HMAC, AEAD, and signature constructions are forbidden; OpenMLS stays
  **deferred** and the group module is honestly named "Sonaraim Group Ratchet".
  `Cargo.lock` is committed to the repo for reproducible audits (exception to
  the default Rust `.gitignore`).
- **File Size Limit**: Every source and test file must remain strictly under 300 lines with a single clear responsibility.

## Code Quality & Documentation

- **Docstrings Mandatory**: Every public module, struct, enum, field, and function must include Rustdoc (`///` or `//!`) explaining behavior, parameters, and return/error semantics.
- **Error Handling**: Explicit typed error enums implementing `std::fmt::Display` and `std::error::Error`. Never use `unwrap()` or `expect()` in library production code.
- **Formatting & Linting**:
  - `cargo fmt --check` must pass with zero diffs.
  - `cargo clippy -- -D warnings` must pass with zero warnings.
  - `markdownlint` must pass on all Markdown files (`README.md`, `REMOTE.md`, `docs/*.md`).

## Security Invariants

1. **Zero XSS Surface**: `SonaraimCard` validation must reject raw HTML tags (`<script`, `<iframe`, `<object`, `onerror=`, `onload=`), unsafe component types, and non-HTTPS/non-deep-link action URIs (`javascript:`, `data:`, `vbscript:`).
2. **Cryptographic Attribution**: Every `SonaraimCard` must carry a `MerchantSignature` with a valid `did:web:` or `did:sonaraim:` identifier, `Ed25519` algorithm tag, and 64-byte (128 hex characters) real Ed25519 signature over the domain-separated JCS preimage (`sonaraim-jcs-v1` + `sonaraim-card-ed25519-v1` + canonical JCS), verifiable with `ed25519-dalek` and cross-checked from Node.js WebCrypto via `tests/vectors/v1.json`.
3. **Blinded Routing Bounds**: Every `SealedEnvelope` must supply a 32-byte X25519 ephemeral public key, a valid mailbox identifier, non-empty group-ratchet ciphertext within size bounds, and a bounded TTL. Sealing uses a fresh ephemeral-static X25519 DH with HKDF-SHA256 key derivation and ChaCha20-Poly1305 AEAD; never reuse nonces or home-made ciphers.

## Git & Issue Workflow

- Branch model: `feature/*` / `fix/*` -> `develop` -> `main`.
- Conventional Commits referencing GitHub issues (`feat(protocol): ... (#1)` with `Ref #1`).
- Issues move to `status::review` once all acceptance criteria are verified.
