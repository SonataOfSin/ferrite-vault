# ferrite-vault

[![CI](https://github.com/SonataOfSin/ferrite-vault/actions/workflows/ci.yml/badge.svg)](https://github.com/SonataOfSin/ferrite-vault/actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/Rust-RFC%208439-393332?style=flat-square&logo=rust)
![License: MIT](https://img.shields.io/badge/License-MIT-454145?style=flat-square)

Authenticated file encryption CLI in Rust implementing FIPS 180-4 SHA-256, RFC 2104 HMAC-SHA256, RFC 8018 PBKDF2-HMAC-SHA256, and RFC 8439 ChaCha20-Poly1305 AEAD from specification. I built this for applied cryptography practice: implementing limb reduction modulo $2^{130} - 5$, constant-time tag verification, header-bound Associated Data (AAD), and stack zeroization on key drop.

```mermaid
flowchart LR
  P["Passphrase (env / stdin)"] --> K["PBKDF2-HMAC-SHA256"]
  S["16B OS Salt"] --> K
  H["41B Header (Magic + Ver + Iter + Salt + Nonce)"] --> A["Poly1305 AAD Authenticator"]
  K --> C["ChaCha20 Stream + Poly1305 Tag"]
  C --> A
  A --> V["Constant-Time Verify Before Decrypt"]
```

## Sample verification (`cargo run -- verify-vectors`)

```text
FIPS 180-4 SHA-256 vector          : OK
RFC 8439 ChaCha20-Poly1305 AEAD    : OK (tag 1ae10b594f09e26a7e902ecbd0600691)
Container header AAD tamper check  : OK (rejected modified header before decrypt)
```

## Usage

Requires a stable Rust toolchain on Linux or macOS (`/dev/urandom` CSPRNG).

```sh
# Run built-in FIPS 180-4 and RFC 8439 test vectors + header tamper check
cargo run -- verify-vectors

# Seal a file using an environment variable (avoids leaking secrets in /proc/<pid>/cmdline)
export VAULT_PASS="replace-with-high-entropy-passphrase"
cargo run -- seal notes.txt notes.fvlt --passphrase-env VAULT_PASS

# Inspect unencrypted container header metadata (version, KDF cost, salt, nonce, tag)
cargo run -- inspect notes.fvlt

# Verify Poly1305 tag and decrypt
cargo run -- open notes.fvlt notes.recovered.txt --passphrase-env VAULT_PASS
```

Passphrases can also arrive over standard input (`--passphrase-stdin`). The CLI rejects `--passphrase <secret>` flags on `argv` because command-line arguments are world-readable to local processes under `/proc/<pid>/cmdline` on default Linux distributions.

Run the test suite:

```sh
cargo test
cargo clippy --all-targets -- -D warnings
```

## Container layout and threat controls

```text
+------------+---------+------------+------------+------------+---------------+---------------+
| Magic (8B) | Ver(1B) | Iter (4B)  | Salt (16B) | Nonce(12B) | Ciphertext(N) | Poly1305(16B) |
| "FERRITE1" |  0x01   | u32 BE     | /dev/urand | /dev/urand | ChaCha20      | AEAD Tag      |
+------------+---------+------------+------------+------------+---------------+---------------+
|<------------------- 41-byte AAD Header -------------------->|
```

- **Header authenticated as AAD**: All 41 header bytes feed into the Poly1305 MAC construction before the ciphertext. Modifying the version byte, PBKDF2 iteration count, salt, or nonce breaks authentication prior to decryption.
- **Verify-then-decrypt**: `aead_open` compares the 16-byte Poly1305 authenticator with a bitwise constant-time accumulator and returns `AuthenticationFailed` without running `chacha20_xor` if any bit differs.
- **Volatile key scrubbing**: Derived keys and intermediate keystream blocks are overwritten via `core::ptr::write_volatile` followed by a `SeqCst` compiler fence before returning.

## Engineering disclaimer

This repository is an educational cryptography implementation verified against IETF RFC 8439, RFC 4231, RFC 7914, and FIPS 180-4 test vectors. It has not undergone formal side-channel or third-party cryptographic audit. For production secret storage, use audited crates such as `chacha20poly1305` and `argon2` from RustCrypto or `age`.
