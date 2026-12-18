//! Binary `.fvlt` container format with header-bound Associated Data (AAD).

use std::fmt;
use std::fs::File;
use std::io::Read;

use crate::chacha20poly1305::{aead_open, aead_seal};
use crate::sha256::{pbkdf2_hmac_sha256_32, zeroize_bytes};

pub const VAULT_MAGIC: [u8; 8] = *b"FERRITE1";
pub const VAULT_VERSION: u8 = 0x01;
pub const HEADER_LEN: usize = 8 + 1 + 4 + 16 + 12; // 41 bytes
pub const TAG_LEN: usize = 16;
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 210_000;
pub const MIN_PBKDF2_ITERATIONS: u32 = 10_000;

struct KeyMaterial([u8; 32]);

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    TruncatedContainer,
    BadMagic,
    UnsupportedVersion(u8),
    IterationsBelowMinimum(u32),
    AuthenticationFailed,
    OsRandomFailure(String),
}

impl fmt::Display for VaultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedContainer => write!(f, "vault container shorter than header + AEAD tag"),
            Self::BadMagic => write!(f, "invalid container magic (expected FERRITE1)"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported vault format version {v}"),
            Self::IterationsBelowMinimum(it) => {
                write!(
                    f,
                    "PBKDF2 iteration count {it} is below safety floor ({MIN_PBKDF2_ITERATIONS})"
                )
            }
            Self::AuthenticationFailed => {
                write!(f, "AEAD Poly1305 tag verification failed (wrong passphrase or tampered header/ciphertext)")
            }
            Self::OsRandomFailure(msg) => write!(f, "failed reading OS CSPRNG: {msg}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultHeader {
    pub version: u8,
    pub iterations: u32,
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext_len: usize,
    pub tag: [u8; 16],
}

pub fn fill_os_random(dest: &mut [u8]) -> Result<(), VaultError> {
    let mut urandom =
        File::open("/dev/urandom").map_err(|e| VaultError::OsRandomFailure(e.to_string()))?;
    urandom
        .read_exact(dest)
        .map_err(|e| VaultError::OsRandomFailure(e.to_string()))
}

pub fn seal_vault(
    plaintext: &[u8],
    passphrase: &[u8],
    iterations: u32,
) -> Result<Vec<u8>, VaultError> {
    if iterations < MIN_PBKDF2_ITERATIONS {
        return Err(VaultError::IterationsBelowMinimum(iterations));
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    fill_os_random(&mut salt)?;
    fill_os_random(&mut nonce)?;
    Ok(seal_vault_deterministic(
        plaintext, passphrase, iterations, salt, nonce,
    ))
}

pub fn seal_vault_deterministic(
    plaintext: &[u8],
    passphrase: &[u8],
    iterations: u32,
    salt: [u8; 16],
    nonce: [u8; 12],
) -> Vec<u8> {
    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(&VAULT_MAGIC);
    header.push(VAULT_VERSION);
    header.extend_from_slice(&iterations.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    debug_assert_eq!(header.len(), HEADER_LEN);

    let key = KeyMaterial(pbkdf2_hmac_sha256_32(passphrase, &salt, iterations));
    let (ciphertext, tag) = aead_seal(&key.0, &nonce, &header, plaintext);

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len() + TAG_LEN);
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    out.extend_from_slice(&tag);
    out
}

pub fn inspect_vault(blob: &[u8]) -> Result<VaultHeader, VaultError> {
    if blob.len() < HEADER_LEN + TAG_LEN {
        return Err(VaultError::TruncatedContainer);
    }
    if blob[0..8] != VAULT_MAGIC {
        return Err(VaultError::BadMagic);
    }
    let version = blob[8];
    if version != VAULT_VERSION {
        return Err(VaultError::UnsupportedVersion(version));
    }
    let iterations = u32::from_be_bytes([blob[9], blob[10], blob[11], blob[12]]);
    if iterations < MIN_PBKDF2_ITERATIONS {
        return Err(VaultError::IterationsBelowMinimum(iterations));
    }

    let mut salt = [0u8; 16];
    salt.copy_from_slice(&blob[13..29]);

    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&blob[29..41]);

    let tag_start = blob.len() - TAG_LEN;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&blob[tag_start..]);

    Ok(VaultHeader {
        version,
        iterations,
        salt,
        nonce,
        ciphertext_len: tag_start - HEADER_LEN,
        tag,
    })
}

pub fn open_vault(blob: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, VaultError> {
    let hdr = inspect_vault(blob)?;
    let header_aad = &blob[..HEADER_LEN];
    let ciphertext = &blob[HEADER_LEN..blob.len() - TAG_LEN];

    let key = KeyMaterial(pbkdf2_hmac_sha256_32(passphrase, &hdr.salt, hdr.iterations));
    aead_open(&key.0, &hdr.nonce, header_aad, ciphertext, &hdr.tag)
        .map_err(|_| VaultError::AuthenticationFailed)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}
