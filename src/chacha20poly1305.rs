//! RFC 8439 ChaCha20 stream cipher, Poly1305 MAC, and ChaCha20-Poly1305 AEAD.

use crate::sha256::zeroize_bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthError;

#[inline]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;

    for i in 0..8 {
        let j = i * 4;
        state[4 + i] = u32::from_le_bytes([key[j], key[j + 1], key[j + 2], key[j + 3]]);
    }
    state[12] = counter;
    for i in 0..3 {
        let j = i * 4;
        state[13 + i] = u32::from_le_bytes([nonce[j], nonce[j + 1], nonce[j + 2], nonce[j + 3]]);
    }

    let mut working = state;
    for _ in 0..10 {
        // Column rounds
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        // Diagonal rounds
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

pub fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], buf: &mut [u8]) {
    let mut counter = initial_counter;
    for chunk in buf.chunks_mut(64) {
        let mut block = chacha20_block(key, counter, nonce);
        for (dst, ks) in chunk.iter_mut().zip(block.iter()) {
            *dst ^= *ks;
        }
        zeroize_bytes(&mut block);
        counter = counter
            .checked_add(1)
            .expect("ChaCha20 block counter overflow");
    }
}

/// Compute a 16-byte RFC 8439 Poly1305 authenticator in base-2^26 5-limb arithmetic.
pub fn poly1305_mac(one_time_key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&one_time_key[0..16]);
    // RFC 8439 Section 2.5 clamping
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let [r0, r1, r2, r3, r4] = decode_limbs_128(&r_bytes, 0);
    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0 = 0u64;
    let mut h1 = 0u64;
    let mut h2 = 0u64;
    let mut h3 = 0u64;
    let mut h4 = 0u64;

    for chunk in msg.chunks(16) {
        let (block, hibit) = if chunk.len() == 16 {
            let mut arr = [0u8; 16];
            arr.copy_from_slice(chunk);
            (arr, 1u64 << 24)
        } else {
            let mut arr = [0u8; 16];
            arr[..chunk.len()].copy_from_slice(chunk);
            arr[chunk.len()] = 1;
            (arr, 0u64)
        };

        let [m0, m1, m2, m3, m4] = decode_limbs_128(&block, hibit);
        h0 += m0;
        h1 += m1;
        h2 += m2;
        h3 += m3;
        h4 += m4;

        let d0 = (h0 as u128) * (r0 as u128)
            + (h1 as u128) * (s4 as u128)
            + (h2 as u128) * (s3 as u128)
            + (h3 as u128) * (s2 as u128)
            + (h4 as u128) * (s1 as u128);
        let mut d1 = (h0 as u128) * (r1 as u128)
            + (h1 as u128) * (r0 as u128)
            + (h2 as u128) * (s4 as u128)
            + (h3 as u128) * (s3 as u128)
            + (h4 as u128) * (s2 as u128);
        let mut d2 = (h0 as u128) * (r2 as u128)
            + (h1 as u128) * (r1 as u128)
            + (h2 as u128) * (r0 as u128)
            + (h3 as u128) * (s4 as u128)
            + (h4 as u128) * (s3 as u128);
        let mut d3 = (h0 as u128) * (r3 as u128)
            + (h1 as u128) * (r2 as u128)
            + (h2 as u128) * (r1 as u128)
            + (h3 as u128) * (r0 as u128)
            + (h4 as u128) * (s4 as u128);
        let mut d4 = (h0 as u128) * (r4 as u128)
            + (h1 as u128) * (r3 as u128)
            + (h2 as u128) * (r2 as u128)
            + (h3 as u128) * (r1 as u128)
            + (h4 as u128) * (r0 as u128);

        let mut c = (d0 >> 26) as u64;
        h0 = (d0 as u64) & 0x3ff_ffff;
        d1 += c as u128;
        c = (d1 >> 26) as u64;
        h1 = (d1 as u64) & 0x3ff_ffff;
        d2 += c as u128;
        c = (d2 >> 26) as u64;
        h2 = (d2 as u64) & 0x3ff_ffff;
        d3 += c as u128;
        c = (d3 >> 26) as u64;
        h3 = (d3 as u64) & 0x3ff_ffff;
        d4 += c as u128;
        c = (d4 >> 26) as u64;
        h4 = (d4 as u64) & 0x3ff_ffff;
        h0 += c * 5;
        c = h0 >> 26;
        h0 &= 0x3ff_ffff;
        h1 += c;
    }

    // Final full reduction modulo 2^130 - 5 in constant time.
    let mut c = h1 >> 26;
    h1 &= 0x3ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ff_ffff;
    h1 += c;

    // Compute g = h + 5 - 2^130
    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x3ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x3ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x3ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x3ff_ffff;
    let g4 = h4.wrapping_add(c).wrapping_sub(1u64 << 26);

    // If g4 did not underflow (top bit 0), h >= 2^130 - 5 -> select g; else select h.
    let mask = (g4 >> 63).wrapping_sub(1);
    h0 = (h0 & !mask) | (g0 & mask);
    h1 = (h1 & !mask) | (g1 & mask);
    h2 = (h2 & !mask) | (g2 & mask);
    h3 = (h3 & !mask) | (g3 & mask);
    h4 = (h4 & !mask) | (g4 & mask);

    // Reassemble low 128 bits of h and add s = key[16..32] mod 2^128.
    let h_u128 = (h0 as u128)
        | ((h1 as u128) << 26)
        | ((h2 as u128) << 52)
        | ((h3 as u128) << 78)
        | ((h4 as u128) << 104);

    let mut s_bytes = [0u8; 16];
    s_bytes.copy_from_slice(&one_time_key[16..32]);
    let s_u128 = u128::from_le_bytes(s_bytes);

    zeroize_bytes(&mut r_bytes);
    zeroize_bytes(&mut s_bytes);

    h_u128.wrapping_add(s_u128).to_le_bytes()
}

fn decode_limbs_128(b: &[u8; 16], hibit: u64) -> [u64; 5] {
    let t0 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
    let t1 = u32::from_le_bytes([b[4], b[5], b[6], b[7]]) as u64;
    let t2 = u32::from_le_bytes([b[8], b[9], b[10], b[11]]) as u64;
    let t3 = u32::from_le_bytes([b[12], b[13], b[14], b[15]]) as u64;

    [
        t0 & 0x3ff_ffff,
        ((t0 >> 26) | (t1 << 6)) & 0x3ff_ffff,
        ((t1 >> 20) | (t2 << 12)) & 0x3ff_ffff,
        ((t2 >> 14) | (t3 << 18)) & 0x3ff_ffff,
        (t3 >> 8) | hibit,
    ]
}

fn build_aead_mac_data(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let pad1 = (16 - (aad.len() % 16)) % 16;
    let pad2 = (16 - (ciphertext.len() % 16)) % 16;
    let mut mac_data = Vec::with_capacity(aad.len() + pad1 + ciphertext.len() + pad2 + 16);
    mac_data.extend_from_slice(aad);
    mac_data.resize(mac_data.len() + pad1, 0);
    mac_data.extend_from_slice(ciphertext);
    mac_data.resize(mac_data.len() + pad2, 0);
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac_data
}

pub fn constant_time_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn aead_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block0[..32]);
    zeroize_bytes(&mut block0);

    let mut ciphertext = plaintext.to_vec();
    chacha20_xor(key, 1, nonce, &mut ciphertext);

    let mac_input = build_aead_mac_data(aad, &ciphertext);
    let tag = poly1305_mac(&poly_key, &mac_input);
    zeroize_bytes(&mut poly_key);

    (ciphertext, tag)
}

pub fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, AuthError> {
    let mut block0 = chacha20_block(key, 0, nonce);
    let mut poly_key = [0u8; 32];
    poly_key.copy_from_slice(&block0[..32]);
    zeroize_bytes(&mut block0);

    let mac_input = build_aead_mac_data(aad, ciphertext);
    let expected_tag = poly1305_mac(&poly_key, &mac_input);
    zeroize_bytes(&mut poly_key);

    if !constant_time_eq_16(&expected_tag, tag) {
        return Err(AuthError);
    }

    let mut plaintext = ciphertext.to_vec();
    chacha20_xor(key, 1, nonce, &mut plaintext);
    Ok(plaintext)
}
