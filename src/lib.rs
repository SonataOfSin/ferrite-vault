pub mod chacha20poly1305;
pub mod sha256;
pub mod vault;

#[cfg(test)]
mod tests {
    use crate::chacha20poly1305::{aead_open, aead_seal, chacha20_xor, poly1305_mac};
    use crate::sha256::{hmac_sha256, pbkdf2_hmac_sha256_32, Sha256};
    use crate::vault::{open_vault, seal_vault_deterministic, VaultError};

    fn unhex(s: &str) -> Vec<u8> {
        let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        assert_eq!(clean.len() % 2, 0);
        clean
            .chunks(2)
            .map(|pair| {
                let txt = core::str::from_utf8(pair).unwrap();
                u8::from_str_radix(txt, 16).unwrap()
            })
            .collect()
    }

    #[test]
    fn fips_180_4_sha256_and_rfc_4231_hmac_vectors() {
        let abc = Sha256::digest(b"abc");
        assert_eq!(
            abc.to_vec(),
            unhex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );

        // RFC 4231 Test Case 2
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac.to_vec(),
            unhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }

    #[test]
    fn rfc_7914_pbkdf2_hmac_sha256_vector() {
        let dk = pbkdf2_hmac_sha256_32(b"passwd", b"salt", 1);
        assert_eq!(
            dk.to_vec(),
            unhex("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc")
        );
    }

    #[test]
    fn rfc_8439_section_2_4_2_chacha20_sunscreen_vector() {
        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let nonce: [u8; 12] = unhex("000000000000004a00000000").try_into().unwrap();
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let mut buf = plaintext.to_vec();
        chacha20_xor(&key, 1, &nonce, &mut buf);

        let expected = unhex(
            "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0b\
             f91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d8\
             07ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab7793736\
             5af90bbf74a35be6b40b8eedf2785e42874d",
        );
        assert_eq!(buf, expected);
    }

    #[test]
    fn rfc_8439_section_2_5_2_poly1305_vector() {
        let key: [u8; 32] =
            unhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
                .try_into()
                .unwrap();
        let msg = b"Cryptographic Forum Research Group";
        let tag = poly1305_mac(&key, msg);
        assert_eq!(tag.to_vec(), unhex("a8061dc1305136c6c22b8baf0c0127a9"));
    }

    #[test]
    fn rfc_8439_section_2_8_2_aead_chacha20_poly1305_vector() {
        let key: [u8; 32] =
            unhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = unhex("070000004041424344454647").try_into().unwrap();
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

        let (ct, tag) = aead_seal(&key, &nonce, &aad, plaintext);
        assert_eq!(tag.to_vec(), unhex("1ae10b594f09e26a7e902ecbd0600691"));

        let opened = aead_open(&key, &nonce, &aad, &ct, &tag).expect("valid tag");
        assert_eq!(opened, plaintext);
    }

    #[test]
    fn vault_detects_both_ciphertext_and_header_aad_tampering() {
        let salt = [0x11u8; 16];
        let nonce = [0x22u8; 12];
        let secret = b"SSH recovery seed: 42-horse-battery-staple";
        let blob = seal_vault_deterministic(secret, b"correct-passphrase", 12_000, salt, nonce);

        // Round-trip succeeds
        let recovered = open_vault(&blob, b"correct-passphrase").expect("valid open");
        assert_eq!(recovered, secret);

        // Wrong passphrase fails
        assert_eq!(
            open_vault(&blob, b"wrong-passphrase"),
            Err(VaultError::AuthenticationFailed)
        );

        // Flip 1 bit in ciphertext body -> fails Poly1305
        let mut tampered_ct = blob.clone();
        tampered_ct[45] ^= 0x01;
        assert_eq!(
            open_vault(&tampered_ct, b"correct-passphrase"),
            Err(VaultError::AuthenticationFailed)
        );

        // Tamper with PBKDF2 iteration bytes in header (AAD) -> fails Poly1305 even if above floor
        let mut tampered_hdr =
            seal_vault_deterministic(secret, b"correct-passphrase", 20_000, salt, nonce);
        tampered_hdr[11] ^= 0x01;
        assert_eq!(
            open_vault(&tampered_hdr, b"correct-passphrase"),
            Err(VaultError::AuthenticationFailed)
        );
    }
}
