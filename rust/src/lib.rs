//! Experimental Triskelion-192 v3 permutation and duplex AEAD.
//!
//! This crate is an independently implemented research/reference library.
//! It has not undergone the cryptanalysis required for production use.

use std::fmt;

pub const KEY_SIZE: usize = 16;
pub const NONCE_SIZE: usize = 16;
pub const TAG_SIZE: usize = 16;

const PHI: u64 = 0x9e37_79b9_7f4a_7c15;
const IV: u64 = 0x5452_4953_4b31_3932;
const ROTS: [[u32; 3]; 3] = [[13, 29, 43], [17, 37, 53], [19, 41, 59]];
const PHI384: u128 = 0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835;
const IV384: u128 = 0x5452_4953_4b45_4c49_4f4e_3338_345f_5633;
const ROTS384: [[u32; 3]; 3] = [[23, 53, 89], [29, 61, 97], [37, 71, 107]];

pub mod triskelion384 {
    use std::fmt;

    pub const KEY_SIZE: usize = 32;
    pub const NONCE_SIZE: usize = 16;
    pub const TAG_SIZE: usize = 32;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub enum AuthError {
        InvalidKeyLength,
        InvalidNonceLength,
        InvalidTagLength,
        AuthenticationFailed,
    }

    impl fmt::Display for AuthError {
        fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str(match self {
                Self::InvalidKeyLength => "Triskelion-384 requires a 32-byte key",
                Self::InvalidNonceLength => "Triskelion-384 requires a 16-byte nonce",
                Self::InvalidTagLength => "Triskelion-384 requires a 32-byte tag",
                Self::AuthenticationFailed => "Triskelion-384 authentication failed",
            })
        }
    }

    impl std::error::Error for AuthError {}

    pub fn forward(state: &mut [u128; 3], rounds: usize) {
        let [mut a, mut b, mut c] = *state;
        for round in 0..rounds {
            let [alpha, beta, gamma] = super::ROTS384[round % 3];
            let round_constant = (round as u128).wrapping_add(1).wrapping_mul(super::PHI384);
            a = a.wrapping_add(b).wrapping_add(round_constant);
            a ^= c.rotate_left(alpha);
            c = c.wrapping_add((a ^ (a >> 59)).wrapping_mul((b ^ (b >> 67)) | 1));
            c = c.rotate_left(beta);
            b = b.wrapping_add((c ^ (c >> 53)).wrapping_mul((a ^ (a >> 73)) | 1));
            b = b.rotate_left(gamma);
            a ^= b ^ c;
            (a, b, c) = (b, c, a);
        }
        *state = [a, b, c];
    }

    pub fn inverse(state: &mut [u128; 3], rounds: usize) {
        let [mut a, mut b, mut c] = *state;
        for round in (0..rounds).rev() {
            let [alpha, beta, gamma] = super::ROTS384[round % 3];
            let round_constant = (round as u128).wrapping_add(1).wrapping_mul(super::PHI384);
            (a, b, c) = (c, a, b);
            a ^= b ^ c;
            b = b.rotate_right(gamma);
            b = b.wrapping_sub((c ^ (c >> 53)).wrapping_mul((a ^ (a >> 73)) | 1));
            c = c.rotate_right(beta);
            c = c.wrapping_sub((a ^ (a >> 59)).wrapping_mul((b ^ (b >> 67)) | 1));
            a ^= c.rotate_left(alpha);
            a = a.wrapping_sub(b).wrapping_sub(round_constant);
        }
        *state = [a, b, c];
    }

    fn load(bytes: &[u8]) -> u128 {
        let mut array = [0u8; 16];
        array.copy_from_slice(&bytes[..16]);
        u128::from_le_bytes(array)
    }

    fn initialize(key: &[u8], nonce: &[u8]) -> ([u128; 3], u128, u128) {
        let k0 = load(&key[..16]);
        let k1 = load(&key[16..]);
        let mut state = [super::IV384 ^ load(nonce), k0, k1];
        forward(&mut state, 15);
        state[1] ^= k0;
        state[2] ^= k1;
        (state, k0, k1)
    }

    fn absorb_ad(state: &mut [u128; 3], associated_data: &[u8]) {
        if !associated_data.is_empty() {
            let mut padded = associated_data.to_vec();
            padded.push(0x80);
            while padded.len() % 16 != 0 {
                padded.push(0);
            }
            for block in padded.chunks_exact(16) {
                state[0] ^= load(block);
                forward(state, 9);
            }
        }
        state[2] ^= 1;
    }

    fn final_tag(mut state: [u128; 3], k0: u128, k1: u128) -> [u8; TAG_SIZE] {
        state[1] ^= k0;
        state[2] ^= k1;
        forward(&mut state, 15);
        let mut tag = [0u8; TAG_SIZE];
        tag[..16].copy_from_slice(&(state[1] ^ k0).to_le_bytes());
        tag[16..].copy_from_slice(&(state[2] ^ k1).to_le_bytes());
        tag
    }

    fn validate(key: &[u8], nonce: &[u8]) -> Result<(), AuthError> {
        if key.len() != KEY_SIZE {
            return Err(AuthError::InvalidKeyLength);
        }
        if nonce.len() != NONCE_SIZE {
            return Err(AuthError::InvalidNonceLength);
        }
        Ok(())
    }

    pub fn encrypt(
        key: &[u8],
        nonce: &[u8],
        associated_data: &[u8],
        plaintext: &[u8],
    ) -> Result<(Vec<u8>, [u8; TAG_SIZE]), AuthError> {
        validate(key, nonce)?;
        let (mut state, k0, k1) = initialize(key, nonce);
        absorb_ad(&mut state, associated_data);
        let mut ciphertext = Vec::with_capacity(plaintext.len());
        let full_len = plaintext.len() - plaintext.len() % 16;
        for block in plaintext[..full_len].chunks_exact(16) {
            state[0] ^= load(block);
            ciphertext.extend_from_slice(&state[0].to_le_bytes());
            forward(&mut state, 9);
        }
        let mut rate = state[0].to_le_bytes();
        for (index, byte) in plaintext[full_len..].iter().enumerate() {
            rate[index] ^= byte;
            ciphertext.push(rate[index]);
        }
        rate[plaintext.len() - full_len] ^= 0x80;
        state[0] = u128::from_le_bytes(rate);
        Ok((ciphertext, final_tag(state, k0, k1)))
    }

    fn expected_tag(
        key: &[u8],
        nonce: &[u8],
        associated_data: &[u8],
        ciphertext: &[u8],
    ) -> [u8; TAG_SIZE] {
        let (mut state, k0, k1) = initialize(key, nonce);
        absorb_ad(&mut state, associated_data);
        let full_len = ciphertext.len() - ciphertext.len() % 16;
        for block in ciphertext[..full_len].chunks_exact(16) {
            state[0] = load(block);
            forward(&mut state, 9);
        }
        let mut rate = state[0].to_le_bytes();
        for (index, byte) in ciphertext[full_len..].iter().enumerate() {
            rate[index] = *byte;
        }
        rate[ciphertext.len() - full_len] ^= 0x80;
        state[0] = u128::from_le_bytes(rate);
        final_tag(state, k0, k1)
    }

    pub fn decrypt(
        key: &[u8],
        nonce: &[u8],
        associated_data: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
    ) -> Result<Vec<u8>, AuthError> {
        validate(key, nonce)?;
        if tag.len() != TAG_SIZE {
            return Err(AuthError::InvalidTagLength);
        }
        let expected = expected_tag(key, nonce, associated_data, ciphertext);
        let mut difference = 0u8;
        for (left, right) in tag.iter().zip(expected) {
            difference |= left ^ right;
        }
        if std::hint::black_box(difference) != 0 {
            return Err(AuthError::AuthenticationFailed);
        }

        let (mut state, _, _) = initialize(key, nonce);
        absorb_ad(&mut state, associated_data);
        let mut plaintext = Vec::with_capacity(ciphertext.len());
        let full_len = ciphertext.len() - ciphertext.len() % 16;
        for block in ciphertext[..full_len].chunks_exact(16) {
            let ciphertext_word = load(block);
            plaintext.extend_from_slice(&(state[0] ^ ciphertext_word).to_le_bytes());
            state[0] = ciphertext_word;
            forward(&mut state, 9);
        }
        let rate = state[0].to_le_bytes();
        for (index, byte) in ciphertext[full_len..].iter().enumerate() {
            plaintext.push(rate[index] ^ byte);
        }
        Ok(plaintext)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthError {
    InvalidKeyLength,
    InvalidNonceLength,
    InvalidTagLength,
    AuthenticationFailed,
}

impl fmt::Display for AuthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidKeyLength => "Triskelion-192 requires a 16-byte key",
            Self::InvalidNonceLength => "Triskelion-192 requires a 16-byte nonce",
            Self::InvalidTagLength => "Triskelion-192 requires a 16-byte tag",
            Self::AuthenticationFailed => "Triskelion-192 authentication failed",
        })
    }
}

impl std::error::Error for AuthError {}

pub fn forward(state: &mut [u64; 3], rounds: usize) {
    let [mut a, mut b, mut c] = *state;
    for round in 0..rounds {
        let [alpha, beta, gamma] = ROTS[round % 3];
        let round_constant = (round as u64).wrapping_add(1).wrapping_mul(PHI);

        a = a.wrapping_add(b).wrapping_add(round_constant);
        a ^= c.rotate_left(alpha);
        c = c.wrapping_add((a ^ (a >> 29)).wrapping_mul((b ^ (b >> 33)) | 1));
        c = c.rotate_left(beta);
        b = b.wrapping_add((c ^ (c >> 27)).wrapping_mul((a ^ (a >> 37)) | 1));
        b = b.rotate_left(gamma);
        a ^= b ^ c;
        (a, b, c) = (b, c, a);
    }
    *state = [a, b, c];
}

pub fn inverse(state: &mut [u64; 3], rounds: usize) {
    let [mut a, mut b, mut c] = *state;
    for round in (0..rounds).rev() {
        let [alpha, beta, gamma] = ROTS[round % 3];
        let round_constant = (round as u64).wrapping_add(1).wrapping_mul(PHI);

        (a, b, c) = (c, a, b);
        a ^= b ^ c;
        b = b.rotate_right(gamma);
        b = b.wrapping_sub((c ^ (c >> 27)).wrapping_mul((a ^ (a >> 37)) | 1));
        c = c.rotate_right(beta);
        c = c.wrapping_sub((a ^ (a >> 29)).wrapping_mul((b ^ (b >> 33)) | 1));
        a ^= c.rotate_left(alpha);
        a = a.wrapping_sub(b).wrapping_sub(round_constant);
    }
    *state = [a, b, c];
}

fn load_u64_le(bytes: &[u8]) -> u64 {
    let mut array = [0u8; 8];
    array.copy_from_slice(&bytes[..8]);
    u64::from_le_bytes(array)
}

fn absorb_associated_data(state: &mut [u64; 3], associated_data: &[u8]) {
    if !associated_data.is_empty() {
        let mut padded = associated_data.to_vec();
        padded.push(0x80);
        while padded.len() % 8 != 0 {
            padded.push(0);
        }
        for block in padded.chunks_exact(8) {
            state[0] ^= load_u64_le(block);
            forward(state, 8);
        }
    }
    state[2] ^= 1;
}

fn initialize(key: &[u8], nonce: &[u8]) -> ([u64; 3], u64, u64) {
    let k0 = load_u64_le(key);
    let k1 = load_u64_le(&key[8..]);
    let n0 = load_u64_le(nonce);
    let n1 = load_u64_le(&nonce[8..]);
    let mut state = [IV ^ n0, k0, k1];

    forward(&mut state, 12);
    state[0] ^= n1;
    forward(&mut state, 12);
    state[1] ^= k0;
    state[2] ^= k1;
    (state, k0, k1)
}

fn final_tag(mut state: [u64; 3], k0: u64, k1: u64) -> [u8; TAG_SIZE] {
    state[1] ^= k0;
    state[2] ^= k1;
    forward(&mut state, 12);

    let mut tag = [0u8; TAG_SIZE];
    tag[..8].copy_from_slice(&(state[1] ^ k0).to_le_bytes());
    tag[8..].copy_from_slice(&(state[2] ^ k1).to_le_bytes());
    tag
}

fn validate_lengths(key: &[u8], nonce: &[u8]) -> Result<(), AuthError> {
    if key.len() != KEY_SIZE {
        return Err(AuthError::InvalidKeyLength);
    }
    if nonce.len() != NONCE_SIZE {
        return Err(AuthError::InvalidNonceLength);
    }
    Ok(())
}

pub fn encrypt(
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; TAG_SIZE]), AuthError> {
    validate_lengths(key, nonce)?;
    let (mut state, k0, k1) = initialize(key, nonce);
    absorb_associated_data(&mut state, associated_data);

    let mut ciphertext = Vec::with_capacity(plaintext.len());
    let full_len = plaintext.len() - plaintext.len() % 8;
    for block in plaintext[..full_len].chunks_exact(8) {
        state[0] ^= load_u64_le(block);
        ciphertext.extend_from_slice(&state[0].to_le_bytes());
        forward(&mut state, 8);
    }

    let mut rate = state[0].to_le_bytes();
    let remainder = &plaintext[full_len..];
    for (index, byte) in remainder.iter().enumerate() {
        rate[index] ^= byte;
        ciphertext.push(rate[index]);
    }
    rate[remainder.len()] ^= 0x80;
    state[0] = u64::from_le_bytes(rate);

    Ok((ciphertext, final_tag(state, k0, k1)))
}

fn expected_tag(
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    ciphertext: &[u8],
) -> [u8; TAG_SIZE] {
    let (mut state, k0, k1) = initialize(key, nonce);
    absorb_associated_data(&mut state, associated_data);

    let full_len = ciphertext.len() - ciphertext.len() % 8;
    for block in ciphertext[..full_len].chunks_exact(8) {
        state[0] = load_u64_le(block);
        forward(&mut state, 8);
    }

    let mut rate = state[0].to_le_bytes();
    let remainder = &ciphertext[full_len..];
    for (index, byte) in remainder.iter().enumerate() {
        rate[index] = *byte;
    }
    rate[remainder.len()] ^= 0x80;
    state[0] = u64::from_le_bytes(rate);
    final_tag(state, k0, k1)
}

fn tags_equal(left: &[u8], right: &[u8]) -> bool {
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    std::hint::black_box(difference) == 0
}

pub fn decrypt(
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, AuthError> {
    validate_lengths(key, nonce)?;
    if tag.len() != TAG_SIZE {
        return Err(AuthError::InvalidTagLength);
    }
    let expected = expected_tag(key, nonce, associated_data, ciphertext);
    if !tags_equal(tag, &expected) {
        return Err(AuthError::AuthenticationFailed);
    }

    let (mut state, _, _) = initialize(key, nonce);
    absorb_associated_data(&mut state, associated_data);
    let mut plaintext = Vec::with_capacity(ciphertext.len());
    let full_len = ciphertext.len() - ciphertext.len() % 8;
    for block in ciphertext[..full_len].chunks_exact(8) {
        let ciphertext_word = load_u64_le(block);
        plaintext.extend_from_slice(&(state[0] ^ ciphertext_word).to_le_bytes());
        state[0] = ciphertext_word;
        forward(&mut state, 8);
    }

    let rate = state[0].to_le_bytes();
    for (index, byte) in ciphertext[full_len..].iter().enumerate() {
        plaintext.push(rate[index] ^ byte);
    }
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; KEY_SIZE] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    const NONCE: [u8; NONCE_SIZE] = [15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0];

    #[test]
    fn permutation_round_trips() {
        let original = [
            0x0123_4567_89ab_cdef,
            0xfedc_ba98_7654_3210,
            0x9e37_79b9_7f4a_7c15,
        ];
        for rounds in 0..32 {
            let mut state = original;
            forward(&mut state, rounds);
            inverse(&mut state, rounds);
            assert_eq!(state, original);
        }
    }

    #[test]
    fn matches_fixed_vector() {
        let associated_data = b"header:triskelion-v3";
        let plaintext = b"Triskelion-192 v3 Duplex Sponge AEAD test vector!";
        let expected_ciphertext = [
            0x74, 0xd5, 0x13, 0xe8, 0x47, 0x12, 0xeb, 0xf2, 0xa5, 0xb5, 0x4f, 0x68, 0xe3, 0x29,
            0xc8, 0x67, 0x83, 0x7e, 0xfb, 0xad, 0xff, 0x66, 0x2e, 0x1d, 0x51, 0x66, 0x66, 0xac,
            0x28, 0x24, 0x68, 0x66, 0x79, 0x33, 0x24, 0xe9, 0x0b, 0xd7, 0x9d, 0x9d, 0xab, 0xe2,
            0x7e, 0xae, 0xed, 0x6a, 0xb8, 0x17, 0x56,
        ];
        let expected_tag = [
            0xac, 0xca, 0x4f, 0xe8, 0xa8, 0x45, 0x7e, 0xcb, 0x65, 0x4b, 0x3c, 0xf1, 0x71, 0xc0,
            0x77, 0xac,
        ];

        let (ciphertext, tag) = encrypt(&KEY, &NONCE, associated_data, plaintext).unwrap();
        assert_eq!(ciphertext, expected_ciphertext);
        assert_eq!(tag, expected_tag);
        assert_eq!(
            decrypt(&KEY, &NONCE, associated_data, &ciphertext, &tag).unwrap(),
            plaintext
        );
    }

    #[test]
    fn covers_boundary_lengths_and_tampering() {
        let mut plaintext = [0u8; 33];
        for (index, byte) in plaintext.iter_mut().enumerate() {
            *byte = (index as u8).wrapping_add(0x80);
        }
        for ad_len in [0, 1, 7, 8, 9, 15, 16, 17, 31] {
            let ad = &plaintext[..ad_len];
            for plaintext_len in 0..=plaintext.len() {
                let (mut ciphertext, tag) =
                    encrypt(&KEY, &NONCE, ad, &plaintext[..plaintext_len]).unwrap();
                assert_eq!(
                    decrypt(&KEY, &NONCE, ad, &ciphertext, &tag).unwrap(),
                    plaintext[..plaintext_len]
                );
                if !ciphertext.is_empty() {
                    ciphertext[0] ^= 1;
                    assert_eq!(
                        decrypt(&KEY, &NONCE, ad, &ciphertext, &tag),
                        Err(AuthError::AuthenticationFailed)
                    );
                }
            }
        }
    }

    #[test]
    fn rejects_wrong_lengths() {
        assert_eq!(
            encrypt(&KEY[..15], &NONCE, b"", b""),
            Err(AuthError::InvalidKeyLength)
        );
        assert_eq!(
            decrypt(&KEY, &NONCE, b"", b"", &[]),
            Err(AuthError::InvalidTagLength)
        );
    }

    #[test]
    fn triskelion384_matches_fixed_vector_and_boundaries() {
        use crate::triskelion384;

        let key: [u8; 32] = std::array::from_fn(|index| index as u8);
        let nonce: [u8; 16] = std::array::from_fn(|index| 15 - index as u8);
        let associated_data = b"header:triskelion-384";
        let plaintext = b"Triskelion-384 exploratory AEAD test vector!";
        let (ciphertext, tag) =
            triskelion384::encrypt(&key, &nonce, associated_data, plaintext).unwrap();
        assert_eq!(
            ciphertext,
            [
                0xc8, 0xfc, 0x86, 0xa8, 0x2a, 0xf2, 0x60, 0x5c, 0x6b, 0x8e, 0x66, 0x84, 0xa9, 0x4e,
                0xf8, 0x5c, 0x02, 0x55, 0x76, 0x58, 0x7f, 0x15, 0x85, 0x23, 0xf4, 0xd8, 0x76, 0xcb,
                0x9b, 0xcb, 0xab, 0x1d, 0x9c, 0x62, 0xa0, 0xfd, 0x9b, 0x45, 0x6d, 0x9a, 0x21, 0x9d,
                0xa5, 0xca,
            ]
        );
        assert_eq!(
            tag,
            [
                0xf4, 0x0d, 0x0d, 0xf8, 0xfd, 0x16, 0x03, 0x21, 0x32, 0x66, 0xb0, 0x44, 0xed, 0x83,
                0xb1, 0x48, 0xeb, 0xbe, 0x20, 0x5d, 0x1f, 0x35, 0x51, 0x2a, 0xa0, 0x7f, 0x9f, 0x55,
                0x70, 0x1b, 0x61, 0x8f,
            ]
        );

        let original = [
            0x0123_4567_89ab_cdef_fedc_ba98_7654_3210,
            0xa53c_62e9_1f7b_4d08_d192_ed03_c4b6_a7f1,
            0xf39c_c060_5ced_c835_94d0_49bb_1331_11eb,
        ];
        for rounds in 0..24 {
            let mut state = original;
            triskelion384::forward(&mut state, rounds);
            triskelion384::inverse(&mut state, rounds);
            assert_eq!(state, original);
        }

        let data: [u8; 49] = std::array::from_fn(|index| index as u8);
        for ad_len in [0, 1, 15, 16, 17, 31, 32, 33, 47] {
            for length in 0..=data.len() {
                let (mut encrypted, tag) =
                    triskelion384::encrypt(&key, &nonce, &data[..ad_len], &data[..length]).unwrap();
                assert_eq!(
                    triskelion384::decrypt(&key, &nonce, &data[..ad_len], &encrypted, &tag)
                        .unwrap(),
                    data[..length]
                );
                if !encrypted.is_empty() {
                    encrypted[0] ^= 1;
                    assert_eq!(
                        triskelion384::decrypt(&key, &nonce, &data[..ad_len], &encrypted, &tag),
                        Err(triskelion384::AuthError::AuthenticationFailed)
                    );
                }
            }
        }
    }
}
