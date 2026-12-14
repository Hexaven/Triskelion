#include "triskelion192.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static const uint8_t TEST_KEY[TRISKELION192_KEY_SIZE] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
};

static const uint8_t TEST_NONCE[TRISKELION192_NONCE_SIZE] = {
    15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
};

static int check_bytes_zero(const uint8_t *data, size_t length) {
    for (size_t i = 0; i < length; i++) {
        if (data[i] != 0) return 0;
    }
    return 1;
}

static int test_permutation_inverse(void) {
    uint64_t splitmix_state = 0x123456789ABCDEF0ULL;

    for (int sample = 0; sample < 5000; sample++) {
        uint64_t original[3];
        uint64_t state[3];
        for (int word = 0; word < 3; word++) {
            uint64_t z;
            splitmix_state += 0x9E3779B97F4A7C15ULL;
            z = (splitmix_state ^ (splitmix_state >> 30)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
            original[word] = z ^ (z >> 31);
            state[word] = original[word];
        }
        triskelion192_fwd(state, 12);
        triskelion192_inv(state, 12);
        CHECK(memcmp(state, original, sizeof(state)) == 0);
    }
    return 0;
}

static int test_fixed_vector(void) {
    static const uint8_t associated_data[] = "header:triskelion-v3";
    static const uint8_t plaintext[] =
        "Triskelion-192 v3 Duplex Sponge AEAD test vector!";
    static const uint8_t expected_ciphertext[] = {
        0x74, 0xd5, 0x13, 0xe8, 0x47, 0x12, 0xeb, 0xf2,
        0xa5, 0xb5, 0x4f, 0x68, 0xe3, 0x29, 0xc8, 0x67,
        0x83, 0x7e, 0xfb, 0xad, 0xff, 0x66, 0x2e, 0x1d,
        0x51, 0x66, 0x66, 0xac, 0x28, 0x24, 0x68, 0x66,
        0x79, 0x33, 0x24, 0xe9, 0x0b, 0xd7, 0x9d, 0x9d,
        0xab, 0xe2, 0x7e, 0xae, 0xed, 0x6a, 0xb8, 0x17,
        0x56
    };
    static const uint8_t expected_tag[TRISKELION192_TAG_SIZE] = {
        0xac, 0xca, 0x4f, 0xe8, 0xa8, 0x45, 0x7e, 0xcb,
        0x65, 0x4b, 0x3c, 0xf1, 0x71, 0xc0, 0x77, 0xac
    };
    uint8_t ciphertext[sizeof(expected_ciphertext)];
    uint8_t recovered[sizeof(plaintext) - 1u];
    uint8_t tag[TRISKELION192_TAG_SIZE];

    triskelion192_aead_encrypt(
        TEST_KEY, TEST_NONCE, associated_data, sizeof(associated_data) - 1u,
        plaintext, sizeof(plaintext) - 1u, ciphertext, tag);
    CHECK(memcmp(ciphertext, expected_ciphertext, sizeof(ciphertext)) == 0);
    CHECK(memcmp(tag, expected_tag, sizeof(tag)) == 0);
    CHECK(triskelion192_aead_decrypt(
        TEST_KEY, TEST_NONCE, associated_data, sizeof(associated_data) - 1u,
        ciphertext, sizeof(ciphertext), tag, recovered) == TRISKELION192_OK);
    CHECK(memcmp(recovered, plaintext, sizeof(recovered)) == 0);
    return 0;
}

static int test_boundary_lengths(void) {
    const size_t associated_lengths[] = {0u, 1u, 7u, 8u, 9u, 15u, 16u, 17u, 31u};
    uint8_t associated_data[31];
    uint8_t plaintext[33];
    uint8_t ciphertext[33];
    uint8_t recovered[33];
    uint8_t tag[TRISKELION192_TAG_SIZE];

    for (size_t i = 0; i < sizeof(associated_data); i++) {
        associated_data[i] = (uint8_t)(0x41u + i);
    }
    for (size_t i = 0; i < sizeof(plaintext); i++) {
        plaintext[i] = (uint8_t)(0x80u + i);
    }

    for (size_t ad_case = 0;
         ad_case < sizeof(associated_lengths) / sizeof(associated_lengths[0]);
         ad_case++) {
        size_t ad_len = associated_lengths[ad_case];
        for (size_t plaintext_len = 0; plaintext_len <= sizeof(plaintext);
             plaintext_len++) {
            triskelion192_aead_encrypt(
                TEST_KEY, TEST_NONCE, associated_data, ad_len,
                plaintext, plaintext_len, ciphertext, tag);
            CHECK(triskelion192_aead_decrypt(
                TEST_KEY, TEST_NONCE, associated_data, ad_len,
                ciphertext, plaintext_len, tag, recovered) ==
                TRISKELION192_OK);
            CHECK(memcmp(recovered, plaintext, plaintext_len) == 0);
        }
    }
    return 0;
}

static int test_authentication_failures(void) {
    static const uint8_t associated_data[] = "authenticated header";
    static const uint8_t plaintext[] = "authenticated payload";
    uint8_t ciphertext[sizeof(plaintext) - 1u];
    uint8_t recovered[sizeof(plaintext) - 1u];
    uint8_t tag[TRISKELION192_TAG_SIZE];
    uint8_t changed_key[TRISKELION192_KEY_SIZE];
    uint8_t changed_nonce[TRISKELION192_NONCE_SIZE];
    uint8_t changed_ad[sizeof(associated_data) - 1u];
    uint8_t changed_tag[TRISKELION192_TAG_SIZE];

    triskelion192_aead_encrypt(
        TEST_KEY, TEST_NONCE, associated_data, sizeof(changed_ad),
        plaintext, sizeof(ciphertext), ciphertext, tag);

    memcpy(changed_key, TEST_KEY, sizeof(changed_key));
    changed_key[0] ^= 1u;
    memset(recovered, 0xa5, sizeof(recovered));
    CHECK(triskelion192_aead_decrypt(
        changed_key, TEST_NONCE, associated_data, sizeof(changed_ad),
        ciphertext, sizeof(ciphertext), tag, recovered) ==
        TRISKELION192_AUTH_FAILED);
    CHECK(check_bytes_zero(recovered, sizeof(recovered)));

    memcpy(changed_nonce, TEST_NONCE, sizeof(changed_nonce));
    changed_nonce[sizeof(changed_nonce) - 1u] ^= 1u;
    memset(recovered, 0xa5, sizeof(recovered));
    CHECK(triskelion192_aead_decrypt(
        TEST_KEY, changed_nonce, associated_data, sizeof(changed_ad),
        ciphertext, sizeof(ciphertext), tag, recovered) ==
        TRISKELION192_AUTH_FAILED);
    CHECK(check_bytes_zero(recovered, sizeof(recovered)));

    memcpy(changed_ad, associated_data, sizeof(changed_ad));
    changed_ad[sizeof(changed_ad) - 1u] ^= 1u;
    memset(recovered, 0xa5, sizeof(recovered));
    CHECK(triskelion192_aead_decrypt(
        TEST_KEY, TEST_NONCE, changed_ad, sizeof(changed_ad),
        ciphertext, sizeof(ciphertext), tag, recovered) ==
        TRISKELION192_AUTH_FAILED);
    CHECK(check_bytes_zero(recovered, sizeof(recovered)));

    ciphertext[0] ^= 1u;
    memset(recovered, 0xa5, sizeof(recovered));
    CHECK(triskelion192_aead_decrypt(
        TEST_KEY, TEST_NONCE, associated_data, sizeof(changed_ad),
        ciphertext, sizeof(ciphertext), tag, recovered) ==
        TRISKELION192_AUTH_FAILED);
    CHECK(check_bytes_zero(recovered, sizeof(recovered)));
    ciphertext[0] ^= 1u;

    memcpy(changed_tag, tag, sizeof(changed_tag));
    changed_tag[sizeof(changed_tag) - 1u] ^= 1u;
    memset(recovered, 0xa5, sizeof(recovered));
    CHECK(triskelion192_aead_decrypt(
        TEST_KEY, TEST_NONCE, associated_data, sizeof(changed_ad),
        ciphertext, sizeof(ciphertext), changed_tag, recovered) ==
        TRISKELION192_AUTH_FAILED);
    CHECK(check_bytes_zero(recovered, sizeof(recovered)));
    return 0;
}

static int test_in_place_and_empty(void) {
    uint8_t data[] = "in-place plaintext";
    const size_t length = sizeof(data) - 1u;
    uint8_t tag[TRISKELION192_TAG_SIZE];
    uint8_t empty_tag[TRISKELION192_TAG_SIZE];
    const uint8_t original[] = "in-place plaintext";

    triskelion192_aead_encrypt(
        TEST_KEY, TEST_NONCE, NULL, 0, data, length, data, tag);
    CHECK(memcmp(data, original, length) != 0);
    CHECK(triskelion192_aead_decrypt(
        TEST_KEY, TEST_NONCE, NULL, 0, data, length, tag, data) ==
        TRISKELION192_OK);
    CHECK(memcmp(data, original, length) == 0);

    triskelion192_aead_encrypt(
        TEST_KEY, TEST_NONCE, NULL, 0, NULL, 0, NULL, empty_tag);
    CHECK(triskelion192_aead_decrypt(
        TEST_KEY, TEST_NONCE, NULL, 0, NULL, 0, empty_tag, NULL) ==
        TRISKELION192_OK);
    return 0;
}

int main(void) {
    CHECK(test_permutation_inverse() == 0);
    CHECK(test_fixed_vector() == 0);
    CHECK(test_boundary_lengths() == 0);
    CHECK(test_authentication_failures() == 0);
    CHECK(test_in_place_and_empty() == 0);
    puts("Triskelion-192 tests passed");
    return 0;
}
