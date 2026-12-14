#include "triskelion384.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static const uint8_t KEY[TRISKELION384_KEY_SIZE] = {
    0, 1, 2, 3, 4, 5, 6, 7,
    8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23,
    24, 25, 26, 27, 28, 29, 30, 31
};

static const uint8_t NONCE[TRISKELION384_NONCE_SIZE] = {
    15, 14, 13, 12, 11, 10, 9, 8,
    7, 6, 5, 4, 3, 2, 1, 0
};

static int test_inverse(void) {
    triskelion_u128 original[3] = {
        {0x9ABCDEF001234567ULL, 0x0123456789ABCDEFULL},
        {0xD192ED03C4B6A7F1ULL, 0xA53C62E91F7B4D08ULL},
        {0x94D049BB133111EBULL, 0xF39CC0605CEDC835ULL}
    };
    for (int rounds = 0; rounds <= 24; rounds++) {
        triskelion_u128 state[3] = {
            original[0], original[1], original[2]
        };
        triskelion384_fwd(state, rounds);
        triskelion384_inv(state, rounds);
        CHECK(memcmp(state, original, sizeof(state)) == 0);
    }
    return 0;
}

static int test_inverse_edge_states(void) {
    static const triskelion_u128 edge_words[6] = {
        {0, 0},
        {UINT64_MAX, UINT64_MAX},
        {1, 0},
        {0, 1},
        {UINT64_MAX, 0},
        {0, UINT64_MAX}
    };
    for (size_t first = 0; first < 6; first++) {
        for (size_t second = 0; second < 6; second++) {
            for (int rounds = 0; rounds <= 18; rounds++) {
                triskelion_u128 original[3] = {
                    edge_words[first],
                    edge_words[second],
                    edge_words[(first + second + (size_t)rounds) % 6u]
                };
                triskelion_u128 state[3] = {
                    original[0], original[1], original[2]
                };
                triskelion384_fwd(state, rounds);
                triskelion384_inv(state, rounds);
                CHECK(memcmp(state, original, sizeof(state)) == 0);
            }
        }
    }
    return 0;
}

static int test_paper_kats(void) {
    triskelion_u128 state[3] = {{0, 0}, {0, 0}, {0, 0}};
    const triskelion_u128 expected_state[3] = {
        {0x5F246012D1C55DB8ULL, 0x2B7576579B9EBB60ULL},
        {0x9DDEE542837E1B16ULL, 0x0A39A1B48843C471ULL},
        {0x22399DCD63F070F4ULL, 0x23C335029D4D5D2CULL}
    };
    static const uint8_t ad[] = "header:triskelion-384";
    static const uint8_t plaintext[] =
        "Triskelion-384 Duplex Sponge AEAD test vector!";
    static const uint8_t expected_ciphertext[] = {
        0xc8, 0xfc, 0x86, 0xa8, 0x2a, 0xf2, 0x60, 0x5c,
        0x6b, 0x8e, 0x66, 0x84, 0xa9, 0x4e, 0xf8, 0x7d,
        0xfb, 0x3f, 0x79, 0xfc, 0xa9, 0x9b, 0x61, 0x43,
        0x03, 0x8c, 0x24, 0x0b, 0xfb, 0x2f, 0x11, 0x5b,
        0xf1, 0x28, 0x04, 0x6f, 0xde, 0xad, 0x1b, 0xa2,
        0x59, 0x32, 0x01, 0x8f, 0x15, 0x51
    };
    static const uint8_t expected_tag[] = {
        0x0e, 0x90, 0x5f, 0x29, 0x56, 0x7e, 0xc2, 0xe1,
        0xd2, 0x3b, 0x72, 0xc5, 0x4d, 0xdd, 0x53, 0xf8,
        0x79, 0x8a, 0x0b, 0xe7, 0xb6, 0xfe, 0xb9, 0x20,
        0xdf, 0xad, 0xe2, 0xa0, 0x4f, 0xe4, 0x6f, 0x23
    };
    uint8_t ciphertext[sizeof(expected_ciphertext)];
    uint8_t tag[TRISKELION384_TAG_SIZE];

    triskelion384_fwd(state, 15);
    CHECK(memcmp(state, expected_state, sizeof(state)) == 0);

    triskelion384_aead_encrypt(
        KEY, NONCE, ad, sizeof(ad) - 1u,
        plaintext, sizeof(plaintext) - 1u, ciphertext, tag
    );
    CHECK(memcmp(ciphertext, expected_ciphertext, sizeof(ciphertext)) == 0);
    CHECK(memcmp(tag, expected_tag, sizeof(tag)) == 0);
    return 0;
}

static int test_fixed_vector(void) {
    static const uint8_t ad[] = "header:triskelion-384";
    static const uint8_t plaintext[] =
        "Triskelion-384 exploratory AEAD test vector!";
    static const uint8_t expected_ciphertext[] = {
        0xc8, 0xfc, 0x86, 0xa8, 0x2a, 0xf2, 0x60, 0x5c,
        0x6b, 0x8e, 0x66, 0x84, 0xa9, 0x4e, 0xf8, 0x5c,
        0x02, 0x55, 0x76, 0x58, 0x7f, 0x15, 0x85, 0x23,
        0xf4, 0xd8, 0x76, 0xcb, 0x9b, 0xcb, 0xab, 0x1d,
        0x9c, 0x62, 0xa0, 0xfd, 0x9b, 0x45, 0x6d, 0x9a,
        0x21, 0x9d, 0xa5, 0xca
    };
    static const uint8_t expected_tag[TRISKELION384_TAG_SIZE] = {
        0xf4, 0x0d, 0x0d, 0xf8, 0xfd, 0x16, 0x03, 0x21,
        0x32, 0x66, 0xb0, 0x44, 0xed, 0x83, 0xb1, 0x48,
        0xeb, 0xbe, 0x20, 0x5d, 0x1f, 0x35, 0x51, 0x2a,
        0xa0, 0x7f, 0x9f, 0x55, 0x70, 0x1b, 0x61, 0x8f
    };
    uint8_t ciphertext[sizeof(expected_ciphertext)];
    uint8_t recovered[sizeof(plaintext) - 1u];
    uint8_t tag[TRISKELION384_TAG_SIZE];

    triskelion384_aead_encrypt(
        KEY, NONCE, ad, sizeof(ad) - 1u,
        plaintext, sizeof(plaintext) - 1u, ciphertext, tag
    );
    CHECK(memcmp(ciphertext, expected_ciphertext, sizeof(ciphertext)) == 0);
    CHECK(memcmp(tag, expected_tag, sizeof(tag)) == 0);
    CHECK(triskelion384_aead_decrypt(
        KEY, NONCE, ad, sizeof(ad) - 1u,
        ciphertext, sizeof(ciphertext), tag, recovered
    ) == TRISKELION384_OK);
    CHECK(memcmp(recovered, plaintext, sizeof(recovered)) == 0);
    return 0;
}

static int test_boundaries_and_tampering(void) {
    static const size_t ad_lengths[] = {
        0, 1, 15, 16, 17, 31, 32, 33, 47
    };
    uint8_t data[49], ciphertext[49], recovered[49];
    uint8_t tag[TRISKELION384_TAG_SIZE];
    for (size_t i = 0; i < sizeof(data); i++) data[i] = (uint8_t)i;

    for (size_t ad_case = 0;
         ad_case < sizeof(ad_lengths) / sizeof(ad_lengths[0]);
         ad_case++) {
        for (size_t length = 0; length <= sizeof(data); length++) {
            triskelion384_aead_encrypt(
                KEY, NONCE, data, ad_lengths[ad_case], data, length,
                ciphertext, tag
            );
            CHECK(triskelion384_aead_decrypt(
                KEY, NONCE, data, ad_lengths[ad_case],
                ciphertext, length, tag, recovered
            ) == TRISKELION384_OK);
            CHECK(memcmp(recovered, data, length) == 0);
            if (length > 0) {
                ciphertext[0] ^= 1u;
                memset(recovered, 0xa5, length);
                CHECK(triskelion384_aead_decrypt(
                    KEY, NONCE, data, ad_lengths[ad_case],
                    ciphertext, length, tag, recovered
                ) == TRISKELION384_AUTH_FAILED);
                for (size_t i = 0; i < length; i++) CHECK(recovered[i] == 0);
                ciphertext[0] ^= 1u;
            }
        }
    }
    return 0;
}

int main(void) {
    CHECK(test_inverse() == 0);
    CHECK(test_inverse_edge_states() == 0);
    CHECK(test_paper_kats() == 0);
    CHECK(test_fixed_vector() == 0);
    CHECK(test_boundaries_and_tampering() == 0);
    puts("Triskelion-384 C tests passed");
    return 0;
}
