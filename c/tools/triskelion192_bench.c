#include "bench_common.h"
#include "triskelion192.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uint8_t KEY[TRISKELION192_KEY_SIZE] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
};
static const uint8_t NONCE[TRISKELION192_NONCE_SIZE] = {
    15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
};
static const uint8_t AD[] = "triskelion-192-benchmark";

static int benchmark_aead(benchmark_case test_case) {
    uint8_t message[65536];
    uint8_t ciphertext[65536];
    uint8_t plaintext[65536];
    uint8_t tag[TRISKELION192_TAG_SIZE];
    for (size_t i = 0; i < test_case.message_len; i++) {
        message[i] = (uint8_t)(i * 17u + 3u);
    }

    for (uint64_t i = 0; i < 100; i++) {
        triskelion192_aead_encrypt(
            KEY, NONCE, AD, sizeof(AD) - 1u,
            message, test_case.message_len, ciphertext, tag
        );
    }

    clock_t started = clock();
#if TRISKELION_HAS_TIMESTAMP
    uint64_t start_cycles = TRISKELION_READ_TIMESTAMP();
#endif
    for (uint64_t i = 0; i < test_case.iterations; i++) {
        triskelion192_aead_encrypt(
            KEY, NONCE, AD, sizeof(AD) - 1u,
            message, test_case.message_len, ciphertext, tag
        );
        message[0] ^= ciphertext[0];
    }
#if TRISKELION_HAS_TIMESTAMP
    uint64_t encrypt_cycles = TRISKELION_READ_TIMESTAMP() - start_cycles;
#else
    uint64_t encrypt_cycles = 0;
#endif
    double encrypt_seconds = benchmark_seconds(started);
    benchmark_print_csv(
        "triskelion192-c", "encrypt", test_case.message_len,
        test_case.iterations, encrypt_seconds, encrypt_cycles, tag[0]
    );

    triskelion192_aead_encrypt(
        KEY, NONCE, AD, sizeof(AD) - 1u,
        message, test_case.message_len, ciphertext, tag
    );
    for (uint64_t i = 0; i < 100; i++) {
        if (triskelion192_aead_decrypt(
                KEY, NONCE, AD, sizeof(AD) - 1u,
                ciphertext, test_case.message_len, tag, plaintext
            ) != TRISKELION192_OK) return 1;
    }

    started = clock();
#if TRISKELION_HAS_TIMESTAMP
    start_cycles = TRISKELION_READ_TIMESTAMP();
#endif
    for (uint64_t i = 0; i < test_case.iterations; i++) {
        if (triskelion192_aead_decrypt(
                KEY, NONCE, AD, sizeof(AD) - 1u,
                ciphertext, test_case.message_len, tag, plaintext
            ) != TRISKELION192_OK) return 1;
        ciphertext[0] ^= plaintext[0] & 0u;
    }
#if TRISKELION_HAS_TIMESTAMP
    uint64_t decrypt_cycles = TRISKELION_READ_TIMESTAMP() - start_cycles;
#else
    uint64_t decrypt_cycles = 0;
#endif
    double decrypt_seconds = benchmark_seconds(started);
    benchmark_print_csv(
        "triskelion192-c", "decrypt", test_case.message_len,
        test_case.iterations, decrypt_seconds, decrypt_cycles, plaintext[0]
    );
    return 0;
}

int main(void) {
    BENCHMARK_METADATA_HEADER();
    for (size_t i = 0;
         i < sizeof(BENCHMARK_CASES) / sizeof(BENCHMARK_CASES[0]); i++) {
        if (benchmark_aead(BENCHMARK_CASES[i]) != 0) return 1;
    }
    return 0;
}
