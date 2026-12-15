#include "bench_common.h"

#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uint8_t KEY32[32] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
};
static const uint8_t IV_GCM[12] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
static const uint8_t IV_CHACHA[12] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11};
static const uint8_t AD[] = "openssl-common-benchmark";

static int benchmark_cipher(
    const EVP_CIPHER *cipher, const char *name,
    const uint8_t *iv, benchmark_case test_case
) {
    uint8_t message[65536];
    uint8_t plaintext[65536 + 16];
    uint8_t ciphertext[65536 + 16];
    uint8_t tag[16];
    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    int output_len = 0;
    int final_len = 0;
    if (context == NULL) return 1;
    for (size_t i = 0; i < test_case.message_len; i++) {
        message[i] = (uint8_t)(i * 17u + 3u);
    }
    for (uint64_t i = 0; i < 100; i++) {
        if (EVP_EncryptInit_ex(context, cipher, NULL, KEY32, iv) != 1 ||
            EVP_EncryptUpdate(
                context, NULL, &output_len, AD, (int)(sizeof(AD) - 1)
            ) != 1 ||
            EVP_EncryptUpdate(
                context, ciphertext, &output_len,
                message, (int)test_case.message_len
            ) != 1 ||
            EVP_EncryptFinal_ex(
                context, ciphertext + output_len, &final_len
            ) != 1) {
            EVP_CIPHER_CTX_free(context);
            return 1;
        }
    }

    clock_t started = clock();
#if TRISKELION_HAS_TIMESTAMP
    uint64_t start_cycles = TRISKELION_READ_TIMESTAMP();
#endif
    for (uint64_t i = 0; i < test_case.iterations; i++) {
        if (EVP_EncryptInit_ex(context, cipher, NULL, KEY32, iv) != 1 ||
            EVP_EncryptUpdate(
                context, NULL, &output_len, AD, (int)(sizeof(AD) - 1)
            ) != 1 ||
            EVP_EncryptUpdate(
                context, ciphertext, &output_len,
                message, (int)test_case.message_len
            ) != 1 ||
            EVP_EncryptFinal_ex(
                context, ciphertext + output_len, &final_len
            ) != 1 ||
            EVP_CIPHER_CTX_ctrl(
                context, EVP_CTRL_AEAD_GET_TAG, 16, tag
            ) != 1) {
            EVP_CIPHER_CTX_free(context);
            return 1;
        }
        message[0] ^= ciphertext[0];
    }
#if TRISKELION_HAS_TIMESTAMP
    uint64_t cycles = TRISKELION_READ_TIMESTAMP() - start_cycles;
#else
    uint64_t cycles = 0;
#endif
    benchmark_print_csv(
        name, "encrypt", test_case.message_len, test_case.iterations,
        benchmark_seconds(started), cycles, tag[0]
    );

    for (uint64_t i = 0; i < 100; i++) {
        if (EVP_DecryptInit_ex(context, cipher, NULL, KEY32, iv) != 1 ||
            EVP_DecryptUpdate(
                context, NULL, &output_len, AD, (int)(sizeof(AD) - 1)
            ) != 1 ||
            EVP_CIPHER_CTX_ctrl(
                context, EVP_CTRL_AEAD_SET_TAG, 16, tag
            ) != 1 ||
            EVP_DecryptUpdate(
                context, plaintext, &output_len,
                ciphertext, (int)test_case.message_len
            ) != 1 ||
            EVP_DecryptFinal_ex(
                context, plaintext + output_len, &final_len
            ) != 1) {
            EVP_CIPHER_CTX_free(context);
            return 1;
        }
    }

    started = clock();
#if TRISKELION_HAS_TIMESTAMP
    start_cycles = TRISKELION_READ_TIMESTAMP();
#endif
    for (uint64_t i = 0; i < test_case.iterations; i++) {
        if (EVP_DecryptInit_ex(context, cipher, NULL, KEY32, iv) != 1 ||
            EVP_DecryptUpdate(
                context, NULL, &output_len, AD, (int)(sizeof(AD) - 1)
            ) != 1 ||
            EVP_CIPHER_CTX_ctrl(
                context, EVP_CTRL_AEAD_SET_TAG, 16, tag
            ) != 1 ||
            EVP_DecryptUpdate(
                context, plaintext, &output_len,
                ciphertext, (int)test_case.message_len
            ) != 1 ||
            EVP_DecryptFinal_ex(
                context, plaintext + output_len, &final_len
            ) != 1) {
            EVP_CIPHER_CTX_free(context);
            return 1;
        }
    }
#if TRISKELION_HAS_TIMESTAMP
    cycles = TRISKELION_READ_TIMESTAMP() - start_cycles;
#else
    cycles = 0;
#endif
    benchmark_print_csv(
        name, "decrypt", test_case.message_len, test_case.iterations,
        benchmark_seconds(started), cycles, plaintext[0]
    );
    EVP_CIPHER_CTX_free(context);
    return 0;
}

int main(void) {
    const EVP_CIPHER *aes = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
    const EVP_CIPHER *chacha = EVP_CIPHER_fetch(NULL, "ChaCha20-Poly1305", NULL);
    if (aes == NULL || chacha == NULL) return 1;

    BENCHMARK_METADATA_HEADER();
    for (size_t i = 0; i < sizeof(BENCHMARK_CASES) / sizeof(BENCHMARK_CASES[0]); i++) {
        if (benchmark_cipher(aes, "openssl-aes-256-gcm", IV_GCM, BENCHMARK_CASES[i]) != 0) {
            return 1;
        }
        if (benchmark_cipher(
                chacha, "openssl-chacha20-poly1305",
                IV_CHACHA, BENCHMARK_CASES[i]
            ) != 0) {
            return 1;
        }
    }
    EVP_CIPHER_free((EVP_CIPHER *)aes);
    EVP_CIPHER_free((EVP_CIPHER *)chacha);
    return 0;
}
