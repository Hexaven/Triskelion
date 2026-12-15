#include "bench_common.h"
#include "triskelion192.h"
#include "triskelion384.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define STREAMS 8

static const uint8_t KEY192[TRISKELION192_KEY_SIZE] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
};
static const uint8_t NONCE192[TRISKELION192_NONCE_SIZE] = {
    15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
};
static const uint8_t KEY384[TRISKELION384_KEY_SIZE] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
};
static const uint8_t AD[] = "multistream-benchmark";

static int bench_192(benchmark_case test_case) {
    uint8_t message[4096];
    uint8_t ciphertext[STREAMS][4096];
    uint8_t nonce[STREAMS][TRISKELION192_NONCE_SIZE];
    uint8_t tag[STREAMS][TRISKELION192_TAG_SIZE];
    const size_t message_len = test_case.message_len;
    const uint64_t iterations = test_case.iterations / STREAMS;

    for (size_t i = 0; i < message_len; i++) {
        message[i] = (uint8_t)(i * 17u + 3u);
    }
    for (int stream = 0; stream < STREAMS; stream++) {
        memcpy(nonce[stream], NONCE192, TRISKELION192_NONCE_SIZE);
        nonce[stream][0] ^= (uint8_t)stream;
    }

    clock_t started = clock();
#if TRISKELION_HAS_TIMESTAMP
    uint64_t started_cycles = TRISKELION_READ_TIMESTAMP();
#endif
    for (uint64_t i = 0; i < iterations; i++) {
        for (int stream = 0; stream < STREAMS; stream++) {
            triskelion192_aead_encrypt(
                KEY192, nonce[stream], AD, sizeof(AD) - 1u,
                message, message_len, ciphertext[stream], tag[stream]
            );
        }
        message[0] ^= ciphertext[0][0];
    }
#if TRISKELION_HAS_TIMESTAMP
    uint64_t cycles = TRISKELION_READ_TIMESTAMP() - started_cycles;
#else
    uint64_t cycles = 0;
#endif
    benchmark_print_csv(
        "triskelion192-c-multistream8", "encrypt", message_len,
        iterations * STREAMS, benchmark_seconds(started), cycles, tag[0][0]
    );
    return 0;
}

static int bench_384(benchmark_case test_case) {
    uint8_t message[4096];
    uint8_t ciphertext[STREAMS][4096];
    uint8_t nonce[STREAMS][TRISKELION384_NONCE_SIZE];
    uint8_t tag[STREAMS][TRISKELION384_TAG_SIZE];
    const size_t message_len = test_case.message_len;
    const uint64_t iterations = test_case.iterations / STREAMS;

    for (size_t i = 0; i < message_len; i++) {
        message[i] = (uint8_t)(i * 17u + 3u);
    }
    for (int stream = 0; stream < STREAMS; stream++) {
        memcpy(nonce[stream], NONCE192, TRISKELION384_NONCE_SIZE);
        nonce[stream][0] ^= (uint8_t)stream;
    }

    clock_t started = clock();
#if TRISKELION_HAS_TIMESTAMP
    uint64_t started_cycles = TRISKELION_READ_TIMESTAMP();
#endif
    for (uint64_t i = 0; i < iterations; i++) {
        for (int stream = 0; stream < STREAMS; stream++) {
            triskelion384_aead_encrypt(
                KEY384, nonce[stream], AD, sizeof(AD) - 1u,
                message, message_len, ciphertext[stream], tag[stream]
            );
        }
        message[0] ^= ciphertext[0][0];
    }
#if TRISKELION_HAS_TIMESTAMP
    uint64_t cycles = TRISKELION_READ_TIMESTAMP() - started_cycles;
#else
    uint64_t cycles = 0;
#endif
    benchmark_print_csv(
        "triskelion384-c-multistream8", "encrypt", message_len,
        iterations * STREAMS, benchmark_seconds(started), cycles, tag[0][0]
    );
    return 0;
}

int main(void) {
    BENCHMARK_METADATA_HEADER();
    for (size_t i = 0; i < sizeof(BENCHMARK_CASES) / sizeof(BENCHMARK_CASES[0]); i++) {
        if (BENCHMARK_CASES[i].message_len <= 4096u) {
            if (bench_192(BENCHMARK_CASES[i]) != 0) return 1;
            if (bench_384(BENCHMARK_CASES[i]) != 0) return 1;
        }
    }
    return 0;
}
