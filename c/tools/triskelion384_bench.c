#include "triskelion384.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#define READ_TIMESTAMP() __rdtsc()
#define HAVE_TIMESTAMP 1
#else
#define HAVE_TIMESTAMP 0
#endif

static const uint64_t ITERATIONS = 2000000ULL;
static const uint64_t AEAD_ITERATIONS = 20000ULL;

#if defined(TRISKELION384_PORTABLE_MUL)
#define MULTIPLY_BACKEND "portable C99"
#elif defined(__SIZEOF_INT128__)
#define MULTIPLY_BACKEND "compiler __int128"
#elif defined(_MSC_VER) && defined(_M_X64)
#define MULTIPLY_BACKEND "_umul128"
#else
#define MULTIPLY_BACKEND "portable C99"
#endif

static int benchmark_permutation(void) {
    triskelion_u128 state[3] = {
        {1, 2},
        {3, 4},
        {5, 6}
    };
    clock_t started = clock();
#if HAVE_TIMESTAMP
    uint64_t started_cycles = READ_TIMESTAMP();
#endif

    for (uint64_t i = 0; i < ITERATIONS; i++) {
        state[0].lo ^= i;
        triskelion384_fwd(state, 15);
    }

    double seconds = (double)(clock() - started) / CLOCKS_PER_SEC;
    double total_bytes = (double)ITERATIONS * 48.0;
    double mib_per_second =
        (total_bytes / (1024.0 * 1024.0)) /
        (seconds > 0.0 ? seconds : 1e-9);
#if HAVE_TIMESTAMP
    double cycles_per_byte =
        (double)(READ_TIMESTAMP() - started_cycles) / total_bytes;
    printf(
        "[PERF] Triskelion-384 P15 state throughput: %.1f MiB/s "
        "(%.1f cycles/byte, multiply=%s, sink=%016llx)\n",
        mib_per_second,
        cycles_per_byte,
        MULTIPLY_BACKEND,
        (unsigned long long)state[0].lo
    );
#else
    printf(
        "[PERF] Triskelion-384 P15 state throughput: %.1f MiB/s "
        "(multiply=%s, sink=%016llx)\n",
        mib_per_second,
        MULTIPLY_BACKEND,
        (unsigned long long)state[0].lo
    );
#endif
    return state[0].lo == 0;
}

static int benchmark_aead(void) {
    const uint8_t key[TRISKELION384_KEY_SIZE] = {
        0, 1, 2, 3, 4, 5, 6, 7,
        8, 9, 10, 11, 12, 13, 14, 15,
        16, 17, 18, 19, 20, 21, 22, 23,
        24, 25, 26, 27, 28, 29, 30, 31
    };
    const uint8_t nonce[TRISKELION384_NONCE_SIZE] = {
        15, 14, 13, 12, 11, 10, 9, 8,
        7, 6, 5, 4, 3, 2, 1, 0
    };
    const uint8_t associated_data[] = "triskelion-384-benchmark";
    const size_t message_len = 4096;
    uint8_t message[4096];
    uint8_t ciphertext[4096];
    uint8_t tag[TRISKELION384_TAG_SIZE];

    for (size_t i = 0; i < message_len; i++) {
        message[i] = (uint8_t)(i * 17u + 3u);
    }
    clock_t started = clock();
#if HAVE_TIMESTAMP
    uint64_t started_cycles = READ_TIMESTAMP();
#endif
    for (uint64_t i = 0; i < AEAD_ITERATIONS; i++) {
        triskelion384_aead_encrypt(
            key,
            nonce,
            associated_data,
            sizeof(associated_data) - 1u,
            message,
            message_len,
            ciphertext,
            tag
        );
        message[0] ^= ciphertext[0];
    }
    double seconds = (double)(clock() - started) / CLOCKS_PER_SEC;
    double total_bytes = (double)AEAD_ITERATIONS * (double)message_len;
    double mib_per_second =
        (total_bytes / (1024.0 * 1024.0)) /
        (seconds > 0.0 ? seconds : 1e-9);
#if HAVE_TIMESTAMP
    double cycles_per_byte =
        (double)(READ_TIMESTAMP() - started_cycles) / total_bytes;
    printf(
        "[PERF] Triskelion-384 AEAD encrypt 4096-byte messages: %.1f MiB/s "
        "(%.1f cycles/byte, multiply=%s, sink=%02x)\n",
        mib_per_second,
        cycles_per_byte,
        MULTIPLY_BACKEND,
        tag[0]
    );
#else
    printf(
        "[PERF] Triskelion-384 AEAD encrypt 4096-byte messages: %.1f MiB/s "
        "(multiply=%s, sink=%02x)\n",
        mib_per_second,
        MULTIPLY_BACKEND,
        tag[0]
    );
#endif
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--aead") == 0) {
        return benchmark_aead();
    }
    return benchmark_permutation();
}
