#include "triskelion192.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

static const uint64_t TRISKELION_BENCHMARK_BLOCKS = 5000000ULL;

static int check_bijection(void) {
    uint64_t splitmix_state = 0x123456789ABCDEF0ULL;

    for (int i = 0; i < 100000; i++) {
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
        if (state[0] != original[0] ||
            state[1] != original[1] ||
            state[2] != original[2]) {
            fprintf(stderr, "[FAIL] Bijection mismatch at sample %d\n", i);
            return 1;
        }
    }
    printf("[PASS] Bijection verified on 100,000 states (12 rounds)\n");
    return 0;
}

static int check_aead(void) {
    const uint8_t key[TRISKELION192_KEY_SIZE] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    };
    const uint8_t nonce[TRISKELION192_NONCE_SIZE] = {
        15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
    };
    const uint8_t associated_data[] = "header:triskelion-192";
    const uint8_t message[] =
        "Triskelion-192 Duplex Sponge AEAD test vector!";
    uint8_t ciphertext[sizeof(message) - 1u];
    uint8_t plaintext[sizeof(message) - 1u];
    uint8_t tag[TRISKELION192_TAG_SIZE];
    int result;

    triskelion192_aead_encrypt(
        key, nonce, associated_data, sizeof(associated_data) - 1u,
        message, sizeof(message) - 1u, ciphertext, tag);
    result = triskelion192_aead_decrypt(
        key, nonce, associated_data, sizeof(associated_data) - 1u,
        ciphertext, sizeof(message) - 1u, tag, plaintext);
    if (result != TRISKELION192_OK ||
        memcmp(plaintext, message, sizeof(message) - 1u) != 0) {
        fprintf(stderr, "[FAIL] AEAD round-trip failed\n");
        return 1;
    }

    ciphertext[0] ^= 1u;
    result = triskelion192_aead_decrypt(
        key, nonce, associated_data, sizeof(associated_data) - 1u,
        ciphertext, sizeof(message) - 1u, tag, plaintext);
    if (result == TRISKELION192_OK) {
        fprintf(stderr, "[FAIL] Tampered ciphertext accepted\n");
        return 1;
    }
    for (size_t i = 0; i < sizeof(plaintext); i++) {
        if (plaintext[i] != 0) {
            fprintf(stderr, "[FAIL] Rejected plaintext was not zeroed\n");
            return 1;
        }
    }

    printf("[PASS] AEAD round-trip and tamper rejection verified\n");
    return 0;
}

static int benchmark_permutation(void) {
    uint64_t state[3] = {1, 2, 3};
    clock_t started = clock();

    for (uint64_t i = 0; i < TRISKELION_BENCHMARK_BLOCKS; i++) {
        state[0] ^= i;
        triskelion192_fwd(state, 12);
    }

    double seconds = (double)(clock() - started) / CLOCKS_PER_SEC;
    double mib_per_second =
        ((double)TRISKELION_BENCHMARK_BLOCKS * 24.0 / (1024.0 * 1024.0)) /
        (seconds > 0.0 ? seconds : 1e-9);
    printf("[PERF] P_12 state throughput: %.1f MiB/s (sink=%016llx)\n",
           mib_per_second, (unsigned long long)state[0]);
    return 0;
}

static int benchmark_aead(void) {
    const uint8_t key[TRISKELION192_KEY_SIZE] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    };
    const uint8_t nonce[TRISKELION192_NONCE_SIZE] = {
        15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1, 0
    };
    const uint8_t associated_data[] = "triskelion-benchmark";
    const size_t message_len = 4096;
    const uint64_t iterations = 20000;
    uint8_t message[4096];
    uint8_t ciphertext[4096];
    uint8_t tag[TRISKELION192_TAG_SIZE];

    for (size_t i = 0; i < message_len; i++) {
        message[i] = (uint8_t)(i * 17u + 3u);
    }
    clock_t started = clock();
    for (uint64_t i = 0; i < iterations; i++) {
        triskelion192_aead_encrypt(
            key, nonce, associated_data, sizeof(associated_data) - 1u,
            message, message_len, ciphertext, tag
        );
        message[0] ^= ciphertext[0];
    }
    double seconds = (double)(clock() - started) / CLOCKS_PER_SEC;
    double mib_per_second =
        ((double)iterations * (double)message_len / (1024.0 * 1024.0)) /
        (seconds > 0.0 ? seconds : 1e-9);
    printf("[PERF] AEAD encrypt 4096-byte messages: %.1f MiB/s (sink=%02x)\n",
           mib_per_second, tag[0]);
    return 0;
}

static void store64_le(uint8_t *output, uint64_t value) {
    for (int i = 0; i < 8; i++) {
        output[i] = (uint8_t)(value >> (8 * i));
    }
}

static int stream_counter(int rounds) {
    uint8_t buffer[1024 * 24];
    uint64_t counter = 0;

#ifdef _WIN32
    (void)_setmode(_fileno(stdout), _O_BINARY);
#endif

    for (;;) {
        for (size_t i = 0; i < 1024; i++) {
            uint64_t state[3] = {
                counter++, 0x243F6A8885A308D3ULL, 0x13198A2E03707344ULL
            };
            triskelion192_fwd(state, rounds);
            store64_le(buffer + i * 24u, state[0]);
            store64_le(buffer + i * 24u + 8u, state[1]);
            store64_le(buffer + i * 24u + 16u, state[2]);
        }
        if (fwrite(buffer, 1, sizeof(buffer), stdout) != sizeof(buffer)) {
            if (ferror(stdout)) return 1;
            break;
        }
    }
    return 0;
}

static int parse_rounds(const char *text, int *rounds) {
    char *end = NULL;
    long value;

    errno = 0;
    value = strtol(text, &end, 10);
    if (errno != 0 || end == text || *end != '\0' ||
        value < 1 || value > 4096) {
        return 0;
    }
    *rounds = (int)value;
    return 1;
}

static void usage(const char *program) {
    fprintf(stderr,
            "Usage: %s [--self-test | --benchmark | --benchmark-aead | --stream ROUNDS]\n"
            "       ROUNDS must be in 1..4096 for --stream.\n",
            program);
}

int main(int argc, char **argv) {
    if (argc == 1 || (argc == 2 && strcmp(argv[1], "--self-test") == 0)) {
        return check_bijection() || check_aead();
    }
    if (argc == 2 && strcmp(argv[1], "--benchmark") == 0) {
        return benchmark_permutation();
    }
    if (argc == 2 && strcmp(argv[1], "--benchmark-aead") == 0) {
        return benchmark_aead();
    }
    if (argc == 3 && strcmp(argv[1], "--stream") == 0) {
        int rounds;
        if (!parse_rounds(argv[2], &rounds)) {
            usage(argv[0]);
            return 2;
        }
        return stream_counter(rounds);
    }

    usage(argv[0]);
    return 2;
}
