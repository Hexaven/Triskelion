#ifndef TRISKELION_BENCH_COMMON_H
#define TRISKELION_BENCH_COMMON_H

#include <stdint.h>
#include <stdio.h>
#include <time.h>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#define TRISKELION_READ_TIMESTAMP() __rdtsc()
#define TRISKELION_HAS_TIMESTAMP 1
#else
#define TRISKELION_HAS_TIMESTAMP 0
#endif

typedef struct {
    size_t message_len;
    uint64_t iterations;
} benchmark_case;

static const benchmark_case BENCHMARK_CASES[] = {
    {64u, 1000000ULL},
    {256u, 300000ULL},
    {1024u, 100000ULL},
    {4096u, 30000ULL},
    {65536u, 2500ULL}
};

static inline double benchmark_seconds(clock_t started) {
    return (double)(clock() - started) / CLOCKS_PER_SEC;
}

static inline void benchmark_print_csv(
    const char *implementation,
    const char *operation,
    size_t message_len,
    uint64_t iterations,
    double seconds,
    uint64_t cycles,
    uint8_t sink
) {
    double total_bytes = (double)message_len * (double)iterations;
    double mib_per_second =
        (total_bytes / (1024.0 * 1024.0)) / (seconds > 0.0 ? seconds : 1e-9);
    double cycles_per_byte = cycles != 0
        ? (double)cycles / total_bytes
        : 0.0;
    printf(
        "BENCH,%s,%s,%llu,%llu,%.6f,%.3f,%.3f,%02x\n",
        implementation,
        operation,
        (unsigned long long)message_len,
        (unsigned long long)iterations,
        seconds,
        mib_per_second,
        cycles_per_byte,
        sink
    );
}

#define BENCHMARK_METADATA_HEADER() \
    printf("BENCH,implementation,operation,bytes,iterations,seconds,mib_per_s,cycles_per_byte,sink\n")

#endif
