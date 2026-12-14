#include "triskelion384.h"

#include <stdint.h>
#include <stdio.h>
#include <time.h>

static const uint64_t ITERATIONS = 2000000ULL;

#if defined(TRISKELION384_PORTABLE_MUL)
#define MULTIPLY_BACKEND "portable C99"
#elif defined(__SIZEOF_INT128__)
#define MULTIPLY_BACKEND "compiler __int128"
#elif defined(_MSC_VER) && defined(_M_X64)
#define MULTIPLY_BACKEND "_umul128"
#else
#define MULTIPLY_BACKEND "portable C99"
#endif

int main(void) {
    triskelion_u128 state[3] = {
        {1, 2},
        {3, 4},
        {5, 6}
    };
    clock_t started = clock();

    for (uint64_t i = 0; i < ITERATIONS; i++) {
        state[0].lo ^= i;
        triskelion384_fwd(state, 15);
    }

    double seconds = (double)(clock() - started) / CLOCKS_PER_SEC;
    double mib_per_second =
        ((double)ITERATIONS * 48.0 / (1024.0 * 1024.0)) /
        (seconds > 0.0 ? seconds : 1e-9);
    printf(
        "[PERF] Triskelion-384 P15 state throughput: %.1f MiB/s "
        "(multiply=%s, sink=%016llx)\n",
        mib_per_second,
        MULTIPLY_BACKEND,
        (unsigned long long)state[0].lo
    );
    return state[0].lo == 0;
}
