#include <triskelion192.h>
#include <triskelion384.h>

#include <stdint.h>

int main(void) {
    uint64_t state192[3] = {1, 2, 3};
    const uint64_t original192[3] = {1, 2, 3};
    triskelion_u128 state384[3] = {{1, 2}, {3, 4}, {5, 6}};
    const triskelion_u128 original384[3] = {{1, 2}, {3, 4}, {5, 6}};

    triskelion192_fwd(state192, 12);
    triskelion192_inv(state192, 12);
    triskelion384_fwd(state384, 15);
    triskelion384_inv(state384, 15);
    for (int i = 0; i < 3; i++) {
        if (state192[i] != original192[i]) return 1;
        if (state384[i].lo != original384[i].lo ||
            state384[i].hi != original384[i].hi) return 1;
    }
    return 0;
}
