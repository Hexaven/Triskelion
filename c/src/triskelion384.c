#include "triskelion384.h"

#include <string.h>

#if defined(_MSC_VER) && defined(_M_X64)
#include <intrin.h>
#endif

#define U128_INITIALIZER(LOW, HIGH) { (LOW), (HIGH) }

static const triskelion_u128 TRISK384_PHI = U128_INITIALIZER(
    0xF39CC0605CEDC835ULL, 0x9E3779B97F4A7C15ULL
);
static const triskelion_u128 TRISK384_IV = U128_INITIALIZER(
    0x4F4E3338345F5633ULL, 0x545249534B454C49ULL
);
static const int TRISK384_ROTS[3][3] = {
    {23, 53, 89},
    {29, 61, 97},
    {37, 71, 107}
};

static triskelion_u128 u128_xor(triskelion_u128 a, triskelion_u128 b) {
    triskelion_u128 result = {a.lo ^ b.lo, a.hi ^ b.hi};
    return result;
}

static triskelion_u128 u128_or(triskelion_u128 a, triskelion_u128 b) {
    triskelion_u128 result = {a.lo | b.lo, a.hi | b.hi};
    return result;
}

static triskelion_u128 u128_add(triskelion_u128 a, triskelion_u128 b) {
    triskelion_u128 result = {
        a.lo + b.lo,
        a.hi + b.hi + (a.lo > UINT64_MAX - b.lo)
    };
    return result;
}

static triskelion_u128 u128_sub(triskelion_u128 a, triskelion_u128 b) {
    triskelion_u128 result = {
        a.lo - b.lo,
        a.hi - b.hi - (a.lo < b.lo)
    };
    return result;
}

static triskelion_u128 u128_shr(triskelion_u128 value, int shift) {
    triskelion_u128 result;
    if (shift == 0) return value;
    if (shift < 64) {
        result.lo = (value.lo >> shift) | (value.hi << (64 - shift));
        result.hi = value.hi >> shift;
    } else {
        result.lo = value.hi >> (shift - 64);
        result.hi = 0;
    }
    return result;
}

static triskelion_u128 u128_shl(triskelion_u128 value, int shift) {
    triskelion_u128 result;
    if (shift == 0) return value;
    if (shift < 64) {
        result.lo = value.lo << shift;
        result.hi = (value.hi << shift) | (value.lo >> (64 - shift));
    } else {
        result.lo = 0;
        result.hi = value.lo << (shift - 64);
    }
    return result;
}

static triskelion_u128 u128_rotl(triskelion_u128 value, int shift) {
    return u128_or(u128_shl(value, shift), u128_shr(value, 128 - shift));
}

static triskelion_u128 u128_rotr(triskelion_u128 value, int shift) {
    return u128_or(u128_shr(value, shift), u128_shl(value, 128 - shift));
}

static triskelion_u128 mul64_full(uint64_t a, uint64_t b) {
#if defined(__SIZEOF_INT128__) && !defined(TRISKELION384_PORTABLE_MUL)
    __extension__ typedef unsigned __int128 wide_uint128;
    wide_uint128 product = (wide_uint128)a * (wide_uint128)b;
    triskelion_u128 result = {
        (uint64_t)product,
        (uint64_t)(product >> 64)
    };
    return result;
#elif defined(_MSC_VER) && defined(_M_X64) && \
      !defined(TRISKELION384_PORTABLE_MUL)
    uint64_t high;
    uint64_t low = _umul128(a, b, &high);
    triskelion_u128 result = {low, high};
    return result;
#else
    uint64_t a0 = (uint32_t)a;
    uint64_t a1 = a >> 32;
    uint64_t b0 = (uint32_t)b;
    uint64_t b1 = b >> 32;
    uint64_t temp = a0 * b0;
    uint64_t low0 = (uint32_t)temp;
    temp = a1 * b0 + (temp >> 32);
    uint64_t middle = (uint32_t)temp;
    uint64_t high = temp >> 32;
    temp = a0 * b1 + middle;
    triskelion_u128 result = {
        low0 | (temp << 32),
        high + (temp >> 32) + a1 * b1
    };
    return result;
#endif
}

static triskelion_u128 u128_mul(triskelion_u128 a, triskelion_u128 b) {
    triskelion_u128 result = mul64_full(a.lo, b.lo);
    result.hi += a.lo * b.hi;
    result.hi += a.hi * b.lo;
    return result;
}

static triskelion_u128 u128_small_mul(triskelion_u128 value, int factor) {
    triskelion_u128 multiplier = {(uint64_t)factor, 0};
    return u128_mul(value, multiplier);
}

static triskelion_u128 fold(const triskelion_u128 value, int shift) {
    return u128_xor(value, u128_shr(value, shift));
}

static triskelion_u128 force_odd(triskelion_u128 value) {
    value.lo |= 1ULL;
    return value;
}

void triskelion384_fwd(triskelion_u128 state[3], int rounds) {
    triskelion_u128 a = state[0], b = state[1], c = state[2];
    triskelion_u128 rc = TRISK384_PHI;
    int phase = 0;
    for (int r = 0; r < rounds; r++) {
        const int al = TRISK384_ROTS[phase][0];
        const int be = TRISK384_ROTS[phase][1];
        const int ga = TRISK384_ROTS[phase][2];

        a = u128_add(u128_add(a, b), rc);
        a = u128_xor(a, u128_rotl(c, al));
        c = u128_add(c, u128_mul(fold(a, 59), force_odd(fold(b, 67))));
        c = u128_rotl(c, be);
        b = u128_add(b, u128_mul(fold(c, 53), force_odd(fold(a, 73))));
        b = u128_rotl(b, ga);
        a = u128_xor(u128_xor(a, b), c);

        triskelion_u128 temp = a;
        a = b;
        b = c;
        c = temp;
        rc = u128_add(rc, TRISK384_PHI);
        if (++phase == 3) phase = 0;
    }
    state[0] = a;
    state[1] = b;
    state[2] = c;
}

void triskelion384_inv(triskelion_u128 state[3], int rounds) {
    if (rounds <= 0) return;
    triskelion_u128 a = state[0], b = state[1], c = state[2];
    triskelion_u128 rc = u128_small_mul(TRISK384_PHI, rounds);
    int phase = rounds > 0 ? (rounds - 1) % 3 : 0;
    for (int r = rounds - 1; r >= 0; r--) {
        const int al = TRISK384_ROTS[phase][0];
        const int be = TRISK384_ROTS[phase][1];
        const int ga = TRISK384_ROTS[phase][2];
        triskelion_u128 temp = c;

        c = b;
        b = a;
        a = temp;
        a = u128_xor(u128_xor(a, b), c);
        b = u128_rotr(b, ga);
        b = u128_sub(b, u128_mul(fold(c, 53), force_odd(fold(a, 73))));
        c = u128_rotr(c, be);
        c = u128_sub(c, u128_mul(fold(a, 59), force_odd(fold(b, 67))));
        a = u128_xor(a, u128_rotl(c, al));
        a = u128_sub(u128_sub(a, b), rc);
        rc = u128_sub(rc, TRISK384_PHI);
        if (phase-- == 0) phase = 2;
    }
    state[0] = a;
    state[1] = b;
    state[2] = c;
}

static triskelion_u128 load128_le(const uint8_t *bytes) {
    triskelion_u128 value = {
        (uint64_t)bytes[0] | ((uint64_t)bytes[1] << 8) |
        ((uint64_t)bytes[2] << 16) | ((uint64_t)bytes[3] << 24) |
        ((uint64_t)bytes[4] << 32) | ((uint64_t)bytes[5] << 40) |
        ((uint64_t)bytes[6] << 48) | ((uint64_t)bytes[7] << 56),
        (uint64_t)bytes[8] | ((uint64_t)bytes[9] << 8) |
        ((uint64_t)bytes[10] << 16) | ((uint64_t)bytes[11] << 24) |
        ((uint64_t)bytes[12] << 32) | ((uint64_t)bytes[13] << 40) |
        ((uint64_t)bytes[14] << 48) | ((uint64_t)bytes[15] << 56)
    };
    return value;
}

static void store128_le(uint8_t *bytes, triskelion_u128 value) {
    for (int i = 0; i < 8; i++) {
        bytes[i] = (uint8_t)(value.lo >> (8 * i));
        bytes[i + 8] = (uint8_t)(value.hi >> (8 * i));
    }
}

static void sponge_init(
    triskelion_u128 state[3],
    const uint8_t key[TRISKELION384_KEY_SIZE],
    const uint8_t nonce[TRISKELION384_NONCE_SIZE],
    triskelion_u128 *k0_out,
    triskelion_u128 *k1_out
) {
    triskelion_u128 k0 = load128_le(key);
    triskelion_u128 k1 = load128_le(key + 16);
    state[0] = u128_xor(TRISK384_IV, load128_le(nonce));
    state[1] = k0;
    state[2] = k1;
    triskelion384_fwd(state, 15);
    state[1] = u128_xor(state[1], k0);
    state[2] = u128_xor(state[2], k1);
    *k0_out = k0;
    *k1_out = k1;
}

static void absorb_ad(
    triskelion_u128 state[3], const uint8_t *ad, size_t ad_len
) {
    if (ad_len > 0) {
        size_t full = (ad_len / 16) * 16;
        for (size_t i = 0; i < full; i += 16) {
            state[0] = u128_xor(state[0], load128_le(ad + i));
            triskelion384_fwd(state, 9);
        }
        uint8_t padded[16] = {0};
        size_t remainder = ad_len - full;
        if (remainder > 0) memcpy(padded, ad + full, remainder);
        padded[remainder] = 0x80;
        state[0] = u128_xor(state[0], load128_le(padded));
        triskelion384_fwd(state, 9);
    }
    state[2].lo ^= 1ULL;
}

void triskelion384_aead_encrypt(
    const uint8_t key[TRISKELION384_KEY_SIZE],
    const uint8_t nonce[TRISKELION384_NONCE_SIZE],
    const uint8_t *ad, size_t ad_len,
    const uint8_t *pt, size_t pt_len,
    uint8_t *ct, uint8_t tag[TRISKELION384_TAG_SIZE]
) {
    triskelion_u128 state[3], k0, k1;
    sponge_init(state, key, nonce, &k0, &k1);
    absorb_ad(state, ad, ad_len);

    size_t full = (pt_len / 16) * 16;
    for (size_t i = 0; i < full; i += 16) {
        state[0] = u128_xor(state[0], load128_le(pt + i));
        store128_le(ct + i, state[0]);
        triskelion384_fwd(state, 9);
    }

    uint8_t rate[16];
    store128_le(rate, state[0]);
    size_t remainder = pt_len - full;
    for (size_t i = 0; i < remainder; i++) {
        rate[i] ^= pt[full + i];
        ct[full + i] = rate[i];
    }
    rate[remainder] ^= 0x80;
    state[0] = load128_le(rate);
    state[1] = u128_xor(state[1], k0);
    state[2] = u128_xor(state[2], k1);
    triskelion384_fwd(state, 15);
    store128_le(tag, u128_xor(state[1], k0));
    store128_le(tag + 16, u128_xor(state[2], k1));
}

int triskelion384_aead_decrypt(
    const uint8_t key[TRISKELION384_KEY_SIZE],
    const uint8_t nonce[TRISKELION384_NONCE_SIZE],
    const uint8_t *ad, size_t ad_len,
    const uint8_t *ct, size_t ct_len,
    const uint8_t tag[TRISKELION384_TAG_SIZE],
    uint8_t *pt
) {
    triskelion_u128 state[3], k0, k1;
    sponge_init(state, key, nonce, &k0, &k1);
    absorb_ad(state, ad, ad_len);

    size_t full = (ct_len / 16) * 16;
    for (size_t i = 0; i < full; i += 16) {
        state[0] = load128_le(ct + i);
        triskelion384_fwd(state, 9);
    }
    uint8_t rate[16];
    store128_le(rate, state[0]);
    size_t remainder = ct_len - full;
    for (size_t i = 0; i < remainder; i++) rate[i] = ct[full + i];
    rate[remainder] ^= 0x80;
    state[0] = load128_le(rate);
    state[1] = u128_xor(state[1], k0);
    state[2] = u128_xor(state[2], k1);
    triskelion384_fwd(state, 15);

    uint8_t expected[TRISKELION384_TAG_SIZE];
    store128_le(expected, u128_xor(state[1], k0));
    store128_le(expected + 16, u128_xor(state[2], k1));
    volatile uint8_t difference = 0;
    for (size_t i = 0; i < sizeof(expected); i++) {
        difference |= (uint8_t)(tag[i] ^ expected[i]);
    }
    if (difference != 0) {
        if (ct_len > 0) memset(pt, 0, ct_len);
        return TRISKELION384_AUTH_FAILED;
    }

    sponge_init(state, key, nonce, &k0, &k1);
    absorb_ad(state, ad, ad_len);
    for (size_t i = 0; i < full; i += 16) {
        triskelion_u128 block = load128_le(ct + i);
        store128_le(pt + i, u128_xor(state[0], block));
        state[0] = block;
        triskelion384_fwd(state, 9);
    }
    store128_le(rate, state[0]);
    for (size_t i = 0; i < remainder; i++) {
        pt[full + i] = (uint8_t)(rate[i] ^ ct[full + i]);
    }
    return TRISKELION384_OK;
}
