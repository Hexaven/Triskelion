#include "triskelion192.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

static const uint64_t TRISK_PHI64 = 0x9E3779B97F4A7C15ULL;
static const uint64_t TRISK_IV    = 0x545249534B313932ULL; /* "TRISK192" */
static const int TRISK_ROTS[3][3] = {
    {13, 29, 43},
    {17, 37, 53},
    {19, 41, 59}
};

static inline uint64_t rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

static inline uint64_t rotr64(uint64_t x, int n) {
    return (x >> n) | (x << (64 - n));
}

static inline uint64_t load64_le(const uint8_t *p) {
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static inline void store64_le(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v);       p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
    p[4] = (uint8_t)(v >> 32); p[5] = (uint8_t)(v >> 40);
    p[6] = (uint8_t)(v >> 48); p[7] = (uint8_t)(v >> 56);
}

static int ct_memcmp(const uint8_t *a, const uint8_t *b, size_t n) {
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= (uint8_t)(a[i] ^ b[i]);
    return diff; /* 0 if equal, non-zero otherwise */
}

/* ==================== Core 192-Bit Permutation ==================== */

void triskelion192_fwd(uint64_t s[3], int rounds) {
    uint64_t a = s[0], b = s[1], c = s[2];
    uint64_t rc = TRISK_PHI64;
    int phase = 0;
    for (int r = 0; r < rounds; r++) {
        int al = TRISK_ROTS[phase][0];
        int be = TRISK_ROTS[phase][1];
        int ga = TRISK_ROTS[phase][2];

        a = a + b + rc;
        a ^= rotl64(c, al);
        c = c + ((a ^ (a >> 29)) * ((b ^ (b >> 33)) | 1ULL));
        c = rotl64(c, be);
        b = b + ((c ^ (c >> 27)) * ((a ^ (a >> 37)) | 1ULL));
        b = rotl64(b, ga);
        a ^= b ^ c;

        uint64_t tmp = a; a = b; b = c; c = tmp;
        rc += TRISK_PHI64;
        if (++phase == 3) phase = 0;
    }
    s[0] = a; s[1] = b; s[2] = c;
}

void triskelion192_inv(uint64_t s[3], int rounds) {
    if (rounds <= 0) return;
    uint64_t a = s[0], b = s[1], c = s[2];
    uint64_t rc = (uint64_t)rounds * TRISK_PHI64;
    int phase = rounds > 0 ? (rounds - 1) % 3 : 0;
    for (int r = rounds - 1; r >= 0; r--) {
        int al = TRISK_ROTS[phase][0];
        int be = TRISK_ROTS[phase][1];
        int ga = TRISK_ROTS[phase][2];

        uint64_t tmp = c; c = b; b = a; a = tmp;

        a ^= b ^ c;
        b = rotr64(b, ga);
        b = b - ((c ^ (c >> 27)) * ((a ^ (a >> 37)) | 1ULL));
        c = rotr64(c, be);
        c = c - ((a ^ (a >> 29)) * ((b ^ (b >> 33)) | 1ULL));
        a ^= rotl64(c, al);
        a = a - b - rc;
        rc -= TRISK_PHI64;
        if (phase-- == 0) phase = 2;
    }
    s[0] = a; s[1] = b; s[2] = c;
}

/* ==================== Duplex Sponge AEAD (128/128/128) ==================== */

static void sponge_init(uint64_t s[3], const uint8_t key[16], const uint8_t nonce[16],
                        uint64_t *k0_out, uint64_t *k1_out) {
    uint64_t k0 = load64_le(key);
    uint64_t k1 = load64_le(key + 8);
    uint64_t n0 = load64_le(nonce);
    uint64_t n1 = load64_le(nonce + 8);

    s[0] = TRISK_IV ^ n0;
    s[1] = k0;
    s[2] = k1;
    triskelion192_fwd(s, 12);
    s[0] ^= n1;
    triskelion192_fwd(s, 12);
    s[1] ^= k0;
    s[2] ^= k1;

    *k0_out = k0;
    *k1_out = k1;
}

static void sponge_absorb_ad(uint64_t s[3], const uint8_t *ad, size_t ad_len) {
    if (ad_len > 0) {
        size_t full = (ad_len / 8) * 8;
        for (size_t i = 0; i < full; i += 8) {
            s[0] ^= load64_le(ad + i);
            triskelion192_fwd(s, 8);
        }
        uint8_t pad[8] = {0};
        size_t rem = ad_len - full;
        if (rem > 0) memcpy(pad, ad + full, rem);
        pad[rem] = 0x80;
        s[0] ^= load64_le(pad);
        triskelion192_fwd(s, 8);
    }
    s[2] ^= 1ULL; /* Domain separation between AD and payload */
}

void triskelion192_aead_encrypt(const uint8_t key[TRISKELION192_KEY_SIZE],
                                const uint8_t nonce[TRISKELION192_NONCE_SIZE],
                                const uint8_t *ad, size_t ad_len,
                                const uint8_t *pt, size_t pt_len,
                                uint8_t *ct,
                                uint8_t tag[TRISKELION192_TAG_SIZE]) {
    uint64_t s[3], k0, k1;
    sponge_init(s, key, nonce, &k0, &k1);
    sponge_absorb_ad(s, ad, ad_len);

    size_t full = (pt_len / 8) * 8;
    for (size_t i = 0; i < full; i += 8) {
        s[0] ^= load64_le(pt + i);
        store64_le(ct + i, s[0]);
        triskelion192_fwd(s, 8);
    }

    uint8_t rate[8];
    store64_le(rate, s[0]);
    size_t rem = pt_len - full;
    for (size_t j = 0; j < rem; j++) {
        rate[j] ^= pt[full + j];
        ct[full + j] = rate[j];
    }
    rate[rem] ^= 0x80;
    s[0] = load64_le(rate);

    s[1] ^= k0;
    s[2] ^= k1;
    triskelion192_fwd(s, 12);
    store64_le(tag,     s[1] ^ k0);
    store64_le(tag + 8, s[2] ^ k1);
}

/* Authenticates first, then emits plaintext; zeros pt on failure. */
int triskelion192_aead_decrypt(const uint8_t key[TRISKELION192_KEY_SIZE],
                               const uint8_t nonce[TRISKELION192_NONCE_SIZE],
                               const uint8_t *ad, size_t ad_len,
                               const uint8_t *ct, size_t ct_len,
                               const uint8_t tag[TRISKELION192_TAG_SIZE],
                               uint8_t *pt) {
    uint64_t s[3], k0, k1;
    sponge_init(s, key, nonce, &k0, &k1);
    sponge_absorb_ad(s, ad, ad_len);

    size_t full = (ct_len / 8) * 8;
    for (size_t i = 0; i < full; i += 8) {
        s[0] = load64_le(ct + i);
        triskelion192_fwd(s, 8);
    }

    uint8_t rate[8];
    store64_le(rate, s[0]);
    size_t rem = ct_len - full;
    for (size_t j = 0; j < rem; j++) {
        rate[j] = ct[full + j];
    }
    rate[rem] ^= 0x80;
    s[0] = load64_le(rate);

    s[1] ^= k0;
    s[2] ^= k1;
    triskelion192_fwd(s, 12);

    uint8_t expected_tag[16];
    store64_le(expected_tag,     s[1] ^ k0);
    store64_le(expected_tag + 8, s[2] ^ k1);

    if (ct_memcmp(tag, expected_tag, 16) != 0) {
        if (ct_len > 0) memset(pt, 0, ct_len);
        return TRISKELION192_AUTH_FAILED;
    }

    sponge_init(s, key, nonce, &k0, &k1);
    sponge_absorb_ad(s, ad, ad_len);
    for (size_t i = 0; i < full; i += 8) {
        uint64_t cblk = load64_le(ct + i);
        store64_le(pt + i, s[0] ^ cblk);
        s[0] = cblk;
        triskelion192_fwd(s, 8);
    }

    store64_le(rate, s[0]);
    for (size_t j = 0; j < rem; j++) {
        pt[full + j] = (uint8_t)(rate[j] ^ ct[full + j]);
    }
    return TRISKELION192_OK;
}