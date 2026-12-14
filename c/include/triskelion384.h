#ifndef TRISKELION384_H
#define TRISKELION384_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TRISKELION384_KEY_SIZE 32u
#define TRISKELION384_NONCE_SIZE 16u
#define TRISKELION384_TAG_SIZE 32u
#define TRISKELION384_VERSION_MAJOR 3u
#define TRISKELION384_VERSION_MINOR 0u
#define TRISKELION384_VERSION_PATCH 0u

typedef struct {
    uint64_t lo;
    uint64_t hi;
} triskelion_u128;

enum {
    TRISKELION384_OK = 0,
    TRISKELION384_AUTH_FAILED = -1
};

/*
 * EXPERIMENTAL CRYPTOGRAPHY. This implementation has not undergone the
 * independent cryptanalysis required for production use.
 */

void triskelion384_fwd(triskelion_u128 state[3], int rounds);
void triskelion384_inv(triskelion_u128 state[3], int rounds);

void triskelion384_aead_encrypt(
    const uint8_t key[TRISKELION384_KEY_SIZE],
    const uint8_t nonce[TRISKELION384_NONCE_SIZE],
    const uint8_t *associated_data, size_t associated_data_len,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext, uint8_t tag[TRISKELION384_TAG_SIZE]);

int triskelion384_aead_decrypt(
    const uint8_t key[TRISKELION384_KEY_SIZE],
    const uint8_t nonce[TRISKELION384_NONCE_SIZE],
    const uint8_t *associated_data, size_t associated_data_len,
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t tag[TRISKELION384_TAG_SIZE],
    uint8_t *plaintext);

#ifdef __cplusplus
}
#endif

#endif
