#ifndef TRISKELION192_H
#define TRISKELION192_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TRISKELION192_KEY_SIZE 16u
#define TRISKELION192_NONCE_SIZE 16u
#define TRISKELION192_TAG_SIZE 16u
#define TRISKELION192_VERSION_MAJOR 3u
#define TRISKELION192_VERSION_MINOR 0u
#define TRISKELION192_VERSION_PATCH 0u

enum {
    TRISKELION192_OK = 0,
    TRISKELION192_AUTH_FAILED = -1
};

/*
 * EXPERIMENTAL CRYPTOGRAPHY.
 *
 * This library is intended for research, review, and testing. It has not
 * undergone the independent public cryptanalysis required for production use.
 */

void triskelion192_fwd(uint64_t state[3], int rounds);
void triskelion192_inv(uint64_t state[3], int rounds);

void triskelion192_aead_encrypt(
    const uint8_t key[TRISKELION192_KEY_SIZE],
    const uint8_t nonce[TRISKELION192_NONCE_SIZE],
    const uint8_t *associated_data, size_t associated_data_len,
    const uint8_t *plaintext, size_t plaintext_len,
    uint8_t *ciphertext, uint8_t tag[TRISKELION192_TAG_SIZE]);

/*
 * Returns TRISKELION192_OK only when the tag authenticates. On failure,
 * ciphertext_len bytes of plaintext are set to zero and
 * TRISKELION192_AUTH_FAILED is returned. Plaintext is not populated before
 * successful authentication. Callers must not use plaintext until this
 * function returns TRISKELION192_OK.
 */
int triskelion192_aead_decrypt(
    const uint8_t key[TRISKELION192_KEY_SIZE],
    const uint8_t nonce[TRISKELION192_NONCE_SIZE],
    const uint8_t *associated_data, size_t associated_data_len,
    const uint8_t *ciphertext, size_t ciphertext_len,
    const uint8_t tag[TRISKELION192_TAG_SIZE],
    uint8_t *plaintext);

#ifdef __cplusplus
}
#endif

#endif
