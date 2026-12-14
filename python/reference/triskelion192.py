"""
Triskelion-192 v3 — Reference Python 3 Implementation
Exact 192-bit Permutation + Duplex Sponge AEAD (128-bit key / nonce / tag)
"""

import hmac
import os

MASK  = (1 << 64) - 1
PHI64 = 0x9E3779B97F4A7C15
IV    = 0x545249534B313932  # "TRISK192"
ROTS  = ((13, 29, 43), (17, 37, 53), (19, 41, 59))
KEY_SIZE = 16
NONCE_SIZE = 16
TAG_SIZE = 16


def rotl64(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & MASK


def rotr64(x: int, n: int) -> int:
    return ((x >> n) | (x << (64 - n))) & MASK


def triskelion192_fwd(a: int, b: int, c: int, rounds: int = 12) -> tuple[int, int, int]:
    for r in range(rounds):
        al, be, ga = ROTS[r % 3]
        rc = ((r + 1) * PHI64) & MASK
        a = (a + b + rc) & MASK
        a ^= rotl64(c, al)
        c = (c + (a ^ (a >> 29)) * ((b ^ (b >> 33)) | 1)) & MASK
        c = rotl64(c, be)
        b = (b + (c ^ (c >> 27)) * ((a ^ (a >> 37)) | 1)) & MASK
        b = rotl64(b, ga)
        a ^= b ^ c
        a, b, c = b, c, a
    return a, b, c


def triskelion192_inv(a: int, b: int, c: int, rounds: int = 12) -> tuple[int, int, int]:
    for r in reversed(range(rounds)):
        al, be, ga = ROTS[r % 3]
        rc = ((r + 1) * PHI64) & MASK
        a, b, c = c, a, b
        a ^= b ^ c
        b = rotr64(b, ga)
        b = (b - (c ^ (c >> 27)) * ((a ^ (a >> 37)) | 1)) & MASK
        c = rotr64(c, be)
        c = (c - (a ^ (a >> 29)) * ((b ^ (b >> 33)) | 1)) & MASK
        a ^= rotl64(c, al)
        a = (a - b - rc) & MASK
    return a, b, c


def _sponge_init(key: bytes, nonce: bytes) -> tuple[int, int, int, int, int]:
    if len(key) != KEY_SIZE or len(nonce) != NONCE_SIZE:
        raise ValueError("Triskelion-192-AEAD requires a 16-byte key and 16-byte nonce")
    k0 = int.from_bytes(key[:8], "little")
    k1 = int.from_bytes(key[8:], "little")
    n0 = int.from_bytes(nonce[:8], "little")
    n1 = int.from_bytes(nonce[8:], "little")

    a, b, c = triskelion192_fwd(IV ^ n0, k0, k1, 12)
    a, b, c = triskelion192_fwd(a ^ n1, b, c, 12)
    return a, b ^ k0, c ^ k1, k0, k1


def _absorb_ad(a: int, b: int, c: int, ad: bytes) -> tuple[int, int, int]:
    if ad:
        padded = ad + b"\x80" + b"\x00" * ((7 - (len(ad) % 8)) % 8)
        for i in range(0, len(padded), 8):
            a ^= int.from_bytes(padded[i:i + 8], "little")
            a, b, c = triskelion192_fwd(a, b, c, 8)
    return a, b, c ^ 1


def aead_encrypt(key: bytes, plaintext: bytes, ad: bytes = b"",
                 nonce: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    if nonce is None:
        nonce = os.urandom(16)
    a, b, c, k0, k1 = _sponge_init(key, nonce)
    a, b, c = _absorb_ad(a, b, c, ad)

    ct = bytearray()
    full = (len(plaintext) // 8) * 8
    for i in range(0, full, 8):
        a ^= int.from_bytes(plaintext[i:i + 8], "little")
        ct.extend(a.to_bytes(8, "little"))
        a, b, c = triskelion192_fwd(a, b, c, 8)

    rate = bytearray(a.to_bytes(8, "little"))
    rem = plaintext[full:]
    for j, byte in enumerate(rem):
        rate[j] ^= byte
        ct.append(rate[j])
    rate[len(rem)] ^= 0x80
    a = int.from_bytes(rate, "little")

    a, b, c = triskelion192_fwd(a, b ^ k0, c ^ k1, 12)
    tag = (b ^ k0).to_bytes(8, "little") + (c ^ k1).to_bytes(8, "little")
    return nonce, bytes(ct), tag


def aead_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes,
                 ad: bytes = b"") -> bytes:
    if len(tag) != TAG_SIZE:
        raise ValueError("Triskelion-192-AEAD requires a 16-byte tag")
    a, b, c, k0, k1 = _sponge_init(key, nonce)
    a, b, c = _absorb_ad(a, b, c, ad)

    pt = bytearray()
    full = (len(ciphertext) // 8) * 8
    for i in range(0, full, 8):
        cblk = int.from_bytes(ciphertext[i:i + 8], "little")
        pt.extend((a ^ cblk).to_bytes(8, "little"))
        a = cblk
        a, b, c = triskelion192_fwd(a, b, c, 8)

    rate = bytearray(a.to_bytes(8, "little"))
    rem = ciphertext[full:]
    for j, cbyte in enumerate(rem):
        pt.append(rate[j] ^ cbyte)
        rate[j] = cbyte
    rate[len(rem)] ^= 0x80
    a = int.from_bytes(rate, "little")

    a, b, c = triskelion192_fwd(a, b ^ k0, c ^ k1, 12)
    expected = (b ^ k0).to_bytes(8, "little") + (c ^ k1).to_bytes(8, "little")
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Authentication failed: invalid tag or tampered data")
    return bytes(pt)


if __name__ == "__main__":
    key   = bytes(range(16))
    nonce = bytes(range(15, -1, -1))
    ad    = b"header:triskelion-v3"
    msg   = b"Triskelion-192 v3 Duplex Sponge AEAD test vector!"

    n, ct, tag = aead_encrypt(key, msg, ad=ad, nonce=nonce)
    assert ct.hex() == (
        "74d513e84712ebf2a5b54f68e329c867"
        "837efbadff662e1d516666ac28246866"
        "793324e90bd79d9dabe27eaeed6ab81756"
    )
    assert tag.hex() == "acca4fe8a8457ecb654b3cf171c077ac"
    assert aead_decrypt(key, n, ct, tag, ad=ad) == msg
    print(f"[PASS] Python AEAD verified | Tag: {tag.hex()}")