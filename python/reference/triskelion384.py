"""
Triskelion-384 Python reference implementation.

This is unaudited research code. It must not be used to protect production
data or interpreted as established 256-bit security.
"""

import hmac
import os
import random

MASK128 = (1 << 128) - 1
PHI128  = 0x9E3779B97F4A7C15F39CC0605CEDC835
IV384   = 0x545249534B454C494F4E3338345F5633  # Frozen protocol-1 domain bytes
ROTS384 = ((23, 53, 89), (29, 61, 97), (37, 71, 107))


def rotl128(x: int, n: int) -> int:
    return ((x << n) | (x >> (128 - n))) & MASK128


def rotr128(x: int, n: int) -> int:
    return ((x >> n) | (x << (128 - n))) & MASK128


def triskelion384_fwd(a: int, b: int, c: int, rounds: int = 15) -> tuple[int, int, int]:
    for r in range(rounds):
        al, be, ga = ROTS384[r % 3]
        rc = ((r + 1) * PHI128) & MASK128
        a = (a + b + rc) & MASK128
        a ^= rotl128(c, al)
        c = (c + (a ^ (a >> 59)) * ((b ^ (b >> 67)) | 1)) & MASK128
        c = rotl128(c, be)
        b = (b + (c ^ (c >> 53)) * ((a ^ (a >> 73)) | 1)) & MASK128
        b = rotl128(b, ga)
        a ^= b ^ c
        a, b, c = b, c, a
    return a, b, c


def triskelion384_inv(a: int, b: int, c: int, rounds: int = 15) -> tuple[int, int, int]:
    for r in reversed(range(rounds)):
        al, be, ga = ROTS384[r % 3]
        rc = ((r + 1) * PHI128) & MASK128
        a, b, c = c, a, b
        a ^= b ^ c
        b = rotr128(b, ga)
        b = (b - (c ^ (c >> 53)) * ((a ^ (a >> 73)) | 1)) & MASK128
        c = rotr128(c, be)
        c = (c - (a ^ (a >> 59)) * ((b ^ (b >> 67)) | 1)) & MASK128
        a ^= rotl128(c, al)
        a = (a - b - rc) & MASK128
    return a, b, c


def _sponge384_init(key: bytes, nonce: bytes) -> tuple[int, int, int, int, int]:
    if len(key) != 32 or len(nonce) != 16:
        raise ValueError("Triskelion-384-AEAD requires a 32-byte key and 16-byte nonce")
    k0 = int.from_bytes(key[:16], "little")
    k1 = int.from_bytes(key[16:], "little")
    n0 = int.from_bytes(nonce, "little")
    a, b, c = triskelion384_fwd(IV384 ^ n0, k0, k1, 15)
    return a, b ^ k0, c ^ k1, k0, k1


def _absorb_ad384(a: int, b: int, c: int, ad: bytes) -> tuple[int, int, int]:
    if ad:
        padded = ad + b"\x80" + b"\x00" * ((15 - (len(ad) % 16)) % 16)
        for i in range(0, len(padded), 16):
            a ^= int.from_bytes(padded[i:i + 16], "little")
            a, b, c = triskelion384_fwd(a, b, c, 9)
    return a, b, c ^ 1


def aead384_encrypt(key: bytes, plaintext: bytes, ad: bytes = b"",
                    nonce: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    if nonce is None:
        nonce = os.urandom(16)
    a, b, c, k0, k1 = _sponge384_init(key, nonce)
    a, b, c = _absorb_ad384(a, b, c, ad)

    ct = bytearray()
    full = (len(plaintext) // 16) * 16
    for i in range(0, full, 16):
        a ^= int.from_bytes(plaintext[i:i + 16], "little")
        ct.extend(a.to_bytes(16, "little"))
        a, b, c = triskelion384_fwd(a, b, c, 9)

    rate = bytearray(a.to_bytes(16, "little"))
    rem = plaintext[full:]
    for j, byte in enumerate(rem):
        rate[j] ^= byte
        ct.append(rate[j])
    rate[len(rem)] ^= 0x80
    a = int.from_bytes(rate, "little")

    a, b, c = triskelion384_fwd(a, b ^ k0, c ^ k1, 15)
    tag = (b ^ k0).to_bytes(16, "little") + (c ^ k1).to_bytes(16, "little")
    return nonce, bytes(ct), tag


def aead384_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes,
                    ad: bytes = b"") -> bytes:
    a, b, c, k0, k1 = _sponge384_init(key, nonce)
    a, b, c = _absorb_ad384(a, b, c, ad)

    pt = bytearray()
    full = (len(ciphertext) // 16) * 16
    for i in range(0, full, 16):
        cblk = int.from_bytes(ciphertext[i:i + 16], "little")
        pt.extend((a ^ cblk).to_bytes(16, "little"))
        a = cblk
        a, b, c = triskelion384_fwd(a, b, c, 9)

    rate = bytearray(a.to_bytes(16, "little"))
    rem = ciphertext[full:]
    for j, cbyte in enumerate(rem):
        pt.append(rate[j] ^ cbyte)
        rate[j] = cbyte
    rate[len(rem)] ^= 0x80
    a = int.from_bytes(rate, "little")

    a, b, c = triskelion384_fwd(a, b ^ k0, c ^ k1, 15)
    expected = (b ^ k0).to_bytes(16, "little") + (c ^ k1).to_bytes(16, "little")
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Authentication failed: tampered ciphertext, nonce, or AD")
    return bytes(pt)


if __name__ == "__main__":
    rng = random.Random(384)
    for _ in range(5000):
        s = tuple(rng.getrandbits(128) for _ in range(3))
        assert triskelion384_inv(*triskelion384_fwd(*s, 15), 15) == s
    print("[PASS] Triskelion-384 exact bijection verified on 5,000 random states")

    key = os.urandom(32)
    msg = b"Triskelion-384 exploratory Duplex Sponge test!"
    n1, ct1, t1 = aead384_encrypt(key, msg, ad=b"hdr-384")
    n2, ct2, t2 = aead384_encrypt(key, msg, ad=b"hdr-384")
    assert aead384_decrypt(key, n1, ct1, t1, ad=b"hdr-384") == msg
    assert aead384_decrypt(key, n2, ct2, t2, ad=b"hdr-384") == msg
    flips = sum((x ^ y).bit_count() for x, y in zip(ct1 + t1, ct2 + t2))
    total = 8 * len(ct1 + t1)
    print(f"[INFO] Fresh-nonce difference: {flips}/{total} bits ({100*flips/total:.1f}%) | Tag: {t1.hex()[:32]}...")