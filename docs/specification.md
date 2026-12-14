# Triskelion-192 specification

This document is the implementation-oriented specification for the 192-bit
Triskelion experimental permutation and its duplex AEAD mode. The byte and
word order below is normative for files in this repository.

## Warning

Triskelion is an original, unaudited design. Avalanche tests, test vectors,
invertibility checks, and statistical probes do not establish cryptographic
security. Do not use this implementation to protect real data.

## Permutation

The state is three 64-bit words `(A, B, C)`. All addition, subtraction, and
multiplication are modulo `2^64`; XOR, OR, and logical right shifts act on the
individual 64-bit words.

Constants:

```text
PHI = 0x9e3779b97f4a7c15
IV  = 0x545249534b313932

rotation[round mod 3] =
    (13, 29, 43)
    (17, 37, 53)
    (19, 41, 59)
```

For each zero-based round `r`, with rotation triple `(alpha, beta, gamma)`:

```text
A  = A + B + ((r + 1) * PHI)
A  = A XOR ROTL64(C, alpha)
C  = C + ((A XOR (A >> 29)) * ((B XOR (B >> 33)) OR 1))
C  = ROTL64(C, beta)
B  = B + ((C XOR (C >> 27)) * ((A XOR (A >> 37)) OR 1))
B  = ROTL64(B, gamma)
A  = A XOR B XOR C
(A, B, C) = (B, C, A)
```

Every operation is invertible. The inverse implementation in
[triskelion192.c](../c/src/triskelion192.c) is the executable inverse specification.

## AEAD wire format

Triskelion-192 uses:

- 16-byte key
- 16-byte nonce
- 16-byte tag
- 8-byte rate
- little-endian encoding
- no version byte, key identifier, or length fields in the wire format

Initialization:

```text
K  = K0 || K1
N  = N0 || N1
S  = P12(IV XOR N0, K0, K1)
S  = P12(A XOR N1, B, C)
(B, C) = (B XOR K0, C XOR K1)
```

Associated data is padded only when non-empty by appending `0x80` and zeroes to
an 8-byte boundary. Each padded block is XORed into `A` and followed by `P8`.
The capacity word `C` is then XORed with `1` to separate AD from payload.

Full 8-byte plaintext blocks are XORed into the rate word `A`; that word
becomes the ciphertext block, then the state is advanced with `P8`. A final
partial block uses bytewise stream XOR and overwrites the used rate bytes with
ciphertext. The next byte receives the `0x80` padding bit. The same padding
step is performed for an empty final block.

Finalization is:

```text
S = P12(A, B XOR K0, C XOR K1)
T = (B XOR K0) || (C XOR K1)
```

The ciphertext length equals the plaintext length; the tag is emitted
separately.

## Fixed version-1 vector

```text
key        = 000102030405060708090a0b0c0d0e0f
nonce      = 0f0e0d0c0b0a09080706050403020100
ad         = ASCII("header:triskelion-192")
plaintext  = ASCII("Triskelion-192 Duplex Sponge AEAD test vector!")
ciphertext = db8bba25c31920dae0ebdba4dfa2a793
             c80d880589beed2c669fa31bdffb9481
             af7e7661089f34d896b3d5efec52
tag        = 3733fb61f413d1eb3b79a506549f5cb1
```

Any specification or implementation change that changes this vector is a
version change, not a compatible bug fix.
