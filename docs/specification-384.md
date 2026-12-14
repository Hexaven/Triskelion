# Triskelion-384 specification

This is the normative implementation specification for the Triskelion-384
experimental permutation and duplex AEAD mode.

## Warning

Triskelion-384 is unaudited research code. Its 256-bit key and 256-bit hidden
capacity do not establish production or post-quantum security.

## Permutation

The state is three 128-bit words `(A, B, C)`. All arithmetic is modulo
`2^128`; byte and word conversions use little-endian order.

Constants:

```text
PHI128 = 0x9e3779b97f4a7c15f39cc0605cedc835
IV384  = 0x545249534b454c494f4e3338345f5633

rotation[round mod 3] =
    (23, 53, 89)
    (29, 61, 97)
    (37, 71, 107)
```

For zero-based round `r`, with rotation triple `(alpha, beta, gamma)`:

```text
A = A + B + ((r + 1) * PHI128)
A = A XOR ROTL128(C, alpha)
C = C + ((A XOR (A >> 59)) * ((B XOR (B >> 67)) OR 1))
C = ROTL128(C, beta)
B = B + ((C XOR (C >> 53)) * ((A XOR (A >> 73)) OR 1))
B = ROTL128(B, gamma)
A = A XOR B XOR C
(A, B, C) = (B, C, A)
```

## AEAD wire format

- 32-byte key `K0 || K1`
- 16-byte nonce
- 32-byte tag
- 16-byte rate
- little-endian encoding

Initialization:

```text
S = P15(IV384 XOR N, K0, K1)
(B, C) = (B XOR K0, C XOR K1)
```

Non-empty associated data is padded with `0x80` and zeroes to a 16-byte
boundary. Each block is XORed into `A` and followed by `P9`. The state then
applies the domain separator `C = C XOR 1`.

Full plaintext blocks are processed 16 bytes at a time with `P9`. A final
partial block uses bytewise stream XOR, replaces the used rate bytes with
ciphertext, and applies `0x80` at the next byte. Empty final blocks apply the
same padding step at byte zero.

Finalization:

```text
S = P15(A, B XOR K0, C XOR K1)
T = (B XOR K0) || (C XOR K1)
```

## Fixed version-1 vector

```text
key        = 000102030405060708090a0b0c0d0e0f
             101112131415161718191a1b1c1d1e1f
nonce      = 0f0e0d0c0b0a09080706050403020100
ad         = ASCII("header:triskelion-384")
plaintext  = ASCII("Triskelion-384 exploratory AEAD test vector!")
ciphertext = c8fc86a82af2605c6b8e6684a94ef85c
             025576587f158523f4d876cb9bcbab1d
             9c62a0fd9b456d9a219da5ca
tag        = f40d0df8fd1603213266b044ed83b148
             ebbe205d1f35512aa07f9f55701b618f
```

Changing any value that changes this vector requires a deliberate protocol
version change rather than a patch-level release.
