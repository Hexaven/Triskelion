# Triskelion

![Triskelion implementation overview](docs/triskelion-overview.svg)

Triskelion is an experimental 192-bit/384-bit permutation and duplex
authenticated-encryption construction. This repository contains a portable
C99 implementation, Python reference/experimental models, a Rust 192-bit
implementation, and a scaled SMT audit.

> **Security warning:** this is original, unaudited cryptography. It is not a
> replacement for AES-GCM, ChaCha20-Poly1305, or Ascon and must not protect
> production data. "Post-quantum" is not claimed for the implementation.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option. This is expressed as the SPDX identifier
`MIT OR Apache-2.0`.

## Build

Requirements: CMake 3.16+ and a C99 compiler.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

This builds:

- `triskelion192`: static C99 library
- `triskelion192` executable: self-test, benchmark, and binary stream utility
- `triskelion192_tests`: deterministic C conformance tests

The same C targets can be built with XMake:

```sh
xmake config
xmake
xmake run triskelion192_tests
```

## Repository layout

```text
c/                  C library, public header, CLI, and CMake package config
python/reference/   readability-oriented Triskelion-192 reference
python/experimental/ Triskelion-384 exploration
rust/               dependency-free Rust library and CLI
tests/c/            C conformance tests
tools/audit/        scaled Z3 differential audit
docs/               protocol specification
.github/            CI, security policy, and contributor guide
```

## Implementation status

| Surface | 192-bit | 384-bit | Status |
| --- | :---: | :---: | --- |
| C library | Yes | Yes | Strict C99 build and tests |
| Python model | Yes | Yes | Reference and exploratory AEAD |
| Rust library | Yes | Yes | Dependency-free implementation |
| Fixed AEAD vector | Yes | Yes | C/Python/Rust cross-implementation target |
| Independent cryptanalysis | No | No | Not production-ready |

The CMake install rules export the `triskelion::triskelion192` target and the
public [triskelion192.h](c/include/triskelion192.h) header.

## Build and run the Rust version

The dependency-free Rust library and self-test CLI live in `rust/`:

```sh
cargo test --manifest-path rust/Cargo.toml
cargo run --manifest-path rust/Cargo.toml
```

## Use the C library

```c
#include <triskelion192.h>

uint8_t ciphertext[plaintext_length];
uint8_t tag[TRISKELION192_TAG_SIZE];

triskelion192_aead_encrypt(
    key, nonce, associated_data, associated_data_length,
    plaintext, plaintext_length, ciphertext, tag);

int status = triskelion192_aead_decrypt(
    key, nonce, associated_data, associated_data_length,
    ciphertext, plaintext_length, tag, plaintext);
```

Only consume `plaintext` after `status == TRISKELION192_OK`. On authentication
failure, the library zeroes `ciphertext_length` output bytes and returns
`TRISKELION192_AUTH_FAILED`. The caller's plaintext buffer is not populated
until the tag has authenticated.

## Required caller behavior

- A key and nonce pair must never be reused for two messages.
- Generate nonces with a collision-resistant randomness source or a proven
  unique-counter scheme.
- Keep keys secret and authenticate the associated-data encoding policy.
- Store the tag alongside ciphertext; ciphertext alone is not authenticated.
- Validate non-null pointers required by each non-zero buffer length.
- Do not use the 384-bit implementation as a hardened production primitive.

Input and output buffers may be the same object for exact in-place AEAD, but
partially overlapping buffers are unsupported.

## Review artifacts

- [Specification and fixed vector](docs/specification.md)
- [Security scope and limitations](.github/SECURITY.md)
- [Contributor checks](.github/CONTRIBUTING.md)
- [C conformance tests](tests/c/triskelion192_tests.c)
- [Scaled SMT audit](tools/audit/triskelion_z3_audit.py)
- [Python reference](python/reference/triskelion192.py)
- [Changelog](CHANGELOG.md)
- [Release process](.github/RELEASING.md)

The audit currently checks the current v3 design in a 16-bit reduced model.
The known v1/v2 flaws are optional historical regressions, requested with
`--historical-regressions`; they are useful to ensure the audit itself can
detect old mistakes, not substitutes for testing Triskelion-192 or 384.

## Python reference

The 192-bit Python file is an independent readability-oriented reference, not
a production API. The 384-bit implementation is explicitly exploratory and is
tested separately.

## Project status

The implementation is moving toward reproducible, reviewable engineering, but
algorithm security remains unestablished. Review priorities are differential
and linear bounds, algebraic attacks, keyed-sponge security bounds, side-channel
behavior, nonce-misuse behavior, and independent implementation verification.
