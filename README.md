# Triskelion

<div align="center">

[![Triskelion 3D visualizer](assets/triskelion-readme.webp)](assets/triskelion-loop.gif)

[Open the visualizer source](visualizer/index.html) ·
[View the full animation](assets/triskelion-loop.gif) ·
[Architecture diagram](#architecture-overview)

</div>

Triskelion is an experimental family of \(C_3\)-symmetric integer permutations
and duplex authenticated-encryption constructions. The repository contains
Triskelion-192 and Triskelion-384 implementations in C99 and Python, plus
dependency-free Rust implementations and a bounded full-width SMT audit.

> **Security warning:** this is original, unaudited cryptography. It is not a
> replacement for AES-GCM, ChaCha20-Poly1305, or Ascon and must not protect
> production data. "Post-quantum" is not claimed for the implementation.

This is **protocol format version 1**, published as repository/package release
**0.1.0**. The protocol version identifies the specified permutation and AEAD
format; the semantic package version identifies the software release.

## Architecture overview

The geometric language below is design inspiration, not a security argument.
Cryptographic review must focus on the exact integer specification, attack
work, and reproducible implementations.

```mermaid
flowchart LR
    subgraph Design["Design inspiration"]
        direction TB
        D1["Three symmetric arms"]
        D2["Stretch · couple · fold"]
        D3["120° arm rotation"]
        D1 --- D2 --- D3
    end

    subgraph Permutation["Current permutation family"]
        direction TB
        P1["192-bit: 3 × 64-bit words<br/>384-bit: 3 × 128-bit words"]
        P2["Pre-mix + rotated Arm C injection"]
        P3["Two asymmetric multiplication hubs"]
        P4["Cross-arm XOR + (B, C, A) swap"]
        P1 --> P2 --> P3 --> P4
    end

    subgraph AEAD["Duplex AEAD mode"]
        direction TB
        A1["192: 64-bit rate / 128-bit capacity<br/>384: 128-bit rate / 256-bit capacity"]
        A2["Absorb key, nonce, and AD"]
        A3["Duplex encrypt or decrypt payload"]
        A4["Authenticate before releasing plaintext"]
        A1 --> A2 --> A3 --> A4
    end

    Design -->|"exact modular integer operations"| Permutation
    Permutation -->|"wrap with sponge mode"| AEAD
```

### Mathematical scope

The visualizer preserves a single \((2,3)\)-torus trefoil curve, arranged
symmetrically through three spiral eyes. It is a \(C_3\)-symmetric Euclidean
geometric synthesis intended to communicate the three-arm design motif. It
is not presented as a literal topological embedding of Ghys's theorem or as
evidence for cryptographic security.

Triskelion itself operates only on discrete modular integers:
\((\mathbb{Z}/2^{64}\mathbb{Z})^3\) for Triskelion-192 and
\((\mathbb{Z}/2^{128}\mathbb{Z})^3\) for Triskelion-384. Its security must be
established through discrete symmetric cryptanalysis, not continuous chaos,
knot geometry, or visual symmetry.

## Current specifications

| Parameter | Triskelion-192 | Triskelion-384 |
| --- | --- | --- |
| Internal state | 192 bits: \(3 \times 64\) bits | 384 bits: \(3 \times 128\) bits |
| Rate / capacity | 64 / 128 bits | 128 / 256 bits |
| Key / nonce / tag | 128 / 128 / 128 bits | 256 / 128 / 256 bits |
| Init/final rounds / data rounds | 12 / 8 | 15 / 9 |
| Lookup tables | None | None |
| Implementations | C, Python, Rust | C, Python, Rust |
| Security status | Unaudited experiment | Unaudited experiment |

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option. This is expressed as the SPDX identifier
`MIT OR Apache-2.0`.

## Build

Requirements: CMake 3.16+ and a C99 compiler, or XMake.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

This builds:

- `triskelion192`: static Triskelion-192 C99 library
- `triskelion384`: static Triskelion-384 C99 library
- `triskelion192` executable: self-test, benchmark, and binary stream utility
- `triskelion192_tests`: deterministic C conformance tests
- `triskelion384_tests`: deterministic C conformance tests

The same C targets can be built with XMake:

```sh
xmake config
xmake
xmake test
xmake run triskelion192_cli --self-test
```

## Repository layout

```text
c/                  C libraries, public headers, CLI, and CMake package config
python/reference/   readability-oriented Triskelion-192 reference
python/experimental/ Triskelion-384 exploration
rust/               dependency-free Rust library and CLI
tests/c/            C conformance tests
tools/audit/        full-width Triskelion-192/384 Z3 audit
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

The CMake install rules export `triskelion::triskelion192` and
`triskelion::triskelion384`, along with
[triskelion192.h](c/include/triskelion192.h) and
[triskelion384.h](c/include/triskelion384.h).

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

- [Triskelion-192 specification and fixed vector](docs/specification.md)
- [Triskelion-384 specification and fixed vector](docs/specification-384.md)
- [Security scope and limitations](.github/SECURITY.md)
- [Contributor checks](.github/CONTRIBUTING.md)
- [C conformance tests](tests/c/triskelion192_tests.c)
- [Triskelion-384 C conformance tests](tests/c/triskelion384_tests.c)
- [Full-width SMT audit](tools/audit/triskelion_z3_audit.py)
- [Python reference](python/reference/triskelion192.py)
- [Changelog](CHANGELOG.md)
- [Release process](.github/RELEASING.md)

The audit models the current 64-bit Triskelion-192 and 128-bit Triskelion-384
round functions at their shipped widths. It is bounded by timeout and profile:
solver timeouts are reported as inconclusive, and SAT results are witnesses for
the stated rounds and constraints—not proofs of whole-AEAD security.

## Reproduce the checks

```sh
python -W error -m unittest discover -s tests/python -v
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path rust/Cargo.toml
python tools/audit/triskelion_z3_audit.py --primitive all --profile smoke
```

Audit only one primitive or run the slower bounded two-round profile:

```sh
python tools/audit/triskelion_z3_audit.py \
  --primitive 384 \
  --profile full \
  --timeout-ms 60000
```

The Triskelion-192 CLI can emit little-endian reduced-round output for
statistical tooling:

```sh
xmake run triskelion192_cli --stream 4 > triskelion192-stream.bin
```

Passing a statistical stream test does not establish cryptographic security.

## Python reference

The 192-bit Python file is an independent readability-oriented reference, not
a production API. The 384-bit Python model is also unaudited, but now has the
same fixed-vector, inverse, boundary, and tamper coverage as the C and Rust
implementations.

## Open cryptanalysis work

Independent analysis of the current Triskelion-192 and Triskelion-384 designs
is welcome, particularly:

- reproducible reduced-round differential or linear trails;
- SAT, SMT, or MILP bounds on the full 64-bit and 128-bit permutations;
- rotational-XOR, algebraic, division-property, or integral analysis;
- keyed-duplex security bounds and nonce-misuse behavior;
- side-channel analysis and architecture-specific multiplication behavior;
- independent C, Python, and Rust implementations.

Please include inputs, round counts, assumptions, and a deterministic
reproduction. Follow the private reporting guidance in
[SECURITY.md](.github/SECURITY.md) for potentially exploitable findings.

## Project status

The implementation is moving toward reproducible, reviewable engineering, but
algorithm security remains unestablished. Review priorities are differential
and linear bounds, algebraic attacks, keyed-sponge security bounds, side-channel
behavior, nonce-misuse behavior, and independent implementation verification.

---

## Author & Support

Built by **[Hexaven (Sean Mullins)](https://github.com/Hexaven)**. I'm currently
open to full-time roles and contract work in embedded and hardware engineering,
low-level C and Rust, systems, networking, and applied security.

- **Contact:** [Sean.Mullins.Tech@gmail.com](mailto:Sean.Mullins.Tech@gmail.com) ·
  [LinkedIn](https://www.linkedin.com/in/sean-mullins-192459167/)
- **Support the research:** If the implementations, audit tooling, or visualizer
  are useful, you can support further development through
  [GitHub Sponsors](https://github.com/sponsors/Hexaven).
