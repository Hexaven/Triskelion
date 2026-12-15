# Triskelion

<div align="center">

[![Triskelion 3D visualizer](assets/triskelion-readme.webp)](https://hexaven.github.io/Triskelion/visualizer/)

[Open the live visualizer](https://hexaven.github.io/Triskelion/visualizer/) ·
[View the project website](https://hexaven.github.io/Triskelion/) ·
[View the full animation](assets/triskelion-loop.gif) ·
[Architecture diagram](#architecture-overview)

</div>

Triskelion is an experimental family of $C_3$-symmetric integer permutations
and duplex authenticated-encryption constructions. The repository contains
Triskelion-192 and Triskelion-384 implementations in C99 and Python, plus
dependency-free Rust implementations and a bounded full-width SMT audit.

> **Security warning:** this is original, unaudited cryptography. It is not a
> replacement for AES-GCM, ChaCha20-Poly1305, or Ascon and must not protect
> production data. "Post-quantum" is not claimed for the implementation.

This is **protocol format version 1**, published as repository/package release
**0.1.3**. The protocol version identifies the specified permutation and AEAD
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

The visualizer preserves a single $(2,3)$-torus trefoil curve, arranged
symmetrically through three spiral eyes. It is a $C_3$-symmetric Euclidean
geometric synthesis intended to communicate the three-arm design motif. It
is not presented as a literal topological embedding of Ghys's theorem or as
evidence for cryptographic security.

Triskelion operates exclusively on discrete modular integers. Its state space is
$(\mathbb{Z}/2^{64}\mathbb{Z})^3$ for Triskelion-192 and
$(\mathbb{Z}/2^{128}\mathbb{Z})^3$ for Triskelion-384. Its security must be
assessed through discrete symmetric cryptanalysis—not continuous chaos, knot
geometry, or visual symmetry.

## Current specifications

| Parameter | Triskelion-192 | Triskelion-384 |
| --- | --- | --- |
| Internal state | 192 bits: $3 \times 64$ bits | 384 bits: $3 \times 128$ bits |
| Rate / capacity | 64 / 128 bits | 128 / 256 bits |
| Key / nonce / tag | 128 / 128 / 128 bits | 256 / 128 / 256 bits |
| Init/final rounds / data rounds | 12 / 8 | 15 / 9 |
| Lookup tables | None | None |
| Implementations | C, Python, Rust | C, Python, Rust |
| Security status | Unaudited experiment | Unaudited experiment |

## License

- **Code and software documentation** (all implementation, tests, examples,
  tools, and visualization sources outside `paper/`): Dual-licensed under
  [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
- **Paper and figures** (`paper/`): Licensed under
  [CC-BY-4.0](paper/LICENSE).

The code license is expressed as the SPDX identifier `MIT OR Apache-2.0`.
The paper license uses the SPDX identifier `CC-BY-4.0`.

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

## Run matrix

| Goal | Command |
| --- | --- |
| Build and run all C tests | `xmake test` |
| Benchmark Triskelion-192 permutation | `xmake run triskelion192_cli --benchmark` |
| Benchmark Triskelion-192 AEAD | `xmake run triskelion192_cli --benchmark-aead` |
| Benchmark 192 payload matrix | `xmake run triskelion192_bench` |
| Benchmark 384 payload matrix | `xmake run triskelion384_bench` |
| Run Triskelion-192 C self-test | `xmake run triskelion192_cli --self-test` |
| Run Python 192 fixed vector | `python python/reference/triskelion192.py` |
| Run Python 384 fixed vector | `python python/reference/triskelion384.py` |
| Run Python 192/384 regression suite | `python -m unittest discover -s tests/python -v` |
| Run Rust 192/384 tests | `cargo test --manifest-path rust/Cargo.toml` |
| Run Rust 192/384 CLI demo | `cargo run --manifest-path rust/Cargo.toml` |
| Check C/Python/Rust vector agreement | See [Reproduce the checks](#reproduce-the-checks) |

## Repository layout

```text
c/                  C libraries, public headers, CLI, and CMake package config
python/reference/   readability-oriented Triskelion-192 and 384 references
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
| Python model | Yes | Yes | Reference AEAD implementations |
| Rust library | Yes | Yes | Dependency-free implementation |
| Fixed AEAD vector | Yes | Yes | C/Python/Rust cross-implementation target |
| Independent cryptanalysis | No | No | Not production-ready |

## What makes Triskelion different

Triskelion is a **candidate symmetric design**, not a replacement claim for
standard cryptography. It is distinct in how it is constructed:

| Area | Triskelion approach | Established alternatives |
| --- | --- | --- |
| Cryptographic family | Integer permutation plus duplex AEAD | AES-GCM uses a block cipher; ChaCha20-Poly1305 combines a stream cipher and MAC; Ascon uses a 320-bit sponge |
| Nonlinearity | Modular addition, XOR, rotations, shifts, and integer multiplication | AES uses S-box structure; ChaCha uses ARX; Ascon uses its published substitution and diffusion layers |
| State shape | Three equal arms: $3 \times 64$-bit or $3 \times 128$-bit | AES is block-oriented; ChaCha uses a 512-bit matrix; Ascon uses five 64-bit words |
| C implementation | Small table-free integer implementation | Standards often benefit from mature hardware instructions, vectorized code, or hardened software |
| Asymmetric dependency | None: it is symmetric-only | RSA/ECC provide key establishment and signatures, not bulk data AEAD |
| Evidence level | Reproducible implementations and bounded tests; independent review still needed | Extensive standardization, deployment, and public cryptanalysis |

Its uniqueness is architectural, not a proof of strength. Triskelion’s value
for the current release is as a reproducible research option with:

- exact, table-free arithmetic and C/Python/Rust interoperability;
- explicit 192-bit and 384-bit variants;
- complete permutation, inverse, and AEAD specifications;
- fixed vectors, boundary/tamper tests, full-width SMT tooling, and C sanitizers;
- a clearly stated target for independent cryptanalysis.

Unlike RSA and ordinary elliptic-curve systems, Triskelion does not depend on
factoring or discrete-logarithm hardness. It still needs its own cryptanalysis,
and a symmetric bulk cipher does not replace asymmetric key exchange,
certificates, or signatures. It therefore should not be described as “quantum
safe,” but it is a distinct symmetric research candidate whose behavior can be
studied independently if factoring and ECC assumptions change.

The CMake install rules export `triskelion::triskelion192` and
`triskelion::triskelion384`, along with
[triskelion192.h](c/include/triskelion192.h) and
[triskelion384.h](c/include/triskelion384.h).

An external CMake consumer can load the installed package with:

```cmake
find_package(triskelion 0.1 REQUIRED)
target_link_libraries(app PRIVATE
    triskelion::triskelion192
    triskelion::triskelion384
)
```

See [examples/cmake-consumer](examples/cmake-consumer) for a complete consumer.

## Build and run the Rust version

The dependency-free Rust library and self-test CLI live in `rust/`:

```sh
cargo test --manifest-path rust/Cargo.toml
cargo run --manifest-path rust/Cargo.toml
```

The Rust library is exposed as the `triskelion` crate. For a repository-local
consumer, use `triskelion = { path = "path/to/Triskelion/rust" }`; a complete
example is in [examples/rust-consumer](examples/rust-consumer).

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

The 384-bit API uses the same contract:

```c
#include <triskelion384.h>

uint8_t ciphertext[plaintext_length];
uint8_t tag[TRISKELION384_TAG_SIZE];

triskelion384_aead_encrypt(
    key, nonce, associated_data, associated_data_length,
    plaintext, plaintext_length, ciphertext, tag);

int status = triskelion384_aead_decrypt(
    key, nonce, associated_data, associated_data_length,
    ciphertext, plaintext_length, tag, plaintext);
```

## End-to-end usage

AEAD only encrypts and authenticates a single record. A complete application
must define how it stores the nonce, associated data, ciphertext length, and
tag. Triskelion does not parse a file format or manage keys for you.

Recommended research-record layout:

```text
protocol version | algorithm ID | nonce | ciphertext | tag
```

For this release, use `1` for the protocol version and separate algorithm IDs
for `Triskelion-192` and `Triskelion-384`. Authenticate the version, algorithm
ID, ciphertext length, and any other routing metadata as associated data. Keep
the key outside the record.

### 1. Obtain and store a key

- Generate 16 bytes for Triskelion-192 or 32 bytes for Triskelion-384 from a
  CSPRNG.
- Store the key in an appropriate key store or secret-management system.
- Keep distinct keys for independent applications, contexts, and algorithms.
- Do not store the key alongside ciphertext in the same record.

### 2. Create a nonce

- Triskelion-192 and Triskelion-384 use 16-byte nonces.
- A `(key, nonce)` pair must be unique across every encrypted record.
- Prefer a managed counter or a unique random 128-bit value with an explicit
  collision policy.
- The implementation does not detect nonce reuse.

### 3. Encrypt

Pass every field that must not be changed without detection as associated
data. The nonce is already bound by initialization, but application metadata
such as version, algorithm ID, sender identity, or ciphertext length is not
automatically serialized; the application must encode and authenticate it.

### 4. Store or transmit

Store or transmit the nonce, ciphertext, tag, and any encoding metadata
together. Validate the protocol version, algorithm ID, and all lengths before
allocating buffers or calling the library.

### 5. Decrypt

Decrypt into a private buffer and inspect the status before processing any
plaintext. On authentication failure, discard the record. Do not retry
different keys based on a public error; doing so may create an oracle.

## Complete C example

```c
#include <stdint.h>
#include <string.h>
#include <triskelion192.h>

int round_trip(const uint8_t key[TRISKELION192_KEY_SIZE],
               const uint8_t nonce[TRISKELION192_NONCE_SIZE]) {
    const uint8_t ad[] = {1, 0}; /* version 1, application ID 0 for Triskelion-192 */
    const uint8_t plaintext[] = "research record";
    const size_t length = sizeof(plaintext) - 1u;
    uint8_t ciphertext[sizeof(plaintext) - 1u];
    uint8_t recovered[sizeof(plaintext) - 1u];
    uint8_t tag[TRISKELION192_TAG_SIZE];

    triskelion192_aead_encrypt(
        key, nonce, ad, sizeof(ad),
        plaintext, length, ciphertext, tag);

    int result = triskelion192_aead_decrypt(
        key, nonce, ad, sizeof(ad),
        ciphertext, length, tag, recovered);
    if (result != TRISKELION192_OK) return 1;
    return memcmp(recovered, plaintext, length) != 0;
}
```

For Triskelion-384, use `triskelion384.h`, the 32-byte key/tag constants, and
the matching `triskelion384_aead_*` calls.

## Complete Python example

```python
import os

from python.reference.triskelion192 import aead_encrypt, aead_decrypt

key = os.urandom(16)
associated_data = bytes((1, 0))  # version 1, application ID 0 for Triskelion-192
plaintext = b"research record"

nonce, ciphertext, tag = aead_encrypt(
    key, plaintext, associated_data
)
recovered = aead_decrypt(
    key, nonce, ciphertext, tag, associated_data
)
assert recovered == plaintext
```

For Triskelion-384, import
`python.reference.triskelion384.aead384_encrypt` and
`aead384_decrypt`, then use a 32-byte key.

## Complete Rust example

```rust
use triskelion::triskelion384;

fn round_trip(key: &[u8; 32], nonce: &[u8; 16]) -> Result<Vec<u8>, triskelion384::AuthError> {
    let associated_data = [1, 2];
    let plaintext = b"research record";
    let (ciphertext, tag) =
        triskelion384::encrypt(key, nonce, &associated_data, plaintext)?;
    triskelion384::decrypt(key, nonce, &associated_data, &ciphertext, &tag)
}
```

In this example byte `2` is an application-defined ID for Triskelion-384 and
byte `1` is the record format version. They are deliberately application data;
Triskelion does not define a universal wire container.

> The examples demonstrate the API and cross-language record flow. They do not
> supply a secure key store, nonce database, key rotation, transport protocol,
> replay protection, or independent cryptographic assurance.

## Python and Rust examples

Python:

```python
from python.reference.triskelion192 import aead_encrypt, aead_decrypt

nonce, ciphertext, tag = aead_encrypt(key, plaintext, ad)
recovered = aead_decrypt(key, nonce, ciphertext, tag, ad)
```

Rust:

```rust
use triskelion::triskelion384;

let (ciphertext, tag) =
    triskelion384::encrypt(&key, &nonce, &associated_data, &plaintext)?;
let recovered =
    triskelion384::decrypt(&key, &nonce, &associated_data, &ciphertext, &tag)?;
```

The Rust crate intentionally exposes byte slices, fixed-size tags, and explicit
errors rather than silently choosing or reusing nonces.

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
- [Benchmark methodology and local reference matrix](docs/BENCHMARKS.md)
- [Open cryptanalysis challenge text](docs/OPEN_CRYPTOANALYSIS_CHALLENGE.md)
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

## Performance and strength testing

Measure only like with like:

- permutation state throughput is not AEAD throughput;
- compare optimized release builds on the same CPU, compiler, and payload size;
- pin or report CPU model, architecture, frequency policy, compiler version,
  flags, and process affinity;
- repeat runs and report medians, not a single best number;
- use bytes processed, not output block count, for AEAD comparisons.

Useful engineering checks include:

```sh
xmake config -m release
xmake
xmake run triskelion192_cli --benchmark
xmake run triskelion192_cli --benchmark-aead
xmake run triskelion192_bench
xmake run triskelion384_bench
xmake run triskelion192_cli --stream 4 | RNG_test stdin64 -tlmax 1GB
```

`PractRand`/statistical output, avalanche metrics, and throughput only detect
some implementation or diffusion failures. They do not compare cryptographic
strength. AES-GCM, ChaCha20-Poly1305, and Ascon currently have much stronger
engineering maturity, hardware/software ecosystem support, published
cryptanalysis, and deployment history.

Triskelion-384's 64-by-64-to-128 multiply uses `__int128` on capable GCC/Clang
targets and `_umul128` on MSVC x64, with a portable C99 fallback. Compare the
selected target locally rather than assuming a fixed speedup:

```sh
xmake f -c -m release -y
xmake
xmake run triskelion384_bench

xmake f -c -m release --portable-384-mul=y -y
xmake
xmake run triskelion384_bench
```

On the current MSVC x64 release machine, repeated explicitly optimized runs
measured 277.4–280.0 MiB/s (10.0–10.1 cycles/byte) for raw P15 with
`_umul128`, versus 210.5–213.4 MiB/s (13.1–13.2 cycles/byte) for portable
C99. In the common 4096-byte matrix run, AEAD encryption measured 143.3 MiB/s
(19.4 cycles/byte) versus 109.8 MiB/s (25.3 cycles/byte), while valid
authenticate-first decryption measured 71.6 MiB/s (38.9 cycles/byte) versus
55.7 MiB/s (50.0 cycles/byte). These are local
single-runner measurements, not cross-platform claims; CMake and XMake release
builds explicitly enable optimization.

The payload-size matrix is documented in
[docs/BENCHMARKS.md](docs/BENCHMARKS.md). At 4 KiB and 64 KiB, decryption is
approximately 0.49–0.51× encryption throughput for both variants, matching
the authenticate-first two-pass C decrypt design.

The current optimized C path has no helper calls inside the P15 round body on
MSVC x64: 128-bit helpers are inlined and the native multiply emits hardware
`mul` instructions. Further gains are likely to require architecture-specific
parallelism, carefully benchmarked compiler options, or a dedicated optimized
384-bit implementation; they should not be inferred from source-level changes
alone.

### Quantum-security scope

No benchmark demonstrates post-quantum security. For symmetric primitives,
Grover-style key search is the common rough model, reducing ideal exhaustive
search from about $2^k$ to $2^{k/2}$ operations. That gives:

- Triskelion-192: 128-bit key, but an unaudited design with a 128-bit capacity;
- Triskelion-384: 256-bit key and 256-bit capacity.

Those parameter sizes do not prove a quantum security level. Triskelion has no
third-party cryptanalysis, quantum model, or security-reduction result, and
should not be deployed as a response to quantum risk. For real systems today,
use standards selected for the threat model: AES-256 or ChaCha20-Poly1305 for
classical symmetric encryption, and standardized post-quantum key-establishment
or signature schemes such as ML-KEM or ML-DSA where asymmetric cryptography is
the exposed surface.

## Python reference

The Python files are independent readability-oriented references, not
production APIs. Both include fixed vectors, inverse checks, boundary-length
coverage, and authentication-failure tests. The shared KATs are used to check
agreement across C, Python, and Rust.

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

This is a reproducible **0.1.3 research release**, not a completed security
evaluation. The current release includes C/Python/Rust implementations for
both variants, deterministic cross-language vectors, CMake/XMake packaging,
sanitizer and static-analysis CI, bounded full-width SMT tooling, and the
interactive visualizer.

The following are intentionally not claimed yet:

- independent peer-reviewed cryptanalysis;
- exhaustive SMT/MILP/SAT security bounds for production round counts;
- formal proofs for the AEAD mode or side-channel behavior;
- dedicated long-running fuzz campaigns and corpus minimization;
- cross-architecture benchmark tables or cycles/byte claims;
- proof-level, end-to-end verification of the complete C AEAD implementations.

The CI configuration checks strict warnings across Windows, macOS, and Linux;
debug/release builds; AddressSanitizer and UndefinedBehaviorSanitizer; Clang
static analysis; installed-package consumption; and the C/Python/Rust test
matrix. These are machine-checked engineering measures, not a replacement for
independent cryptanalysis or a proof-carrying formal C model.

### Post-0.1.3 research milestones

1. Obtain full-round differential, linear, and algebraic bounds.
2. Add sustained fuzzing and minimized regression corpora.
3. Publish reproducible CPU/compiler benchmark tables.
4. Build a proof-level formal model for the permutation and AEAD mode.
5. Seek independent cryptographic and side-channel review.

---

## Author & Support

Built by **[Hexaven (Sean Mullins)](https://github.com/Hexaven)**. I'm currently
open to full-time roles and contract work in embedded and hardware engineering,
low-level C and Rust, systems, networking, and applied security.

- **Identity:** [ORCID 0009-0003-1101-4221](https://orcid.org/0009-0003-1101-4221)
- **Contact:** [Sean.Mullins.Tech@gmail.com](mailto:Sean.Mullins.Tech@gmail.com) ·
  [LinkedIn](https://www.linkedin.com/in/sean-mullins-192459167/)
- **Support the research:** If the implementations, audit tooling, or visualizer
  are useful, you can support further development through
  [GitHub Sponsors](https://github.com/sponsors/Hexaven).
