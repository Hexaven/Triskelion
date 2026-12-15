# Benchmark methodology

The checked-in C benchmarks measure the Triskelion implementations themselves
with one output schema:

```text
BENCH,implementation,operation,bytes,iterations,seconds,mib_per_s,cycles_per_byte,sink
```

Payload sizes are 64 B, 256 B, 1 KiB, 4 KiB, and 64 KiB. Every AEAD size is
tested for encryption and decryption. A warm-up pass runs before each timed
section. The setup cost and per-call authentication/finalization cost are
therefore included naturally in the result for each payload size.

## Run

```sh
xmake config -c -m release -y
xmake
xmake run triskelion192_bench > bench192.csv
xmake run triskelion384_bench > bench384-native.csv
xmake run triskelion_multistream_bench > multistream.csv

xmake config -c -m release --portable-384-mul=y -y
xmake triskelion384_bench
xmake run triskelion384_bench > bench384-portable.csv
```

Optional common-harness OpenSSL adapters (AES-256-GCM and
ChaCha20-Poly1305, encryption and decryption):

```sh
cmake -S . -B build \
  -DCMAKE_BUILD_TYPE=Release \
  -DTRISKELION_BUILD_OPENSSL_BENCH=ON
cmake --build build
./build/openssl_bench > openssl.csv
```

Ascon is not included yet because there is no selected, version-pinned
implementation or maintained library dependency. Its adapter should be added
only after selecting a reviewed implementation with an explicit version.

On MSVC x64 the benchmark reports RDTSC cycles/byte. On other platforms it
reports elapsed-time throughput without a platform-specific cycles/byte value.

## Current local reference

This is a single-machine development baseline, not a cross-platform claim:

```text
Intel Core i7-13620H
Windows 11 Home 10.0.26300 x64
MSVC 19.44.35228
Release /O2 /Ob2 /Oi /DNDEBUG
```

### Triskelion-192

| Payload | Encrypt MiB/s | Decrypt MiB/s | Encrypt cpb | Decrypt cpb |
| ---: | ---: | ---: | ---: | ---: |
| 64 B | 113.2 | 56.9 | 24.6 | 49.0 |
| 256 B | 185.9 | 95.2 | 15.0 | 29.2 |
| 1 KiB | 222.5 | 111.9 | 12.5 | 24.9 |
| 4 KiB | 233.9 | 117.2 | 11.9 | 23.8 |
| 64 KiB | 237.1 | 118.7 | 11.7 | 23.4 |

### Triskelion-384 native `_umul128`

| Payload | Encrypt MiB/s | Decrypt MiB/s | Encrypt cpb | Decrypt cpb |
| ---: | ---: | ---: | ---: | ---: |
| 64 B | 63.6 | 34.2 | 43.8 | 81.5 |
| 256 B | 110.5 | 57.3 | 25.2 | 48.6 |
| 1 KiB | 135.8 | 68.8 | 20.5 | 40.4 |
| 4 KiB | 143.3 | 71.6 | 19.4 | 38.9 |
| 64 KiB | 144.8 | 72.5 | 19.2 | 38.4 |

### Triskelion-384 portable C99 limbs

| Payload | Encrypt MiB/s | Decrypt MiB/s | Encrypt cpb | Decrypt cpb |
| ---: | ---: | ---: | ---: | ---: |
| 64 B | 48.4 | 26.2 | 57.5 | 106.1 |
| 256 B | 84.8 | 43.9 | 32.9 | 63.4 |
| 1 KiB | 102.6 | 52.2 | 27.1 | 53.3 |
| 4 KiB | 109.8 | 55.7 | 25.3 | 50.0 |
| 64 KiB | 113.1 | 56.9 | 24.6 | 48.9 |

### Multi-stream reference

Eight independent 192 and 384 streams showed approximately the same aggregate
throughput as the single-stream path on the local MSVC x64 machine:

| Payload | 192 aggregate MiB/s | 384 aggregate MiB/s |
| ---: | ---: | ---: |
| 64 B | 119.7 | 62.5 |
| 256 B | 190.7 | 110.1 |
| 1 KiB | 221.4 | 134.3 |
| 4 KiB | 231.1 | 143.4 |

## Interpretation

- The two-pass authenticate-then-decrypt C design costs approximately 2x
  encryption time for valid messages. This is an intentional plaintext-release
  policy.
- Multi-stream results describe aggregate throughput for eight independent
  session states. They are not single-stream latency.
- Small messages are initialization/finalization dominated.
- The long-message ratio is more representative of per-block algorithm cost.
- These measurements do not establish cryptographic strength.
- OpenSSL AES-256-GCM and ChaCha20-Poly1305 adapters now use the same CSV
  schema. An Ascon adapter still requires a selected, pinned implementation.

## Decryption optimization status

The C decryption cost follows from the public API contract:

1. pass one authenticates ciphertext without writing caller plaintext;
2. pass two decrypts after the tag succeeds.

A conventional one-pass implementation can approximately match encryption
speed, but it writes unauthenticated plaintext into caller-visible memory and
is therefore a different security contract. It is not treated as an
optimization of the current API.

Other options require explicit design work:

- internal full-message buffering: one first pass but extra plaintext-sized
  allocation;
- chunked private buffering: bounded extra memory and delayed output;
- API callback: caller receives authenticated chunks only after whole-message
  validation;
- separate release mode: an explicitly named one-pass function with weaker
  plaintext-release semantics.

These alternatives should not be merged as undocumented speedups. A future
change needs an API/version decision plus new KAT and failure-side-effect tests.

## Comparison harness status

The CSV format is intentionally simple so equivalent implementation adapters
can emit the same fields. A future comparison harness should add:

- CPU, compiler, flags, OS, architecture, and timestamp metadata;
- repeated runs and reported median/minimum;
- an Ascon implementation adapter;
- encryption and decryption for all listed payload sizes;
- code size, stack use, and peak allocation measurements;
- ARM64 and constrained-device targets.

## Compiler and architecture coverage

GitHub Actions executes the C benchmark and footprint job with GCC and Clang on
Ubuntu and records `uname -m`, compiler version, and OpenSSL version. The
regular C correctness matrix still covers Windows, macOS, and Linux.

ARM64 performance requires a real ARM64 runner or physical device. Emulated
QEMU results are not treated as representative throughput. An ARM64 results
row should only be added after collecting native hardware data with repeated
runs and the same CSV schema.

The repository now generates AES-256-GCM and ChaCha20-Poly1305 comparison rows
in CI, but these should be published only with the exact runner/compiler/OpenSSL
metadata from the corresponding run. No hand-copied vendor benchmark numbers
are mixed into this matrix.
