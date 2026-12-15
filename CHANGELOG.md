# Changelog

All notable user-visible changes to this project are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Because the algorithms are experimental, pre-1.0 versions must not be
interpreted as a production-stability or security guarantee.

## [Unreleased]

## [0.1.3] - 2026-12-15

### Fixed

- Adapted `CITATION.cff` to Zenodo's single-license metadata model while
  documenting the repository's full `MIT OR Apache-2.0` code license.

## [0.1.2] - 2026-12-15

### Fixed

- Made `CITATION.cff` compatible with Zenodo's CFF parser by using a scalar
  SPDX license expression.

## [0.1.1] - 2026-12-15

### Changed

- Finalized release citation metadata, paper licensing, and signed-tag guidance.
- Corrected the public paper artifact and LaTeX ignore boundaries.

## [0.1.0] - 2026-12-14

### Added

- Triskelion-192 C99 library, CLI, inverse permutation, duplex AEAD, and tests.
- Triskelion-384 C99 library, inverse permutation, duplex AEAD, and tests.
- Triskelion-192 Python reference implementation.
- Triskelion-384 Python reference implementation.
- Dependency-free Rust library covering Triskelion-192 and Triskelion-384.
- CMake-installed and Rust path-dependency consumer examples.
- Fixed C/Python/Rust interoperability vectors for both variants.
- Boundary-length, in-place, authentication-failure, inverse, and tamper tests.
- CMake and XMake build definitions.
- Bounded full-width Z3 audit for the current Triskelion-192 and Triskelion-384 rounds.
- Linux, macOS, and Windows CI plus sanitizers, Rust checks, and Python tests.
- Specification, security policy, contribution guide, and architecture diagram.
- `MIT OR Apache-2.0` dual licensing.
- A documented annotated-tag process for initial and future releases.
- Compiler-native Triskelion-384 wide-multiply fast paths with a selectable
  portable C99 benchmark fallback.
- Explicit optimized XMake release flags for reproducible MSVC and GCC/Clang
  performance runs.

### Security

- Triskelion remains an original, unaudited research design.
- No production-security or post-quantum-security claim is made.

[Unreleased]: https://github.com/Hexaven/Triskelion/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/Hexaven/Triskelion/releases/tag/v0.1.3
[0.1.2]: https://github.com/Hexaven/Triskelion/releases/tag/v0.1.2
[0.1.1]: https://github.com/Hexaven/Triskelion/releases/tag/v0.1.1
[0.1.0]: https://github.com/Hexaven/Triskelion/releases/tag/v0.1.0
