# Contributing

Changes to a cryptographic implementation should be reviewable as small,
mechanical units. Do not mix a format change, round-function change, test
rewrite, and performance rewrite in one commit.

Unless explicitly stated otherwise, every contribution is provided under
the repository's `MIT OR Apache-2.0` dual license. By submitting a
contribution, you confirm that you have the right to make it available under
both terms and that downstream users may choose either license.

## Required checks

The full GitHub Actions matrix runs for pull requests targeting `main` and by
manual dispatch. Pushes to `main` and development branches do not trigger the
hosted matrix, so branch protection should require the pull-request checks
before merge. Run the checks relevant to your change locally before opening a
pull request.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
xmake config
xmake
xmake test
python python/reference/triskelion192.py
python -m unittest discover -s tests/python -v
cargo test --manifest-path rust/Cargo.toml
cargo clippy --manifest-path rust/Cargo.toml --all-targets -- -D warnings
pip install -r tools/audit/requirements.txt
python tools/audit/triskelion_z3_audit.py --profile smoke
```

The C tests must pass with strict warnings. When available, also test with:

- AddressSanitizer and UndefinedBehaviorSanitizer
- GCC and Clang
- a big-endian or sanitized endian-independent execution target
- optimized and debug builds

For cryptographic work, report the exact implementation, input generator,
round count, compiler/tool version, optimization level, and hardware model.
Do not submit timing or statistical results without reproduction instructions.

## Cryptographic changes

For any change to constants, rounds, padding, domain separation, encoding, or
tag handling:

1. Explain the cryptanalytic motivation.
2. Update the version.
3. Replace or add fixed vectors.
4. Update the C, Python, and Rust implementations.
5. Re-run the inverse, cross-language, boundary, and tamper tests.
6. Document that old ciphertext and tags are incompatible.

Do not describe a test, benchmark, or SMT result as a security proof.
