# Security policy

## Supported use

Triskelion is experimental. No release is endorsed for production use, and no
security support period currently applies.

Do not report a failure of this project to encrypt securely as a regression:
the cryptographic design itself is not considered audited. Nevertheless,
implementation vulnerabilities still matter because they can invalidate tests
and future independent review.

## Reporting

If the repository is hosted on GitHub, use its private vulnerability reporting
or security-advisory flow when available. Do not publish an exploitable issue
before maintainers have had a reasonable opportunity to assess it. Include:

- affected revision and platform
- compiler and architecture
- deterministic reproduction
- expected and observed behavior
- security impact and any assumptions

## Current security limitations

- No independent peer-reviewed cryptanalysis.
- No formal AEAD security proof for the exact construction.
- No guaranteed nonce-misuse resistance.
- No guarantee of constant-time multiplication on every target processor.
- No formal verification of the inverse, sponge mode, or API.
- No claims about post-quantum security.
- 384-bit code is exploratory and does not share the C API or test maturity.

Statistical tests and the 16-bit SMT audit are useful checks, but they are not
substitutes for differential, linear, algebraic, and mode-of-operation
analysis on the specified 64-bit and 128-bit primitives.
