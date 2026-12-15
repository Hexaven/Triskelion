# Open cryptanalysis challenges for Triskelion 0.1.2

This thread is the public index for reproducible cryptanalysis challenges on
Triskelion-384. The design is an unaudited research primitive; a valid result is
valuable even when it affects only a reduced-round version.

Use the **Open cryptanalysis challenge** issue template for individual reports.
Link every report or pull request back to this thread.

## C1 — Reduced-round permutation distinguisher

Target $P_R$ for $R \in \{2,\dots,6\}$.

Goal: a practical or theoretical permutation distinguisher with complexity
below the relevant brute-force boundary, or a reproducible practical result
below $2^{40}$ work.

## C2 — Exact bounds for a scaled model

Target: an explicitly defined 16-bit-word, three-arm scaled model.

Goal: exact MILP/SAT differential or linear bounds for $R \ge 3$, including
the exact scaled constants, shifts, rotations, model files, solver version, and
proof log.

The scaled model is not a proxy proof for the 64-bit or 128-bit primitives.

## C3 — Integral/division-property trail

Target $P_R$ for $R \in \{3,4,5\}$.

Goal: a valid zero-sum cube or bit-based division-property trail with the cube
definition, base states, round count, and reproducible output.

## C4 — Rotational-XOR characteristic

Target $P_R$ for $R \in \{3,4,5\}$.

Goal: a reproducible rotational-XOR characteristic with estimated or proven
probability greater than $2^{-256}$, including the rotation, differences,
model assumptions, and verification method.

## C5 — Exact-mode or reduced-round AEAD result

Target: Triskelion-384 AEAD.

Goal: a key-recovery, forgery, confidentiality, integrity, or nonce-related
result on reduced $(a,b_{\mathrm{rnd}}) < (15,9)$, or an exact-mode security
reduction. State clearly whether the result applies to the C API, a model, or
the mathematical mode.

## Submission requirements

Every claim should include:

- exact commit or release;
- variant and round count;
- deterministic inputs and outputs;
- solver/model source or scripts;
- environment and tool versions;
- assumptions and limitations;
- reproducible command;
- distinction between a witness, empirical result, lower/upper bound, and
  security proof.

For potentially exploitable implementation issues, use the private reporting
guidance in [SECURITY.md](../.github/SECURITY.md).
