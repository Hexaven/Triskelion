"""
Historical reduced-model audit for the Triskelion round function.

This tool models hand-scaled 16-bit v1/v2/v3 variants. It is primarily a
regression harness for the known v1 and v2 differential flaws. It does not
prove properties of the shipped 64-bit Triskelion-192 primitive or its AEAD
construction.

Setup: pip install -r tools/audit/requirements.txt
Run:   python tools/audit/triskelion_z3_audit.py
"""

import argparse
import random
import time
from z3 import (
    BitVec,
    BitVecVal,
    Extract,
    LShR,
    Or,
    RotateLeft,
    Solver,
    Sum,
    ZeroExt,
    sat,
    unsat,
)

W = 16
MASK = (1 << W) - 1
PHI16 = 0x9E37
ROTS16 = ((3, 7, 11), (5, 7, 13), (3, 11, 13))
DEFAULT_TIMEOUT_MS = 10_000
VERSIONS = ("v1", "v2", "v3")


def bv(val: int):
    return BitVecVal(val & MASK, W)


def trisk_z3(a, b, c, rounds: int, version: str):
    """Symbolic Z3 QF_BV round function for v1, v2, and v3."""
    if version not in VERSIONS:
        raise ValueError(f"unsupported version: {version}")
    for r in range(rounds):
        al, be, ga = ROTS16[r % 3]
        rc = bv(((r + 1) * PHI16) & MASK)
        if version in ("v1", "v2"):
            a = a + b + rc
            b = RotateLeft(b, al) ^ a
            u = (bv(2) * a) + bv(1)
            v = (bv(2) * b) + bv(1)
            if version == "v2":
                u = u ^ (LShR(a, 11) & bv(0xFFFE))
                v = v ^ (LShR(b, 13) & bv(0xFFFE))
            c = c + (u * v)
            c = RotateLeft(c, be)
            a = a ^ c
            b = b ^ RotateLeft(c, ga)
            a, b, c = b, c, a
        elif version == "v3":
            a = a + b + rc
            a = a ^ RotateLeft(c, al)
            c = c + ((a ^ LShR(a, 7)) * ((b ^ LShR(b, 9)) | bv(1)))
            c = RotateLeft(c, be)
            b = b + ((c ^ LShR(c, 7)) * ((a ^ LShR(a, 9)) | bv(1)))
            b = RotateLeft(b, ga)
            a = a ^ b ^ c
            a, b, c = b, c, a
    return a, b, c


def trisk_py(a: int, b: int, c: int, rounds: int, version: str):
    """Concrete Python twin for verifying Z3 trails empirically."""
    if version not in VERSIONS:
        raise ValueError(f"unsupported version: {version}")

    def rotl(x: int, n: int) -> int:
        return ((x << n) | (x >> (W - n))) & MASK

    for r in range(rounds):
        al, be, ga = ROTS16[r % 3]
        rc = ((r + 1) * PHI16) & MASK
        if version in ("v1", "v2"):
            a = (a + b + rc) & MASK
            b = rotl(b, al) ^ a
            u = (2 * a + 1) & MASK
            v = (2 * b + 1) & MASK
            if version == "v2":
                u ^= (a >> 11) & 0xFFFE
                v ^= (b >> 13) & 0xFFFE
            c = (c + u * v) & MASK
            c = rotl(c, be)
            a ^= c
            b ^= rotl(c, ga)
            a, b, c = b, c, a
        elif version == "v3":
            a = (a + b + rc) & MASK
            a ^= rotl(c, al)
            c = (c + (a ^ (a >> 7)) * ((b ^ (b >> 9)) | 1)) & MASK
            c = rotl(c, be)
            b = (b + (c ^ (c >> 7)) * ((a ^ (a >> 9)) | 1)) & MASK
            b = rotl(b, ga)
            a ^= b ^ c
            a, b, c = b, c, a
    return a, b, c


def popcount_bv(x):
    return Sum([ZeroExt(15, Extract(i, i, x)) for i in range(W)])


def solver(timeout_ms: int) -> Solver:
    instance = Solver()
    instance.set(timeout=timeout_ms)
    return instance


def verify_symbolic_model() -> None:
    """Check that Z3 and concrete reduced round functions agree on fixed inputs."""
    rng = random.Random(17)
    for version in VERSIONS:
        for rounds in (0, 1, 2, 3):
            for _ in range(8):
                state = tuple(rng.getrandbits(W) for _ in range(3))
                a, b, c = (BitVec(f"self_a_{version}_{rounds}", W),
                           BitVec(f"self_b_{version}_{rounds}", W),
                           BitVec(f"self_c_{version}_{rounds}", W))
                symbolic = trisk_z3(a, b, c, rounds, version)
                instance = solver(DEFAULT_TIMEOUT_MS)
                instance.add(a == state[0], b == state[1], c == state[2])
                result = instance.check()
                if result != sat:
                    raise RuntimeError(
                        f"symbolic self-check could not solve {version} R{rounds}: "
                        f"{result}"
                    )
                model = instance.model()
                actual = tuple(
                    model.eval(value, model_completion=True).as_long()
                    for value in symbolic
                )
                expected = trisk_py(*state, rounds, version)
                if actual != expected:
                    raise RuntimeError(
                        f"symbolic/concrete mismatch for {version} R{rounds}: "
                        f"{actual} != {expected}"
                    )
    print("[PASS] Symbolic and concrete reduced models agree on 96 cases")


def audit_1_prob1_differential(
    version: str,
    rounds: int,
    num_bases: int = 4,
    samples: int = 5000,
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
):
    """Search for a candidate then empirically verify it on fresh states."""
    t0 = time.time()
    rng = random.Random(101)
    s = solver(timeout_ms)
    da, db, dc = BitVec("da", W), BitVec("db", W), BitVec("dc", W)
    out_da, out_db, out_dc = BitVec("out_da", W), BitVec("out_db", W), BitVec("out_dc", W)
    s.add(Or(da != 0, db != 0, dc != 0))

    for _ in range(num_bases):
        a0, b0, c0 = rng.getrandbits(W), rng.getrandbits(W), rng.getrandbits(W)
        y0 = trisk_py(a0, b0, c0, rounds, version)
        ya, yb, yc = trisk_z3(bv(a0) ^ da, bv(b0) ^ db, bv(c0) ^ dc, rounds, version)
        s.add(ya ^ bv(y0[0]) == out_da)
        s.add(yb ^ bv(y0[1]) == out_db)
        s.add(yc ^ bv(y0[2]) == out_dc)

    res = s.check()
    dt = time.time() - t0
    if res == sat:
        m = s.model()
        din = (m[da].as_long(), m[db].as_long(), m[dc].as_long())
        dout = (m[out_da].as_long(), m[out_db].as_long(), m[out_dc].as_long())
        hits = 0
        for _ in range(samples):
            x = (rng.getrandbits(W), rng.getrandbits(W), rng.getrandbits(W))
            y1 = trisk_py(*x, rounds, version)
            y2 = trisk_py(x[0] ^ din[0], x[1] ^ din[1], x[2] ^ din[2], rounds, version)
            if tuple(u ^ v for u, v in zip(y1, y2)) == dout:
                hits += 1
        status = "REGRESSION" if hits == samples else "CANDIDATE"
        print(f"[{status}] {version} R{rounds} ({dt:.2f}s): Found sample-consistent trail "
              f"d_in=({din[0]:04x},{din[1]:04x},{din[2]:04x}) -> "
              f"d_out=({dout[0]:04x},{dout[1]:04x},{dout[2]:04x}) "
              f"[fresh checks {hits}/{samples} = {100*hits/samples:.1f}%]")
    elif res == unsat:
        print(
            f"[PASS] {version} R{rounds} ({dt:.2f}s): no probability-1 "
            "differential candidate satisfies every reduction test"
        )
    else:
        print(f"[INCONCLUSIVE] {version} R{rounds} ({dt:.2f}s): solver returned {res}")


def audit_2_frozen_output_bits(version: str, rounds: int, num_bases: int = 8):
    """Sample whether single-bit flips leave output bits unchanged."""
    t0 = time.time()
    rng = random.Random(202)
    bases = [(rng.getrandbits(W), rng.getrandbits(W), rng.getrandbits(W)) for _ in range(num_bases)]
    frozen_found = []

    for bit in range(3 * W):
        din = [0, 0, 0]
        din[bit // W] = 1 << (bit % W)
        always_zero = [MASK, MASK, MASK]
        for a0, b0, c0 in bases:
            y0 = trisk_py(a0, b0, c0, rounds, version)
            y1 = trisk_py(a0 ^ din[0], b0 ^ din[1], c0 ^ din[2], rounds, version)
            for w_idx in range(3):
                always_zero[w_idx] &= MASK ^ (y0[w_idx] ^ y1[w_idx])
        zcount = sum(x.bit_count() for x in always_zero)
        if zcount > 0:
            frozen_found.append((bit, zcount))

    dt = time.time() - t0
    if frozen_found:
        worst = max(frozen_found, key=lambda item: item[1])
        print(f"[SAMPLE] {version} R{rounds} ({dt:.2f}s): {len(frozen_found)}/48 single-bit flips "
              f"leave frozen zero-bits (worst: input bit {worst[0]} -> {worst[1]}/48 frozen bits)")
    else:
        print(f"[SAMPLE] {version} R{rounds} ({dt:.2f}s): Zero frozen output bits across all 48 single-bit inputs")


def audit_3_min_weight_trail(
    version: str,
    rounds: int,
    max_bound: int = 12,
    timeout_ms: int = DEFAULT_TIMEOUT_MS,
):
    """Find a single low-weight 1-bit differential witness."""
    t0 = time.time()
    s = solver(timeout_ms)
    a, b, c = BitVec("a", W), BitVec("b", W), BitVec("c", W)
    da, db, dc = BitVec("da", W), BitVec("db", W), BitVec("dc", W)

    # Restrict input difference to exact Hamming weight 1
    in_wt = popcount_bv(da) + popcount_bv(db) + popcount_bv(dc)
    s.add(in_wt == 1)

    y0 = trisk_z3(a, b, c, rounds, version)
    y1 = trisk_z3(a ^ da, b ^ db, c ^ dc, rounds, version)
    out_wt = popcount_bv(y0[0] ^ y1[0]) + popcount_bv(y0[1] ^ y1[1]) + popcount_bv(y0[2] ^ y1[2])

    best = None
    result = None
    for bound in range(1, max_bound + 1):
        s.push()
        s.add(out_wt <= bound)
        result = s.check()
        if result == sat:
            m = s.model()
            best = (
                bound,
                (m[da].as_long(), m[db].as_long(), m[dc].as_long()),
                ((m.eval(y0[0], model_completion=True).as_long() ^
                  m.eval(y1[0], model_completion=True).as_long()),
                 (m.eval(y0[1], model_completion=True).as_long() ^
                  m.eval(y1[1], model_completion=True).as_long()),
                 (m.eval(y0[2], model_completion=True).as_long() ^
                  m.eval(y1[2], model_completion=True).as_long())),
            )
            s.pop()
            break
        if result != unsat:
            s.pop()
            break
        s.pop()

    dt = time.time() - t0
    if best:
        wt, din, dout = best
        print(
            f"[WITNESS] {version} R{rounds} ({dt:.2f}s): "
            f"1-bit input witness with output weight <= {wt}/48 "
            f"via d_in=({din[0]:04x},{din[1]:04x},{din[2]:04x})"
        )
    elif result == unsat:
        print(
            f"[PASS] {version} R{rounds} ({dt:.2f}s): no single-bit witness "
            f"produces <= {max_bound}/48 output bits"
        )
    else:
        print(f"[INCONCLUSIVE] {version} R{rounds} ({dt:.2f}s): solver returned {result}")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Audit historical 16-bit reduced Triskelion models."
    )
    parser.add_argument(
        "--timeout-ms",
        type=int,
        default=DEFAULT_TIMEOUT_MS,
        help=f"timeout for each SMT query (default: {DEFAULT_TIMEOUT_MS})",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=5000,
        help="fresh samples used to verify SAT candidates (default: 5000)",
    )
    parser.add_argument(
        "--profile",
        choices=("self-check", "smoke", "full"),
        default="full",
        help="audit depth (default: full)",
    )
    parser.add_argument(
        "--historical-regressions",
        action="store_true",
        help="also reproduce the known reduced-model v1/v2 flaws",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    if args.timeout_ms <= 0 or args.samples <= 0:
        raise SystemExit("--timeout-ms and --samples must be positive")

    print("NOTE: results apply to 16-bit historical models, not Triskelion-192.")
    verify_symbolic_model()
    if args.profile == "self-check":
        return

    print("\n=== AUDIT 1: Differential candidate search ===")
    cases = [("v3", 1)]
    if args.profile == "full":
        cases.append(("v3", 2))
    if args.historical_regressions:
        cases = [("v1", 2), ("v2", 1), *cases]
    for version, rounds in cases:
        audit_1_prob1_differential(
            version, rounds, samples=args.samples, timeout_ms=args.timeout_ms
        )

    print("\n=== AUDIT 2: Concrete frozen-bit sampling ===")
    versions = ("v1", "v2", "v3") if args.historical_regressions else ("v3",)
    for ver in versions:
        audit_2_frozen_output_bits(ver, rounds=2)

    print("\n=== AUDIT 3: Single-pair low-weight witness search ===")
    audit_3_min_weight_trail(
        "v3", rounds=1, max_bound=10, timeout_ms=args.timeout_ms
    )
    if args.profile == "full" and args.historical_regressions:
        audit_3_min_weight_trail(
            "v2", rounds=1, max_bound=10, timeout_ms=args.timeout_ms
        )


if __name__ == "__main__":
    main()