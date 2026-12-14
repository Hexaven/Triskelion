"""
Bounded full-width audit for the current Triskelion-192 and Triskelion-384
permutations.

This tool checks the exact 64-bit and 128-bit round functions. It is not a
security proof: SAT results are witnesses, UNSAT results apply only to the
stated constraints and rounds, and solver timeouts remain inconclusive.

Setup: pip install -r tools/audit/requirements.txt
Run:   python tools/audit/triskelion_z3_audit.py
"""

import argparse
from dataclasses import dataclass
import random
import time

from z3 import BitVec, BitVecVal, Extract, LShR, Or, RotateLeft, Solver, Sum, ZeroExt, sat, unsat


DEFAULT_TIMEOUT_MS = 30_000


@dataclass(frozen=True)
class Primitive:
    name: str
    width: int
    phi: int
    rotations: tuple[tuple[int, int, int], ...]
    shifts: tuple[int, int, int, int]


TRISKELION192 = Primitive(
    name="Triskelion-192",
    width=64,
    phi=0x9E3779B97F4A7C15,
    rotations=((13, 29, 43), (17, 37, 53), (19, 41, 59)),
    shifts=(29, 33, 27, 37),
)

TRISKELION384 = Primitive(
    name="Triskelion-384",
    width=128,
    phi=0x9E3779B97F4A7C15F39CC0605CEDC835,
    rotations=((23, 53, 89), (29, 61, 97), (37, 71, 107)),
    shifts=(59, 67, 53, 73),
)

PRIMITIVES = {
    "192": TRISKELION192,
    "384": TRISKELION384,
}


def mask(primitive: Primitive) -> int:
    return (1 << primitive.width) - 1


def bv(primitive: Primitive, value: int):
    return BitVecVal(value & mask(primitive), primitive.width)


def round_symbolic(primitive: Primitive, a, b, c, rounds: int):
    a29, b33, c27, a37 = primitive.shifts
    for round_index in range(rounds):
        alpha, beta, gamma = primitive.rotations[round_index % 3]
        round_constant = bv(primitive, (round_index + 1) * primitive.phi)
        a = a + b + round_constant
        a = a ^ RotateLeft(c, alpha)
        c = c + ((a ^ LShR(a, a29)) * ((b ^ LShR(b, b33)) | bv(primitive, 1)))
        c = RotateLeft(c, beta)
        b = b + ((c ^ LShR(c, c27)) * ((a ^ LShR(a, a37)) | bv(primitive, 1)))
        b = RotateLeft(b, gamma)
        a = a ^ b ^ c
        a, b, c = b, c, a
    return a, b, c


def round_concrete(
    primitive: Primitive, a: int, b: int, c: int, rounds: int
) -> tuple[int, int, int]:
    word_mask = mask(primitive)
    a29, b33, c27, a37 = primitive.shifts

    def rotl(value: int, shift: int) -> int:
        return ((value << shift) | (value >> (primitive.width - shift))) & word_mask

    for round_index in range(rounds):
        alpha, beta, gamma = primitive.rotations[round_index % 3]
        round_constant = ((round_index + 1) * primitive.phi) & word_mask
        a = (a + b + round_constant) & word_mask
        a ^= rotl(c, alpha)
        c = (c + (a ^ (a >> a29)) * ((b ^ (b >> b33)) | 1)) & word_mask
        c = rotl(c, beta)
        b = (b + (c ^ (c >> c27)) * ((a ^ (a >> a37)) | 1)) & word_mask
        b = rotl(b, gamma)
        a ^= b ^ c
        a, b, c = b, c, a
    return a, b, c


def new_solver(timeout_ms: int) -> Solver:
    instance = Solver()
    instance.set(timeout=timeout_ms)
    return instance


def popcount_bv(value, width: int):
    return Sum([ZeroExt(width - 1, Extract(bit, bit, value)) for bit in range(width)])


def verify_model(primitive: Primitive, timeout_ms: int, cases: int = 8) -> bool:
    rng = random.Random(0x192 if primitive.width == 64 else 0x384)
    for rounds in (0, 1, 2, 3):
        for case in range(cases):
            state = tuple(rng.getrandbits(primitive.width) for _ in range(3))
            symbolic_inputs = tuple(
                BitVec(f"self_{primitive.width}_{rounds}_{case}_{index}", primitive.width)
                for index in range(3)
            )
            outputs = round_symbolic(primitive, *symbolic_inputs, rounds)
            instance = new_solver(timeout_ms)
            instance.add(
                symbolic_inputs[0] == state[0],
                symbolic_inputs[1] == state[1],
                symbolic_inputs[2] == state[2],
            )
            result = instance.check()
            if result != sat:
                print(
                    f"[FAIL] {primitive.name}: model self-check R{rounds} "
                    f"returned {result}"
                )
                return False
            model = instance.model()
            actual = tuple(
                model.eval(output, model_completion=True).as_long()
                for output in outputs
            )
            expected = round_concrete(primitive, *state, rounds)
            if actual != expected:
                print(
                    f"[FAIL] {primitive.name}: symbolic/concrete mismatch R{rounds} "
                    f"{actual} != {expected}"
                )
                return False
    print(
        f"[PASS] {primitive.name}: symbolic/concrete agreement on "
        f"{4 * cases} full-width cases"
    )
    return True


def sample_avalanche(
    primitive: Primitive, rounds: int, samples: int = 256
) -> None:
    rng = random.Random(0xA11A + primitive.width + rounds)
    bit_count = primitive.width * 3
    active_inputs = 0
    worst_frozen = 0
    for bit in range(bit_count):
        unchanged_counts = [0] * bit_count
        for _ in range(samples):
            state = tuple(rng.getrandbits(primitive.width) for _ in range(3))
            changed = list(state)
            changed[bit // primitive.width] ^= 1 << (bit % primitive.width)
            before = round_concrete(primitive, *state, rounds)
            after = round_concrete(primitive, *changed, rounds)
            output_difference = (
                (before[0] ^ after[0])
                | ((before[1] ^ after[1]) << primitive.width)
                | ((before[2] ^ after[2]) << (2 * primitive.width))
            )
            for output_bit in range(bit_count):
                unchanged_counts[output_bit] += ((output_difference >> output_bit) & 1) == 0
        frozen = max(unchanged_counts)
        worst_frozen = max(worst_frozen, frozen)
        active_inputs += frozen < samples

    print(
        f"[SAMPLE] {primitive.name} R{rounds}: all {samples} samples checked "
        f"for {bit_count} one-bit input flips; {active_inputs}/{bit_count} input "
        f"bits changed every tested output position at least once; worst "
        f"unchanged count {worst_frozen}/{samples}"
    )


def search_sample_consistent_difference(
    primitive: Primitive,
    rounds: int,
    bases: int,
    samples: int,
    timeout_ms: int,
) -> None:
    rng = random.Random(0xD1FF + primitive.width + rounds)
    width = primitive.width
    da, db, dc = (BitVec(f"da_{width}", width), BitVec(f"db_{width}", width), BitVec(f"dc_{width}", width))
    out = tuple(BitVec(f"out_{width}_{index}", width) for index in range(3))
    instance = new_solver(timeout_ms)
    instance.add(Or(da != 0, db != 0, dc != 0))

    for _ in range(bases):
        state = tuple(rng.getrandbits(width) for _ in range(3))
        expected = round_concrete(primitive, *state, rounds)
        actual = round_symbolic(
            primitive,
            bv(primitive, state[0]) ^ da,
            bv(primitive, state[1]) ^ db,
            bv(primitive, state[2]) ^ dc,
            rounds,
        )
        for index in range(3):
            instance.add(actual[index] ^ bv(primitive, expected[index]) == out[index])

    started = time.monotonic()
    result = instance.check()
    elapsed = time.monotonic() - started
    if result != sat:
        print(
            f"[{ 'INCONCLUSIVE' if result != unsat else 'PASS' }] "
            f"{primitive.name} R{rounds} ({elapsed:.2f}s): "
            f"solver returned {result} for {bases}-base invariant-difference search"
        )
        return

    model = instance.model()
    input_difference = (model[da].as_long(), model[db].as_long(), model[dc].as_long())
    output_difference = tuple(model[word].as_long() for word in out)
    hits = 0
    for _ in range(samples):
        state = tuple(rng.getrandbits(width) for _ in range(3))
        changed = tuple(word ^ difference for word, difference in zip(state, input_difference))
        before = round_concrete(primitive, *state, rounds)
        after = round_concrete(primitive, *changed, rounds)
        hits += tuple(x ^ y for x, y in zip(before, after)) == output_difference

    print(
        f"[WITNESS] {primitive.name} R{rounds} ({elapsed:.2f}s): "
        f"d_in={tuple(hex(value) for value in input_difference)} -> "
        f"d_out={tuple(hex(value) for value in output_difference)}; "
        f"fresh matches {hits}/{samples}"
    )


def search_low_weight_witness(
    primitive: Primitive, rounds: int, max_bound: int, timeout_ms: int
) -> None:
    width = primitive.width
    state = tuple(BitVec(f"x_{width}_{index}", width) for index in range(3))
    difference = tuple(BitVec(f"d_{width}_{index}", width) for index in range(3))
    before = round_symbolic(primitive, *state, rounds)
    after = round_symbolic(
        primitive,
        *(word ^ delta for word, delta in zip(state, difference)),
        rounds,
    )
    input_weight = Sum(*(popcount_bv(word, width) for word in difference))
    output_weight = Sum(
        *(popcount_bv(left ^ right, width) for left, right in zip(before, after))
    )
    instance = new_solver(timeout_ms)
    instance.add(input_weight == 1)

    result = None
    witness = None
    started = time.monotonic()
    for bound in range(1, max_bound + 1):
        instance.push()
        instance.add(output_weight <= bound)
        result = instance.check()
        if result == sat:
            model = instance.model()
            witness = (
                bound,
                tuple(model[word].as_long() for word in difference),
                sum(
                    (
                        model.eval(left ^ right, model_completion=True).as_long()
                    ).bit_count()
                    for left, right in zip(before, after)
                ),
            )
        instance.pop()
        if result != unsat:
            break
    elapsed = time.monotonic() - started

    if witness is not None:
        bound, input_difference, output_weight_value = witness
        print(
            f"[WITNESS] {primitive.name} R{rounds} ({elapsed:.2f}s): "
            f"one-bit input {tuple(hex(value) for value in input_difference)} "
            f"has output weight {output_weight_value}/{width * 3} <= {bound}"
        )
    else:
        label = "INCONCLUSIVE" if result != unsat else "PASS"
        print(
            f"[{label}] {primitive.name} R{rounds} ({elapsed:.2f}s): "
            f"solver returned {result} for output weight <= {max_bound}"
        )


def parse_args():
    parser = argparse.ArgumentParser(
        description="Bounded full-width audits for current Triskelion permutations."
    )
    parser.add_argument(
        "--primitive",
        choices=("192", "384", "all"),
        default="all",
        help="primitive to audit (default: all)",
    )
    parser.add_argument(
        "--profile",
        choices=("self-check", "smoke", "full"),
        default="smoke",
        help="audit depth (default: smoke)",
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
        default=256,
        help="fresh states for sampling (default: 256)",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if args.timeout_ms <= 0 or args.samples <= 0:
        raise SystemExit("--timeout-ms and --samples must be positive")

    primitives = (
        tuple(PRIMITIVES.values())
        if args.primitive == "all"
        else (PRIMITIVES[args.primitive],)
    )
    for primitive in primitives:
        if not verify_model(primitive, args.timeout_ms):
            raise SystemExit(1)
        if args.profile == "self-check":
            continue

        sample_rounds = 1
        sample_avalanche(primitive, sample_rounds, args.samples)
        search_sample_consistent_difference(
            primitive,
            rounds=1,
            bases=2,
            samples=args.samples,
            timeout_ms=args.timeout_ms,
        )
        search_low_weight_witness(
            primitive,
            rounds=1,
            max_bound=8 if args.profile == "smoke" else 32,
            timeout_ms=args.timeout_ms,
        )

        if args.profile == "full":
            search_sample_consistent_difference(
                primitive,
                rounds=2,
                bases=2,
                samples=args.samples,
                timeout_ms=args.timeout_ms,
            )
            search_low_weight_witness(
                primitive,
                rounds=2,
                max_bound=16,
                timeout_ms=args.timeout_ms,
            )


if __name__ == "__main__":
    main()
