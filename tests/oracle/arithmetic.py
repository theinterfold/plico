"""Exact integer answers for public fixtures only. Never pass secrets here.

Coefficient i multiplies X**i. Tests store small examples literally and generate
large inputs and expected results from deterministic formulas and pinned parameters.
Run with python3 -IBS tests/oracle/arithmetic.py -v.
"""

import itertools
import unittest
from math import prod


def product(a, b):
    """Schoolbook multiplication, then monic long division in Z[X]."""
    n = len(a)
    if not n or len(b) != n:
        raise ValueError("expected two polynomials of the same positive length")
    remainder = [0] * (2 * n - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                remainder[i + j] += x * y
    return _remainder(remainder, n)


def dense_product(a, b):
    """Kronecker substitution for full-size nonnegative test vectors."""
    n = len(a)
    if not n or len(b) != n or min(a) < 0 or min(b) < 0:
        raise ValueError("expected two nonnegative polynomials of equal length")
    # Each coefficient of the ordinary product must fit one base-2^128 digit.
    # The largest real fixture uses fewer than 125 bits (N=2^14, q < 2^55).
    if max(a) == 0 or max(b) == 0:
        return [0] * n
    if n * max(a) * max(b) >= 1 << 128:
        raise ValueError("product could carry into the next coefficient")

    def pack(poly):
        return int.from_bytes(b"".join(x.to_bytes(16, "little") for x in poly), "little")

    raw = (pack(a) * pack(b)).to_bytes(16 * (2 * n - 1), "little")
    coefficients = [int.from_bytes(raw[i:i + 16], "little") for i in range(0, len(raw), 16)]
    return _remainder(coefficients, n)


def signed_dense_product(a, b):
    """Shift each minimum to zero, multiply, then undo the shifts.

    We bound every product digit by n * (max(a) - min(a)) * (max(b) - min(b))
    and require this upper bound to be below 2**128.
    """
    n = len(a)
    if not n or len(b) != n:
        raise ValueError("expected two polynomials of the same positive length")
    u, v = -min(a), -min(b)
    # With S = 1 + ... + X^(n-1), the extra term in (a+uS)(b+vS) is
    # S*(v*a + u*b + u*v*S). Multiplication by S adds the prefix and
    # subtracts the wrapped suffix. dense_product checks the shifted bound.
    shifted = dense_product([x + u for x in a], [y + v for y in b])
    extra = [v * x + u * y + u * v for x, y in zip(a, b)]
    total = sum(extra)
    return [z - (2 * prefix - total) for z, prefix in zip(shifted, itertools.accumulate(extra))]


def _remainder(remainder, n):
    # Subtract lead * X**k * (X**n + 1), cancelling the leading term.
    while len(remainder) > n:
        lead = remainder.pop()
        k = len(remainder) - n
        remainder[k] -= lead
    return remainder


def witness(value, q, *, center=False):
    """Return the chosen representative d and signed r such that d = value + q*r."""
    if q < 2:
        raise ValueError("invalid modulus")
    d = centered(value % q, q) if center else value % q
    return d, (d - value) // q


def crt(residues, basis):
    """Direct CRT sum in [0, Q); inversion requires pairwise coprime moduli."""
    if not basis or len(residues) != len(basis):
        raise ValueError("expected one residue per modulus")
    q = prod(basis)
    total = 0
    for r, p in zip(residues, basis):
        if p < 2 or not 0 <= r < p:
            raise ValueError("invalid modulus or residue")
        cofactor = q // p
        total += r * cofactor * pow(cofactor, -1, p)
    return total % q


def centered(x, q):
    if q < 3 or q % 2 == 0 or not 0 <= x < q:
        raise ValueError("expected a canonical residue and an odd modulus")
    return x if x <= q // 2 else x - q


def reconstruct(residues, basis, n, a_bound, b_bound):
    """Recover a signed product coefficient with the odd-modulus centered lift.

    The basis product P must be odd and exceed 2 * n * a_bound * b_bound.
    """
    p = prod(basis)
    bound = n * a_bound * b_bound
    if n < 1 or min(a_bound, b_bound) < 0 or p <= 2 * bound:
        raise ValueError("insufficient signed product window")
    value = centered(crt(residues, basis), p)
    if abs(value) > bound:
        raise ValueError("coefficient outside the product bound")
    return value


def decode(u, q, t):
    """Wide C7 shifted floor for odd q, 0 <= u < q and 1 < t < q. Wrap t to zero."""
    # https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/circuits/lib/src/core/threshold/decrypted_shares_aggregation_wide.nr#L181-L198
    if not 0 <= u < q or q % 2 == 0 or not 1 < t < q:
        raise ValueError("invalid phase or moduli")
    return ((t * u + (q - 1) // 2) // q) % t


def interpolate(points, p):
    """Evaluate the Lagrange polynomial at zero over a prime field."""
    if not points or any(not (0 < x < p and 0 <= y < p) for x, y in points):
        raise ValueError("invalid share or coordinate")
    total = 0
    for i, (x, y) in enumerate(points):
        term = y
        for j, (other, _) in enumerate(points):
            if i != j:
                # A repeated coordinate has no inverse here.
                term = term * (-other) * pow(x - other, -1, p) % p
        total += term
    return total % p


# Secure-16384: https://github.com/theinterfold/interfold/blob/f9651a2a8286e9f22043233615f53d39f5b93284/crates/bfv/params/src/constants.rs#L115-L139
N = 16384
T = 65537
THRESHOLD = (
    0x0010000000960001,
    0x00100000007E0001,
    0x00100000006F0001,
    0x00100000006E0001,
    0x0010000000650001,
    0x0010000000500001,
)
TRANSPORT = (0x0040000000120001, 0x00400000001D0001)


class Arithmetic(unittest.TestCase):
    def test_negacyclic_wrap(self):
        x7 = [0] * 7 + [1]
        x = [0, 1] + [0] * 6
        exact = product(x7, x)
        self.assertEqual(exact, [-1] + [0] * 7)

        # The book's counterexample: powers of 2 are roots of X^8 - 1.
        def transform(values, root):
            return [
                sum(v * pow(root, i * j, 17) for i, v in enumerate(values)) % 17
                for j in range(8)
            ]

        def inverse(values):
            return [v * pow(8, -1, 17) % 17 for v in transform(values, pow(2, -1, 17))]

        left, right = transform(x7, 2), transform(x, 2)
        self.assertEqual(inverse(left), x7)
        self.assertEqual(inverse(right), x)
        cyclic = inverse([a * b for a, b in zip(left, right)])
        self.assertEqual(cyclic, [1] + [0] * 7)
        self.assertNotEqual(cyclic, [c % 17 for c in exact])

    def test_signed_quotient(self):
        self.assertEqual(witness(2, 2), (0, -1))
        # -17 and -10 have the same residue. The witness needs 4 = -17 + 7*3.
        value = product([-1, 0], [17, 0])[0]
        self.assertEqual(witness(value, 7), (4, 3))
        self.assertEqual(witness(-10, 7), (4, 2))
        self.assertEqual(witness(17, 7), (3, -2))
        # A centered output changes the quotient for the same integer.
        self.assertEqual(witness(-17, 7, center=True), (-3, 2))

    def test_small_rings(self):
        # Check each monomial separately, without polynomial division.
        for n, q in ((2, 5), (4, 3)):
            for pair in itertools.product(range(-(q // 2), q // 2 + 1), repeat=2 * n):
                a, b = pair[:n], pair[n:]
                expected = [0] * n
                for i, x in enumerate(a):
                    for j, y in enumerate(b):
                        expected[(i + j) % n] += x * y if i + j < n else -x * y
                self.assertEqual(product(a, b), expected, (a, b))
                for value in expected:
                    d, r = witness(value, q, center=True)
                    self.assertLessEqual(abs(d), q // 2, (a, b))
                    self.assertEqual(d - q * r, value, (a, b))

    def test_real_products(self):
        # A sequence diff on thousands of repeated coefficients can take minutes.
        def check(fixture, actual, expected):
            self.assertEqual(len(actual), N, fixture)
            self.assertEqual(len(expected), N, fixture)
            for i in range(N):
                self.assertEqual(actual[i], expected[i], f"{fixture} coefficient {i}")

        for p in THRESHOLD + TRANSPORT:
            with self.subTest(p=p):
                top = p - 1
                # (1 - X^(n-1))(1 + X^(n-1)) = 1 + X^(n-2).
                a = [top] + [0] * (N - 2) + [-top]
                b = [top] + [0] * (N - 2) + [top]
                expected = [0] * N
                expected[0] = expected[-2] = top**2
                check("sparse", product(a, b), expected)
                check("zero", product([0] * N, b), [0] * N)
                self.assertEqual(witness(top**2, p), (1, 2 - p))

                # With every left coefficient equal, terms 0..i of b contribute
                # positively to coefficient i. All remaining terms wrap once.
                for fixture, b in (
                    ("constant", [top] * N),
                    ("descending", [top - i for i in range(N)]),
                ):
                    total = sum(b)
                    expected = [top * (2 * prefix - total) for prefix in itertools.accumulate(b)]
                    check(fixture, dense_product([top] * N, b), expected)

    def test_dense_carry(self):
        self.assertEqual(dense_product([0, 1], [1, 0]), [0, 1])
        # Each term fits. The middle coefficient of the ordinary product is 2*a*b.
        a, b = 1 << 63, 1 << 64
        self.assertEqual(dense_product([a, a], [b - 1, b - 1]), [0, 2 * a * (b - 1)])
        with self.assertRaisesRegex(ValueError, "carry"):
            dense_product([a, a], [b, b])

    def test_signed_dense_product(self):
        # C3 and C6 multiply centered inputs, including two negative operands.
        for a in itertools.product((-2, 0, 3), repeat=3):
            for b in itertools.product((-1, 0, 2), repeat=3):
                self.assertEqual(signed_dense_product(a, b), product(a, b), (a, b))

    def test_signed_dense_carry(self):
        m = 1 << 63
        # The shifted bound is 2*m*(2*m - 1), one range increment below 2^128.
        a, b = [m + 1, 1], [1 - m, m]
        expected = [1 - m**2 - m, m**2 + 1]
        self.assertEqual(signed_dense_product(a, b), expected)
        self.assertEqual(signed_dense_product(b, a), expected)
        with self.assertRaisesRegex(ValueError, "carry"):
            signed_dense_product(a, [-m, m])
        # After shifting, (2*m) * (2*m*X) really carries from X into X^2.
        with self.assertRaisesRegex(ValueError, "carry"):
            signed_dense_product([m, -m], [-m, m])

    def test_signed_dense_shape(self):
        for a, b in (([], []), ([], [1]), ([1], []), ([1], [1, 2])):
            with self.assertRaisesRegex(ValueError, "same positive length"):
                signed_dense_product(a, b)

    def test_pinned_bases(self):
        # Label limb i with N + i*T so a permutation changes the answer.
        # From the pinned moduli, start at x=0, M=1. For each p add the least
        # nonnegative multiple of M giving x % p = N + i*T, then set M *= p.
        for basis, expected in (
            (
                THRESHOLD,
                0x5012928268acfb255a7b73b4875a5d6efa87fdfa9ee5a2fddde1215b7193aee5ca37e66cd02436,
            ),
            (TRANSPORT, 0xba2ea2e942e8d0ba46a2edbe2ec),
        ):
            residues = [N + i * T for i in range(len(basis))]
            self.assertEqual(crt(residues, basis), expected, basis)

    def test_representatives(self):
        for basis in ((17,), (3, 5, 7), THRESHOLD, TRANSPORT):
            q = prod(basis)
            half = q // 2
            cases = range(q) if q < 200 else (0, 1, half - 1, half, half + 1, q - 1)
            for x in cases:
                residues = [x % p for p in basis]
                canonical = crt(residues, basis)
                self.assertEqual(canonical, x, basis)
                signed = centered(canonical, q)
                self.assertEqual(signed, min((x, x - q), key=abs), (basis, x))
        self.assertEqual((16 % 13, centered(16, 17) % 13), (3, 12))

    def test_signed_window(self):
        self.assertEqual(reconstruct([0], [3], 1, 0, 1), 0)
        # All 1s times all 2s attains n*A*B = 16. The smallest safe P is 33.
        self.assertEqual(product([1] * 8, [2] * 8)[7], 16)
        for x in (-16, 0, 16):
            self.assertEqual(reconstruct([x % 3, x % 11], [3, 11], 8, 1, 2), x)
        for p in (17, 31, 32):
            with self.assertRaisesRegex(ValueError, "window"):
                reconstruct([0], [p], 8, 1, 2)
        # 34 is large enough, but the centered lift requires an odd modulus.
        with self.assertRaisesRegex(ValueError, "odd modulus"):
            reconstruct([0, 0], [2, 17], 8, 1, 2)
        for x in (-17, 17):
            with self.assertRaises(ValueError):
                reconstruct([x % 37], [37], 8, 1, 2)

        # With A = 2 and B = 3, the same degree needs P > 96.
        self.assertEqual(reconstruct([49], [97], 8, 2, 3), -48)
        with self.assertRaisesRegex(ValueError, "window"):
            reconstruct([0], [89], 8, 2, 3)

    def test_rounding(self):
        for q, t in ((17, 2), (17, 5), (17, 16), (105, 8)):
            for u in range(q):
                nearest = min(range(t + 1), key=lambda m: abs(m * q - t * u))
                self.assertEqual(decode(u, q, t), nearest % t, (q, t, u))

        # The step from j to j+1 occurs at u = (2j+1)Q/(2t).
        # Q is odd, so no integer phase lies exactly on a step.
        q = prod(THRESHOLD)
        for j in range(T):
            first = ((2 * j + 1) * q + 2 * T - 1) // (2 * T)
            self.assertEqual(decode(first - 1, q, T), j, j)
            self.assertEqual(decode(first, q, T), (j + 1) % T, j)

    def test_original_coordinates(self):
        self.assertEqual(interpolate([(16, 16)], 17), 16)
        self.assertEqual(interpolate([(1, 0)], 17), 0)
        self.assertEqual(interpolate([(2, 11), (5, 3)], 17), 5)
        self.assertEqual(interpolate([(1, 11), (2, 3)], 17), 2)
        for p in THRESHOLD:
            # Degree nine, evaluated at 14 distinct original coordinates.
            shares = [(x, (p - 1 + x**9 - 3 * x) % p) for x in range(2, 16)]
            for subset in itertools.combinations(shares, 10):
                self.assertEqual(interpolate(subset, p), p - 1, (p, subset))

    def test_invalid_inputs(self):
        for multiply in (product, dense_product):
            for a, b in (([], []), ([1, 2], [1])):
                with self.assertRaises(ValueError):
                    multiply(a, b)
        for q in (0, 1):
            with self.assertRaises(ValueError):
                witness(0, q)
        for x, q in ((17, 17), (-1, 17), (8, 16), (0, 1)):
            with self.assertRaises(ValueError):
                centered(x, q)
        for a, b in ((-1, 1), (1, -1), (1 << 64, 1 << 64)):
            with self.assertRaises(ValueError):
                dense_product([a], [b])
        for residues in ([], [0], [0, 13], [-1, 0]):
            with self.assertRaises(ValueError):
                crt(residues, [17, 13])
        for residues, basis in (([], []), ([0], [1]), ([1, 2], [3, 9])):
            with self.assertRaises(ValueError):
                crt(residues, basis)
        for n, a, b in ((0, 1, 1), (-1, 1, 1), (8, -1, 0), (8, 0, -1)):
            with self.assertRaisesRegex(ValueError, "window"):
                reconstruct([0], [17], n, a, b)
        for points in ([], [(0, 1)], [(1, 3), (1, 4)], [(17, 3)], [(1, -1)], [(1, 17)]):
            with self.assertRaises(ValueError):
                interpolate(points, 17)
        for u, q, t in (
            (-1, 17, 5), (17, 17, 5), (0, 16, 5),
            (0, 17, 0), (0, 17, 1), (0, 17, 17), (0, 17, 18),
        ):
            with self.subTest(u=u, q=q, t=t), self.assertRaises(ValueError):
                decode(u, q, t)


if __name__ == "__main__":
    unittest.main()
