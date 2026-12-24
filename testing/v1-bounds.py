# SPDX-License-Identifier: LGPL-3.0-only
"""Unbounded integer check for the V1 level-zero definitions, public inputs only."""

d, t, f, B, E = 16384, 65537, 5000, 20, 438110171750601850880
primes = (4503599637200897, 4503599635628033, 4503599634644993,
          4503599634579457, 4503599633989633, 4503599632613377)
Q = 1
for q in primes:
    Q *= q

for _ in range(3):
    parties, config, bound = input().split()
    S, sm = int(parties), int(bound, 16)
    # S=N bounds both aggregate ternary norms, even for H<N contributors.
    # The reference budgets |u|<=20. Row-zero encryption uses |u|<=1.
    L, G = len(primes), max(primes)
    R = (d*L*S + 2*d*d*L*L*S*S)*G*S*B
    assert d*L*G*S*B*(1+2*d*S) <= R
    bc = f*(d*B*S*B + E + d*B*S + Q % t)
    z = f*(t*(E+2*d*S*B) + t-1)
    for level in range(4):
        # tA=Qp+z. Use the same smudging allowance even below depth 3.
        print(parties, level, bc, z)
        assert z + (t-1)*(Q % t) <= t*bc
        assert 2*(bc+S*sm) < Q//t
        assert 2*(z+t*S*sm) < Q
        assert 2*(t*(bc+S*sm)+(t-1)*(Q % t)) < Q
        if level == 3:
            assert sm == (1 << 46)*d*bc, config
            break
        # Cross terms, quadratic error, rounding of all three components,
        # and relinearization. Round each contribution upwards.
        u = (t*(Q//2)*(1+d*S)+z)//Q
        z = 2*d*u*z + (d*z*z+Q-1)//Q + (t*(1+d*S+d*d*S*S)+1)//2 + t*R
        bc = 2*t*d*d*S*bc + R
