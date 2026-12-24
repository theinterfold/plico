# SPDX-License-Identifier: LGPL-3.0-only
"""Compare the proposed ceilings with the pull request base on stdin."""
import sys


def limits(lines):
    values = {}
    for line in lines:
        key, value = line.split()
        if key in values or not value.isdecimal():
            sys.exit(f"Invalid native limit: {line.rstrip()}")
        values[key] = int(value)
    if not values:
        sys.exit("Empty native limits")
    return values


base = limits(sys.stdin)
with open("testing/native-limits.txt") as f:
    proposed = limits(f)
for key, ceiling in base.items():
    if key not in proposed or proposed[key] > ceiling:
        sys.exit(f"{key}: proposed {proposed.get(key, 'missing')}, base limit {ceiling}")
