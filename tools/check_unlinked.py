#!/usr/bin/env python3
"""Check that generated keys share no search chain.

Candidates on one chain differ by a small multiple of 8, so a small difference
between two secret scalars means the two keys are linkable. Independent keys
differ like uniform draws from a 2^254-wide interval.

    ./chive -d keys -n 40 ab
    python3 tools/check_unlinked.py keys
"""
import itertools
import os
import sys

# Well beyond any offset a chain could reach, far below a random difference.
LIMIT = 1 << 80


def scalars(d):
    out = {}
    for name in sorted(os.listdir(d)):
        path = os.path.join(d, name, "hs_ed25519_secret_key")
        if not os.path.exists(path):
            continue
        blob = open(path, "rb").read()
        if len(blob) != 96:
            sys.exit(f"{path}: expected 96 bytes, got {len(blob)}")
        out[name] = int.from_bytes(blob[32:64], "little")
    return out


def main():
    d = sys.argv[1] if len(sys.argv) > 1 else "."
    keys = scalars(d)
    if len(keys) < 2:
        sys.exit(f"{d}: need at least two key directories, found {len(keys)}")

    smallest = None
    bad = 0
    for (na, a), (nb, b) in itertools.combinations(keys.items(), 2):
        delta = abs(a - b)
        if smallest is None or delta < smallest[0]:
            smallest = (delta, na, nb)
        if delta < LIMIT:
            print(f"linked: {na[:16]} and {nb[:16]} differ by {delta}")
            bad += 1

    n = len(keys)
    pairs = n * (n - 1) // 2
    print(f"{n} keys, {pairs} pairs")
    print(f"smallest difference: 2^{smallest[0].bit_length() - 1}")
    if bad:
        sys.exit(f"{bad} linked pair(s)")
    print("no linkable pair")


main()
