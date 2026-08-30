# Recompute what test_scalar printed, using Python big integers and the
# reference ed25519 implementation.
import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))
from ed25519_ref import P, B, scalarmult, encode

def dec(hx):
    v = int.from_bytes(bytes.fromhex(hx), "little")
    return (v & ((1 << 255) - 1)) % P     # fe_frombytes drops bit 255

mode = None
bad_mul = n_mul = bad_sm = n_sm = 0
for line in sys.stdin:
    t = line.split()
    if line.startswith("MUL"):        mode = "mul";  continue
    if line.startswith("SCALARMULT"): mode = "sm";   continue
    if line.startswith("END"):        mode = None;   continue
    if mode == "mul" and len(t) == 3:
        a, b, c = dec(t[0]), dec(t[1]), int.from_bytes(bytes.fromhex(t[2]), "little")
        n_mul += 1
        if a * b % P != c:
            bad_mul += 1
            if bad_mul <= 3:
                print(f"  mul case {n_mul}: want {hex(a*b%P)} got {hex(c)}")
    elif mode == "sm" and len(t) == 2:
        k = int.from_bytes(bytes.fromhex(t[0]), "little")
        n_sm += 1
        if encode(scalarmult(B, k)) != bytes.fromhex(t[1]):
            bad_sm += 1
            if bad_sm <= 3:
                print(f"  k*B case {n_sm}: k={k}")

print(f"fe_mul vs Python        : {'FAIL' if bad_mul else 'ok'} ({n_mul - bad_mul}/{n_mul})")
print(f"k*B vs reference ed25519: {'FAIL' if bad_sm else 'ok'} ({n_sm - bad_sm}/{n_sm})")
sys.exit(1 if bad_mul or bad_sm or not n_mul or not n_sm else 0)
