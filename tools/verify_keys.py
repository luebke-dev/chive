"""Independently re-check generated key directories.

Scalar -> public key -> checksum -> address, plus the file formats Tor
expects. Uses Python's hashlib and the reference ed25519, so it shares no
code with the generator.

Usage: python3 tools/verify_keys.py <directory>"""
import sys, pathlib, hashlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from ed25519_ref import B, scalarmult, encode

B32 = "abcdefghijklmnopqrstuvwxyz234567"

def b32(data):
    bits = "".join(f"{b:08b}" for b in data)
    return "".join(B32[int(bits[i:i+5], 2)] for i in range(0, len(bits), 5))

def address(pub):
    chk = hashlib.sha3_256(b".onion checksum" + pub + b"\x03").digest()[:2]
    return b32(pub + chk + b"\x03")

bad = ok = 0
for d in sorted(pathlib.Path(sys.argv[1]).glob("*.onion")):
    sk = (d / "hs_ed25519_secret_key").read_bytes()
    pk = (d / "hs_ed25519_public_key").read_bytes()
    hn = (d / "hostname").read_text().strip()
    errs = []

    if len(sk) != 96 or not sk.startswith(b"== ed25519v1-secret: type0 =="):
        errs.append("secret key file: bad header or length")
    if len(pk) != 64 or not pk.startswith(b"== ed25519v1-public: type0 =="):
        errs.append("public key file: bad header or length")

    a = sk[32:64]
    if a[0] & 7 or a[31] & 0x80 or not (a[31] & 0x40):
        errs.append("scalar is not correctly clamped")
    if sk[64:96] == bytes(32):
        errs.append("signing nonce is all zero")

    pub = encode(scalarmult(B, int.from_bytes(a, "little")))
    if pub != pk[32:64]:
        errs.append("a*B does not match hs_ed25519_public_key")
    addr = address(pub)
    if addr + ".onion" != hn:
        errs.append(f"hostname mismatch: {hn} vs {addr}.onion")
    if d.name != hn:
        errs.append("directory name does not match hostname")

    if errs:
        bad += 1
        print(f"FAIL {d.name}")
        for e in errs: print("   ", e)
    else:
        ok += 1
        print(f"ok   {hn}")
print(f"\n{ok} valid, {bad} bad")
sys.exit(1 if bad or not ok else 0)
