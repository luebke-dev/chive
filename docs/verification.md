# How correctness is established

A vanity generator that produces a subtly wrong key is worse than a slow one:
the address looks right, Tor refuses to serve it, and the reason is invisible.
So nothing in chive is checked against itself.

Run everything with `make check`.

## The chain of references

Each layer is checked against something that shares no code with it.

**Scalar field and group arithmetic against Python.** `test_scalar` prints its
inputs and results as hex; `test/verify_scalar.py` recomputes them with Python
big integers and with `tools/ed25519_ref.py`, a deliberately naive ed25519
written straight from the curve equations. Covered: `fe_mul` over random inputs
plus the boundary cases 0, 1 and p−1, `k·B` for random and small scalars, that
`a · a⁻¹ = 1`, and that the byte encoding round-trips.

**The AVX-512 path against the scalar path.** `test_vector` runs 800,000
multiplications and 800,000 squarings through both and compares canonical
encodings, then the inversion, and finally 400 steps of the Montgomery chain
across all eight lanes — every `y` it produces has to match the one the Edwards
chain produces. On a CPU without AVX-512 IFMA the test reports that it skipped.

**SHA3-256 against FIPS 202.** The published test vectors for the empty string
and `"abc"`.

**The address construction against reality.** `test_host` takes a real,
published `.onion` address, decodes it, and rebuilds the address from the public
key alone. That only succeeds if base32, SHA3-256 and the checksum construction
are all correct at once — the odds of a broken implementation reproducing a
2-byte checksum by accident are 1 in 65,536.

**Constants are generated, not transcribed.** `tools/gen_consts.py` derives the
curve constants and asserts that the base point lies on the curve, that
`l·B` is the identity, and that `B` encodes to the byte string in RFC 8032.
`tools/gen_keccak.py` derives the Keccak rotation offsets and round constants
from the FIPS 202 recurrences and cross-checks four published values. CI fails
if the committed headers differ from what the generators produce.

## At runtime

Every hit is re-derived from scratch on the scalar path before anything is
written: the scalar is recomputed from the base and the lane offset, the public
key from that scalar, the address from that public key, and the prefix is
checked byte-wise. The clamping is re-verified too. A hit that fails any of this
is reported and discarded rather than written.

This is why the vector path is allowed one deliberate shortcut. After
`fe8_mul` the limbs are already in canonical form except in two cases — limb 1
landing on exactly 2^51, or `y` falling in `[p, 2^255)` — each with probability
around 2^-51. Skipping the full canonicalisation saves a measurable slice of
every candidate, and the worst it can cost is one missed candidate every few
weeks of continuous running. It cannot produce a wrong key, because the
re-derivation would catch it.

## After the fact

`tools/verify_keys.py` re-checks generated key directories from the outside,
using Python's `hashlib` and the reference ed25519:

```sh
python3 tools/verify_keys.py ./keys
```

It confirms that the stored scalar is correctly clamped, that `a·B` matches
`hs_ed25519_public_key`, that the checksum and `hostname` agree, that the
directory name matches, that the signing nonce is not zero, and that both key
files carry the headers and lengths Tor expects.

## What CI does and does not cover

The GitHub runners have no AVX-512 — the current ones are EPYC 7763, Zen 3 —
so on CI the vector tests report that they skipped and the end-to-end step
exercises the refusal path instead. That is worth having: it confirms on real
foreign hardware that the binary starts and explains itself rather than dying
on an illegal instruction, and a separate job asserts that AVX-512 appears only
inside the three functions reached after the runtime check.

But it means **the eight-way path itself is only covered by running `make check`
on a machine that has IFMA.** Closing that would take a self-hosted runner.

## Against a real Tor daemon

Everything above re-derives the address with our own code or with Python. The
last check hands the job to Tor itself:

```sh
tools/verify_with_tor.sh ./keys/<address>.onion
```

It starts a Tor daemon in a container with **only** `hs_ed25519_secret_key`
present — no hostname, no public key file — and lets Tor derive both. It then
compares the address and the public key byte for byte and fails if Tor logged
any warning or error.

If Tor's own derivation disagreed with ours, the key would simply not work in
practice, and no amount of self-consistent testing would have revealed it.

Last run: Tor 0.4.9.11 produced the same address and the same public key, with
no warnings. Needs podman or docker and network access, which is why it is not
part of `make check`.
