# How chive works

A Tor v3 onion address is the base32 encoding of

```
public key (32 bytes) || checksum (2 bytes) || version (1 byte)
```

where `checksum = SHA3-256(".onion checksum" || public key || version)[0:2]` and
the version is `0x03`. The first `n` characters of the address are therefore the
first `5n` bits of the ed25519 public key. Finding a vanity address means
finding a secret scalar whose public key starts with the bits you want, and
there is no way around trying candidates until one matches.

What separates a fast generator from a slow one is the cost of a single
candidate.

## Walking instead of jumping

The obvious approach draws a random scalar `a` per candidate and computes
`A = a·B`. That scalar multiplication is around 250 point doublings, and it is where a
naive generator spends essentially all of its time.

chive picks **one** random starting scalar, computes its point once, and then
walks:

```
a, a+8, a+16, …          scalars
P, P+8B, P+16B, …        points
```

Each step is a single point addition. The step of 8 rather than 1 keeps the
scalar a multiple of 8, which is what ed25519 clamping requires, so every
candidate along the way is a valid key.

Candidates on one walk are related by a known offset, so a walk is abandoned as
soon as it yields a hit and the next one starts on fresh randomness. The reason
is in [security.md](security.md).

## Only the y coordinate

An ed25519 public key encodes the `y` coordinate little-endian, with bit 255
carrying the sign of `x`. The prefix depends only on the low bits of `y`, so `x`
never has to be computed at all.

This also caps the prefix length at 49 characters: character 50 would cover
stream bit 248, which is that sign bit. Not a practical restriction — anything
past roughly 14 characters is out of reach on any hardware.

## The Montgomery form

Curve25519 and ed25519 are birationally equivalent through a Möbius
transformation:

```
u = (1 + y) / (1 - y)        y = (u - 1) / (u + 1) = (X - Z) / (X + Z)
```

On the Montgomery form, differential addition — computing `P + Q` when `P - Q`
is known — costs **four multiplications and two squarings**, against seven
multiplications for a mixed addition in extended Edwards coordinates. It also
works purely in `(X:Z)` and never touches `x`.

Because the step `Q` is fixed, `P - Q` is just the previous point, so chive
carries it along. `X + Z` and `X - Z` both fall out of the addition, which means
recovering `y` for the prefix check is free.

That `+P` and `-P` share the same `u` is harmless here: they share the same `y`
too, and `y` is all the prefix depends on.

## Batch inversion

Getting `y` from projective coordinates needs a division, and a field inversion
costs about 265 multiplications — far more than the point step itself.
Montgomery's trick shares one inversion across a whole batch:

```
forward   c_i = B_i · (A_0 ⋯ A_{i-1})      accumulate the product of all A
          one inversion of the total
backward  y_i = c_i · inv_i                inv_{i-1} = inv_i · A_i
```

Folding the numerator into the forward pass means only two arrays have to be
kept instead of three, which halves the memory traffic and lets a larger batch
fit in cache.

At a batch of 128 the inversion costs under two field operations per eight
candidates.

## Eight lanes with AVX-512 IFMA

`VPMADD52LUQ` and `VPMADD52HUQ` multiply two 52-bit numbers and add the low or
high half of the product onto an accumulator — one instruction for eight
multiplications, and exactly what a field multiplication is built from.

chive keeps five limbs of 51 bits, each limb a `__m512i` with eight lanes, so
one lane carries one complete field element. Radix 2^51 rather than 2^52 keeps
the wrap-around factor at a plain 19; the price is one extra shift, because the
high half of a product then lands one bit low relative to the next limb.

Each thread runs eight independent search chains. Lane `L` starts at
`a_base + 8L` and advances by 64, so the step point `64·B` is the same in every
lane and is broadcast once.

Squaring uses `a_i·a_j = a_j·a_i` and needs 15 products instead of 25. That
matters more than it looks: 254 of the 265 operations in a field inversion are
squarings.

Measured against the scalar path: about **thirty times faster** per field
multiplication.

## The prefix check stays vectorised

The low 64 bits of `y` cover prefixes up to 12 characters, so the whole test is
three vector operations for eight candidates: mask, compare, branch on the
resulting bitmask. Only an actual hit leaves the vector path.

## Cost per candidate

Per group of eight candidates, with a batch of 128:

| Step | Cost |
|---|---|
| Montgomery differential addition | 4 mul + 2 sqr |
| Numerator times running product | 1 mul |
| Accumulate the denominator | 1 mul |
| Backward pass | 2 mul |
| Inversion, amortised | ~2 sqr |

So eight multiplications and four squarings for eight candidates, which is a
little over one field operation each.
