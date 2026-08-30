# Performance notes

Where the time goes, what moved the needle, and what looked obvious but did not
help.

## Measuring on this class of machine

The reference machine is an AMD Ryzen AI MAX+ 395 (Zen 5, 16 cores / 32 threads,
AVX-512 IFMA). It drops from about 5.1 GHz single-threaded to about 3.55 GHz
under all-core load, and a measurement affects the one that follows it. Without
a cooldown of a minute or more between runs, differences under ten percent are
noise. Every number in this file and in the README was taken after such a pause.

That is necessary but not sufficient. Background load matters more than the
cooldown does: with a browser, an editor and a local LLM container competing
for the same cores, the multi-threaded figure ranged from 300 to 530 Mkeys/s
for identical code. Comparisons only mean something when both sides are
measured alternately in the same session, which is how the table in the README
was produced.

`make bench` measures the machine you are on. It sweeps a few thread counts,
because whether simultaneous multithreading helps depends on the machine: the
second hardware thread on a core shares execution units with the first, and this
loop already keeps the vector unit busy.

## The path that got there

Starting point was a straightforward implementation on ten 32-bit limbs, the
ref10 representation.

| Change | 1 thread | 32 threads |
|---|---|---|
| 32-bit limbs | — | 28 Mkeys/s |
| Five 51-bit limbs, tuned for x86-64 | 8.2 | 49 |
| One live accumulator in `fe_mul` instead of five | — | 64 |
| **AVX-512 IFMA, eight lanes** | **59.9** | **433** |
| Mixed addition, dedicated squaring | — | 502 |
| Montgomery differential addition, two arrays | 57.7 | 474 |

The one change that mattered was AVX-512 IFMA. Everything before it was
rearranging scalar code; everything after was trimming a loop that had already
become vector-bound.

The Montgomery step is worth calling out separately because the two numbers
disagreed when it was introduced: about 11 percent in a single thread, half
that across 32. The work really did drop by roughly a tenth; at 32 threads the
power budget binds first, so less of it shows. The final column above comes
from a later, quieter measurement, which is why it does not simply continue the
earlier trend — only rows measured in the same session are comparable.

## Where the time goes now

The loop is essentially all field arithmetic — a little over one field
operation per candidate, broken down in
[algorithm.md](algorithm.md#cost-per-candidate). Measured `fe8_mul` throughput
is 1.12 ns per field multiplication (eight lanes in parallel), `fe8_sq`
0.89 ns.

`fe8_mul` compiles to roughly 116 instructions, 50 of them IFMA. At an IFMA
throughput of about two per cycle that is a floor of 25 cycles; the measured
figure is 32. The remaining gap is glue — carry propagation, the shift that
realigns the high halves, the reduction by 19 — which partly overlaps with the
multiplies.

## Two things that did not work

Both are documented here rather than deleted, because the reasoning that made
them look promising was sound and the measurement is the only thing that
settled it.

**Hand-written `mulx` assembly for the scalar multiplication.** The portable C
version compiles to 285 instructions, 67 of them `mov`: five 128-bit
accumulators, five `a` limbs, five `b` limbs and four 19-multiples are 19 live
values for 15 registers, so the compiler spills. An assembly version that keeps
`b` in memory and lets `mulx` work against the memory operand needs 138
instructions and measured **2.7x faster in isolation** — 30 cycles against 82.

Inside the real loop it was **slower**: 7.6 against 8.2 Mkeys/s per thread. As a
function call it blocks inlining, and with inlining the compiler hoists the
19-multiples of the fixed step point out of the loop and keeps intermediates in
registers. That was worth more than the better register allocation inside the
multiply.

The natural follow-up — write the whole loop in assembly, so the call overhead
disappears — is the wrong direction now. IFMA does a field multiplication in
about four cycles per lane against the hand-written scalar version's 30. The
assembly file has been removed; the finding is the part worth keeping.

**Assembly for the vector kernels** was checked too, since register pressure was
what made it pay off in the scalar case. The generated `fe8_mul` has **zero
stack spills** and uses 23 of the 32 zmm registers, and the kernel already sits
close to the IFMA throughput ceiling. There is little there to win, and CI
asserts the property that actually matters instead: AVX-512 instructions appear
only inside `fe8_mul`, `fe8_sq` and `thread_avx8`, all of which are reached only
after the runtime check.

**Larger inversion batches.** Theory says going from a batch of 64 to 256 should
gain around 17 percent, since the inversion spreads over four times as many
candidates. Measured, 64 through 512 all land within two percent of each other:
the memory traffic of the batch arrays becomes the limit first. The default is
128.

## Why radix 2^51 and not 2^52

Radix 2^52 looks like the natural fit for IFMA: the high half of a product
would then align exactly with the next limb, so `madd52hi` could accumulate
straight into it. That removes the realignment shift and the separate high
accumulators — about 16 vector operations out of roughly 114 in `fe8_mul`.

It loses more than that in two places.

**The wrap-around factor grows 32-fold.** Five limbs of 52 bits span 260 bits,
so the fold is `2^260 ≡ 2^5 · 19 = 608` rather than 19. Multiplying by 608 takes
three shifts and two adds instead of two and two, across five limbs, and the
accumulators have to be carried down before the fold or `608 · acc` overflows 64
bits. That is roughly 42 operations against 26.

**The result stops being canonical by construction.** Five limbs of 51 bits span
exactly 255 bits, so after the carry chain the value is below 2^255 and is
therefore the canonical representative, except for the 19 values in
`[p, 2^255)`. That is what lets the prefix check read the low 64 bits directly
— three vector operations for eight candidates.

With 52-bit limbs the carry chain leaves a value below 2^260, which can be any
of about 32 representatives of the same residue. The low bits would be wrong
for most candidates unless an extra reduction step ran per candidate.

Counted out, radix 2^52 lands at around 76 glue operations against 64. The
alignment is prettier and the arithmetic is worse.

## Still open

* **The glue in `fe8_mul`.** 50 of its roughly 114 operations are IFMA; the
  rest is carry propagation, the shift that realigns the high halves, and the
  reduction by 19. The IFMA floor is about 25 cycles and the measured figure is
  32, so that glue is not fully hidden behind the multiplies.
* **CI cannot exercise the vector path.** GitHub's runners have no AVX-512, so
  `make check` on a machine with IFMA is the only thing that covers it. See
  [verification.md](verification.md).
* **The Tor check is not part of CI** either. `tools/verify_with_tor.sh` needs a
  container runtime and network access, so it is run by hand.
* **A benchmark on a truly idle machine.** The comparison in the README was
  taken at a load average of 1.6 on 32 threads, so roughly four percent of the
  machine was busy elsewhere. Good enough for the ratios, and the absolute
  figures are a floor rather than a ceiling.
