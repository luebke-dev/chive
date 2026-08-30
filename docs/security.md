# What the search does and does not expose

chive owes its speed to walking one scalar additively instead of drawing a fresh
one per candidate (see [algorithm.md](algorithm.md)). That shortcut is invisible
in a single key, but it is not invisible across several, and this note says
exactly where the line falls.

## The prefix costs nothing

A prefix constrains the public key, not the private one. Fixing the first eight
characters pins 40 bits of a 32-byte encoding; the discrete logarithm behind the
remaining key is untouched, and an attacker who wants *your* address gains
nothing from knowing it starts with `chive`. Taken on its own, a mined key is
drawn from exactly the distribution Tor itself uses: `a_base` comes from
`/dev/urandom` and is clamped, and `a_base + 8n` is only a shift inside that same
set of clamped scalars.

The second half of the expanded secret key — the signing nonce — is independent
fresh randomness, not derived from the scalar.

## Two keys from one chain are linked

Along a chain, candidate `n` has scalar `a_base + 8n`, so two candidates differ
by `8Δ` with `Δ` no larger than what the thread has enumerated. That is a small
number, and small numbers are recoverable:

* **Anyone with both public keys can prove they belong together.** Compute
  `D = P₂ − P₁` and solve `D = (8Δ)·B` for `Δ` by baby-step giant-step, which
  costs about `√Δ` group operations. A single thread runs at 57.7 M candidates
  per second, so an hour of searching spans `Δ ≈ 2⁴⁰`, and the search is roughly
  a million group operations. Seconds on a laptop. Even a month-long run only
  raises it to `2²³·⁵`.
* **Anyone with one private key can derive the other.** Same search, started
  from the known scalar.

Neither needs anything but published data and a guess about which addresses to
compare.

## Which is why a chain yields one key

`thread_avx8` retires a chain as soon as it produces a hit: further candidates in
the batch are skipped, `start_chain` draws a new scalar from `/dev/urandom`, and
the lanes are rebuilt on it. One published key per chain means no two published
keys are ever related, whether they came from one run or from twenty.

The cost is a scalar multiplication per hit — microseconds against the minutes or
hours the hit itself took. An interleaved A/B measurement across three rounds
showed no difference outside run-to-run noise.

Skipping the rest of the batch discards candidates that were valid. That is the
right trade: a missed candidate costs a fraction of a second of searching, and
the alternative is publishing a linked pair.

`tools/check_unlinked.py` tests the property directly rather than taking it on
trust. Point it at a key directory and it compares every pair of secret scalars:

```
./chive -d keys -n 40 ab
python3 tools/check_unlinked.py keys
```

Independent keys differ like uniform draws from a `2²⁵⁴`-wide interval, so for
55 keys the smallest of the 1485 gaps lands around `2²⁴³`. Keys sharing a chain
are unmistakable by comparison: the same run without the reseed produced 14
linked pairs, differing by as little as 240.

## What is still yours to handle

**The machine.** chive never transmits anything, but the key exists in memory and
then on disk. Generate on a host you trust, and treat the output directory the
way you would treat any Tor service key.

**Backups.** `hs_ed25519_secret_key` holds the expanded key, so there is no
32-byte seed to write down. This is true of every vanity generator; the file
itself is the only copy.

**Look-alike prefixes.** This is the real-world weakness of vanity onion
addresses, and it is a property of the idea rather than of the implementation.
Users recognise a service by its first few characters, and an attacker can mine a
confusable prefix exactly as cheaply as the operator mined the original — chive
being fast makes that cheaper for both sides. A prefix is a convenience, not an
authenticator.
