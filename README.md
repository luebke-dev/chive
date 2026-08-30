# chive

A vanity address generator for Tor onion v3 services, built around AVX-512
IFMA.

```
$ chive chive
1 prefix(es), about 3.36e+07 candidates per hit on average.
Field arithmetic: AVX-512 IFMA, 8 lanes.

Measuring, 3s each:
   16 threads     418.5 Mkeys/s
   24 threads     405.0 Mkeys/s
   32 threads     440.6 Mkeys/s
Using 32 threads; expected time to a hit: ~1 min

chive2rs5xzgyz2lt7gobdw4g5ryo4rhk4hj3jt6h5bo5en3dxdyooad.onion
```

The key lands in `chive2rs5….onion/` as the three files Tor expects.

## Requirements

* x86-64 with **AVX-512 IFMA** — AMD Zen 4 and Zen 5, Intel Ice Lake and later
  server parts. Recent Intel desktop chips do not have it.
* A C++17 compiler and `make`. Python 3 only for the tests.

There is deliberately no half-speed fallback. Without IFMA, chive tells you so
and points at [onion-vanity-address][ova] and [mkp224o][mkp], which cover that
ground better than a scalar version of this would.

`chive --list` reports what your CPU offers.

## Install

```sh
git clone <repository> && cd chive
make
sudo make install          # optional, installs to /usr/local/bin
```

The default build targets `x86-64-v2` and reaches AVX-512 through function
attributes plus a runtime check, so the binary starts anywhere and only uses
the instructions when they are present. `make NATIVE=1` pins it to the build
machine and gains nothing measurable.

## Usage

```sh
chive torrect                      # search, stop after one hit
chive -d ./keys -n 5 torrect       # five hits, into ./keys
chive chive shallot scallion       # several prefixes at once
chive -j 16 torrect                # fix the thread count
chive --bench                      # only measure this machine
```

| Option | Meaning |
|---|---|
| `-d DIR` | where to write the keys (default `.`) |
| `-n N` | stop after N hits (`0` = never stop) |
| `-j N` | thread count (default: measure and pick) |
| `--bench [S]` | only measure, S seconds per configuration |
| `--list` | report what the CPU offers and exit |
| `--version` | print the version |
| `-q` | print hits only |

Prefixes use `a`–`z` and `2`–`7`. Base32 has no `0`, `1`, `8` or `9`, so those
cannot appear in an onion address at all.

Without `-j`, chive measures a few thread counts and picks the best. Whether
simultaneous multithreading helps depends on the machine, so it is worth
measuring rather than assuming.

## How long it takes

Every character multiplies the work by 32. At 470 Mkeys/s:

| Prefix | Candidates | Expected time |
|---|---|---|
| 6 characters | 1.1 · 10⁹ | ~2 s |
| 7 characters | 3.4 · 10¹⁰ | ~1 min |
| 8 characters | 1.1 · 10¹² | ~40 min |
| 9 characters | 3.5 · 10¹³ | ~21 h |
| 10 characters | 1.1 · 10¹⁵ | ~4 weeks |
| 11 characters | 3.6 · 10¹⁶ | ~2.4 years |

These are averages of a memoryless process: half the time you are faster, and
there is no progress to be made towards a hit.

## Benchmarks

Reference machine: AMD Ryzen AI MAX+ 395 (Zen 5, 16 cores / 32 threads,
AVX-512 IFMA), 32 threads unless noted.

All three miners measured **alternately** in the same session, with a pause
between every run, so none of them got a systematically better moment:

| Round | chive | [onion-vanity-address][ova] | [mkp224o][mkp] |
|---|---|---|---|
| 1 | 461.3 Mkeys/s | 200.3 Mkeys/s | 61.3 Mkeys/s |
| 2 | 482.6 Mkeys/s | 201.4 Mkeys/s | 61.6 Mkeys/s |
| 3 | 477.9 Mkeys/s | *(discarded)* | *(discarded)* |
| **mean** | **473.9** | **200.9** | **61.4** |

**2.4x the Go implementation and 7.7x mkp224o**, on the same silicon and in the
same session. Round three was dropped for the other two because background load
appeared partway through it; chive's third round ran before that and is
consistent with the first two.

A single chive thread reaches **57.7 Mkeys/s** — close to what mkp224o manages
across all 32.

Thread scaling is worth a look: 16 threads reach 418.5 Mkeys/s against 440.6 at
32, so the second hardware thread per core adds about five percent. One thread
per core already keeps the vector unit busy. That is why `chive` measures thread
counts instead of assuming, and why it is worth running `make bench` on your own
machine.

## Installing a key into Tor

```sh
sudo cp -r keys/chive*.onion /var/lib/tor/myservice
sudo chown -R toranon:toranon /var/lib/tor/myservice
sudo chmod 700 /var/lib/tor/myservice
sudo chmod 600 /var/lib/tor/myservice/hs_ed25519_secret_key
```

In `/etc/tor/torrc`:

```
HiddenServiceDir /var/lib/tor/myservice
HiddenServicePort 80 127.0.0.1:8080
```

`hs_ed25519_secret_key` **is** the identity of the service. Anyone holding it
can take the service over. Never commit it, and never let a machine you do not
control generate it for you.

## Verifying

```sh
make check                              # the full test chain
python3 tools/verify_keys.py ./keys     # re-check generated keys independently
tools/verify_with_tor.sh ./keys/<addr>.onion   # let a real Tor derive it
```

The last one hands Tor nothing but the secret key and compares the address and
public key Tor derives on its own. Details in
[docs/verification.md](docs/verification.md).

## Documentation

* [docs/algorithm.md](docs/algorithm.md) — why a candidate costs about one
  field operation instead of a scalar multiplication
* [docs/performance.md](docs/performance.md) — where the time goes, and two
  optimisations that looked obvious and were not
* [docs/verification.md](docs/verification.md) — how correctness is established
* [docs/security.md](docs/security.md) — what the additive search does and does
  not expose

## Security

Starting scalars come from `/dev/urandom` and are clamped as ed25519 requires.
A thread then derives its candidates additively from that scalar, which is where
the speed comes from — but a chain is retired the moment it produces a hit, and
the next key starts on fresh randomness. Two keys from one run are therefore no
more related than two keys from two separate runs.

This matters because keys taken from the same chain differ by a small, known
multiple of the base point: anyone holding both public keys could prove they
belong together, and anyone holding one private key could derive the other.

Generate keys on a machine you trust. And note that a vanity prefix is not an
identity — an attacker can mine a confusable prefix as cheaply as you mined
yours. [docs/security.md](docs/security.md) works through all of this.

## License

MIT, see [LICENSE](LICENSE).

[ova]: https://github.com/AlexanderYastrebov/onion-vanity-address
[mkp]: https://github.com/cathugger/mkp224o
