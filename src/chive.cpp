// chive - a vanity address generator for Tor onion v3 services.
//
// This file is the driver: option handling, the search threads, thread-count
// measurement, and turning a hit into a key directory. The arithmetic lives in
// fe8.h and ge8.h, the address construction in host.h.
//
// For why the search is shaped the way it is, see docs/algorithm.md.
#include <cstdio>
#include <cstdlib>
#include <stdlib.h>

#include "fe.h"
#include "ge.h"
#if !defined(__x86_64__)
#error "chive targets x86-64 with AVX-512 IFMA. See the README for alternatives."
#endif
#include "ge8.h"
#include "host.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifndef CHIVE_VERSION
#define CHIVE_VERSION "unknown"
#endif

#define MAXPFX 16

#ifndef CPU_BATCH8
#define CPU_BATCH8 128        // fe8 entries per inversion, so 8*128 candidates
#endif

struct Options {
    std::vector<std::string> prefixes;
    std::string outdir = ".";
    int want = 1;
    int threads = -1;                  // -1 means: measure and decide
    double bench_secs = 3.0;
    bool bench_only = false;
    bool list_only = false;
    bool quiet = false;
};

struct Ctx {
    Options opt;
    uint8_t target[MAXPFX][32];
    uint8_t mask[MAXPFX][32];
    int nbytes[MAXPFX];
    int npfx = 0;
};

static std::mutex g_out;
static std::atomic<int>  g_found{0};
static std::atomic<bool> g_stop{false};
static std::atomic<unsigned long long> g_count{0};

// 256-bit little-endian scalar: a += v
static void scalar_add_u128(uint8_t a[32], unsigned __int128 v) {
    unsigned __int128 carry = v;
    for (int i = 0; i < 32 && carry; ++i) {
        const unsigned __int128 s = (unsigned __int128)a[i] + (carry & 0xff);
        a[i] = (uint8_t)s;
        carry = (carry >> 8) + (s >> 8);
    }
}

static void clamp_scalar(uint8_t a[32]) {
    a[0]  &= 248;     // a multiple of 8; the step size preserves that
    a[31] &= 63;      // clear bit 255
    a[31] |= 64;      // set bit 254
}

// Take a hit, re-derive it independently, and write it out.
static void submit_hit(const Ctx &ctx, const uint8_t a_base[32],
                       unsigned __int128 delta, int pfx) {
    uint8_t a[32];
    memcpy(a, a_base, 32);
    scalar_add_u128(a, delta);

    ge_p3 pk3;
    ge_scalarmult_base_vartime(&pk3, a);
    uint8_t pub[32];
    ge_p3_tobytes(pub, &pk3);
    char addr[57];
    onion_address(addr, pub);

    bool ok = true;
    for (int b = 0; b < ctx.nbytes[pfx]; ++b)
        if ((pub[b] & ctx.mask[pfx][b]) != ctx.target[pfx][b]) { ok = false; break; }
    if (!ok || (a[0] & 7) || ((a[31] & 0xc0) != 0x40)) {
        std::lock_guard<std::mutex> lk(g_out);
        fprintf(stderr, "\nA hit failed re-derivation (%s). Please report this.\n", addr);
        return;
    }

    uint8_t secret[64];
    memcpy(secret, a, 32);
    random_bytes(secret + 32, 32);        // signing nonce; must stay secret

    {
        std::lock_guard<std::mutex> lk(g_out);
        printf("%s.onion\n", addr);
        fflush(stdout);
        if (write_service_dir(ctx.opt.outdir.c_str(), addr, secret, pub) != 0)
            fprintf(stderr, "  Could not write the key directory.\n");
    }
    const int nf = g_found.fetch_add(1) + 1;
    if (ctx.opt.want > 0 && nf >= ctx.opt.want) g_stop.store(true);
}

static bool expired(std::chrono::steady_clock::time_point end, bool limited) {
    return limited && std::chrono::steady_clock::now() >= end;
}

// Does this CPU support the eight-way path? Decided at runtime so the same
// binary starts everywhere.
static bool cpu_has_avx512ifma(void) {
    static const bool ok = __builtin_cpu_supports("avx512ifma")
                        && __builtin_cpu_supports("avx512vl")
                        && __builtin_cpu_supports("avx512dq");
    return ok;
}

// ------------------------------------------------------------ search chains

// Turn the prefixes into a 64-bit compare over the low eight bytes of y.
// Covers prefixes up to 12 characters exactly; beyond that it acts as a
// prefilter and the byte-wise check below settles it.
struct Filter { uint64_t target, mask; };

static void build_filters(const Ctx &ctx, Filter *f) {
    for (int p = 0; p < ctx.npfx; ++p) {
        uint64_t t = 0, m = 0;
        for (int b = 0; b < 8 && b < ctx.nbytes[p]; ++b) {
            t |= (uint64_t)ctx.target[p][b] << (8 * b);
            m |= (uint64_t)ctx.mask[p][b]   << (8 * b);
        }
        f[p].target = t;
        f[p].mask = m;
    }
}

// Draw a fresh starting scalar and place the eight lanes on it. Lane L sits at
// a_base + 8L and every lane then advances by 64 per step, so a single step
// point 64*B serves all eight and can be broadcast.
FE8_TARGET
static void start_chain(uint8_t a_base[32], ge8_mont *cur, ge8_mont *prev,
                        const ge_cached *cstep) {
    random_bytes(a_base, 32);
    clamp_scalar(a_base);

    ge_p3 base;
    ge_scalarmult_base_vartime(&base, a_base);

    ge_p3 g8; ge_base8(&g8);
    ge_cached cg8; ge_p3_to_cached(&cg8, &g8);
    ge_p3 lanes[8];
    lanes[0] = base;
    for (int L = 1; L < 8; ++L) {
        ge_p1p1 t; ge_add(&t, &lanes[L - 1], &cg8); ge_p1p1_to_p3(&lanes[L], &t);
    }

    // Differential addition also needs the predecessor P - Q for each lane.
    uint64_t CX[8][5], CZ[8][5], PX[8][5], PZ[8][5];
    for (int L = 0; L < 8; ++L) {
        fe mx, mz;
        ge_to_mont(mx, mz, &lanes[L]);
        memcpy(CX[L], mx, 40); memcpy(CZ[L], mz, 40);
        ge_p3 pv; ge_p1p1 t;
        ge_sub(&t, &lanes[L], cstep); ge_p1p1_to_p3(&pv, &t);
        ge_to_mont(mx, mz, &pv);
        memcpy(PX[L], mx, 40); memcpy(PZ[L], mz, 40);
    }
    ge8_mont_from_lanes(cur, CX, CZ);
    ge8_mont_from_lanes(prev, PX, PZ);
}

// Eight search chains in one thread, restarted on fresh randomness after every
// hit so that no two published keys share a chain.
FE8_TARGET
static void thread_avx8(const Ctx &ctx, std::atomic<bool> &local_stop,
                        std::chrono::steady_clock::time_point end, bool limited) {
    // Raw storage rather than std::vector: instantiating the container would
    // touch __m512i outside this target attribute, and the binary would then
    // fail to start on a CPU without AVX-512.
    void *raw = nullptr;
    if (posix_memalign(&raw, 64, (size_t)2 * CPU_BATCH8 * sizeof(fe8)) != 0 || !raw) {
        fprintf(stderr, "Could not allocate batch storage.\n");
        return;
    }
    fe8 *Cs = (fe8 *)raw;
    fe8 *As = Cs + CPU_BATCH8;

    // Step 64*B, normalised to affine and converted to Montgomery form. It does
    // not depend on the starting scalar, so it outlives a reseed.
    uint8_t k64[32] = {0}; k64[0] = 64;
    ge_p3 step; ge_scalarmult_base_vartime(&step, k64);
    ge_cached cstep; ge_p3_to_cached(&cstep, &step);

    ge_p3 stepAff = step; ge_p3_normalize(&stepAff);
    fe qx, qz, qzi, qa, qb;
    ge_to_mont(qx, qz, &stepAff);
    fe_invert(qzi, qz); fe_mul(qx, qx, qzi); fe_1(qz);
    fe_add(qa, qx, qz); fe_sub(qb, qx, qz);
    fe8 QA, QB; fe8_broadcast(&QA, qa); fe8_broadcast(&QB, qb);

    uint8_t a_base[32];
    ge8_mont cur, prev;
    start_chain(a_base, &cur, &prev, &cstep);

    Filter f[MAXPFX];
    build_filters(ctx, f);
    __m512i vtarget[MAXPFX], vmask[MAXPFX];
    for (int p = 0; p < ctx.npfx; ++p) {
        vtarget[p] = _mm512_set1_epi64((long long)f[p].target);
        vmask[p]   = _mm512_set1_epi64((long long)f[p].mask);
    }

    unsigned long long j = 0;
    while (!local_stop.load(std::memory_order_relaxed) && !g_stop.load(std::memory_order_relaxed)) {
        if (expired(end, limited)) break;

        bool reseed = false;
        fe8 acc; fe8_one(&acc);
        for (int i = 0; i < CPU_BATCH8; ++i) {
            fe8 A, B;
            ge8_mont newcur;
            ge8_mont_step(&newcur, &A, &B, &cur, &prev, &QA, &QB);
            fe8_mul(&Cs[i], &B, &acc);      // numerator times the running product
            fe8_copy(&As[i], &A);
            fe8_mul(&acc, &acc, &A);
            prev = cur;
            cur = newcur;
        }
        fe8 inv; fe8_invert(&inv, &acc);

        for (int i = CPU_BATCH8 - 1; i >= 0; --i) {
            fe8 y;
            fe8_mul(&y, &Cs[i], &inv);      // y_i = B_i / A_i
            fe8_mul(&inv, &inv, &As[i]);

            // fe8_mul already leaves limbs at 51 bits, so no canonicalisation
            // here. Two cases escape that, each with probability around 2^-51,
            // and both only ever cost a missed candidate -- see
            // docs/verification.md.
            const __m512i low = fe8_low64(&y);

            for (int p = 0; p < ctx.npfx; ++p) {
                const __mmask8 hit = _mm512_cmpeq_epi64_mask(
                    _mm512_and_si512(low, vmask[p]), vtarget[p]);
                if (__builtin_expect(hit != 0 && !reseed, 0)) {
                    uint64_t Yl[8][5];
                    fe8_store(Yl, &y);
                    for (int L = 0; L < 8; ++L) {
                        if (!((hit >> L) & 1)) continue;
                        fe yl; memcpy(yl, Yl[L], sizeof yl);
                        uint8_t pk[32];
                        fe_tobytes(pk, yl);
                        bool ok = true;
                        for (int b = 0; b < ctx.nbytes[p]; ++b)
                            if ((pk[b] & ctx.mask[p][b]) != ctx.target[p][b]) { ok = false; break; }
                        if (!ok) continue;
                        const unsigned __int128 n = (unsigned __int128)L
                                                  + (unsigned __int128)8 * (j + i);
                        submit_hit(ctx, a_base, (unsigned __int128)8 * n, p);
                        reseed = true;
                        break;
                    }
                }
            }
        }
        j += CPU_BATCH8;
        g_count.fetch_add((unsigned long long)CPU_BATCH8 * 8, std::memory_order_relaxed);

        // Two keys from one chain differ by a small known multiple of the base
        // point, which is enough to link them or to derive one from the other.
        // A chain therefore yields at most one key: further candidates in this
        // batch were skipped above, and the chain restarts on fresh randomness.
        if (reseed && !g_stop.load(std::memory_order_relaxed)) {
            start_chain(a_base, &cur, &prev, &cstep);
            j = 0;
        }
    }
    free(raw);
}

// Run nthreads chains. Returns the measured rate in candidates per second;
// secs <= 0 means run until a hit or an interrupt.
static double run(const Ctx &ctx, int nthreads, double secs) {
    const bool limited = secs > 0;
    const auto t0 = std::chrono::steady_clock::now();
    const auto end = t0 + std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                              std::chrono::duration<double>(limited ? secs : 0));
    std::atomic<bool> local_stop{false};
    const unsigned long long before = g_count.load();

    std::vector<std::thread> ts;
    for (int i = 0; i < nthreads; ++i)
        ts.emplace_back(thread_avx8, std::cref(ctx), std::ref(local_stop), end, limited);
    for (auto &t : ts) t.join();

    const double el = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return el > 0 ? (double)(g_count.load() - before) / el : 0;
}

// -------------------------------------------------------- thread count

// Whether simultaneous multithreading helps depends on the machine: the second
// hardware thread on a core shares execution units with the first, and this
// loop already keeps the vector unit busy. So measure instead of assuming.
struct Cfg { int threads; double rate; };

static std::vector<Cfg> candidate_configs(int hw) {
    std::vector<int> want{hw};
    if (hw >= 4)  want.push_back(hw / 2);
    if (hw >= 16) want.push_back(hw * 3 / 4);
    std::sort(want.begin(), want.end());
    want.erase(std::unique(want.begin(), want.end()), want.end());
    std::vector<Cfg> cs;
    for (int t : want) cs.push_back({t, 0.0});
    return cs;
}

static void usage(const char *p) {
    fprintf(stderr,
        "chive %s - vanity address generator for Tor onion v3 services\n\n"
        "Usage: %s [options] PREFIX [PREFIX ...]\n\n"
        "  -d DIR      where to write the keys (default: .)\n"
        "  -n N        stop after N hits (default: 1, 0 = never stop)\n"
        "  -j N        thread count (default: measure and pick)\n"
        "  --bench [S] only measure, S seconds per configuration (default: 3)\n"
        "  --list      report what the CPU offers and exit\n"
        "  --version   print the version and exit\n"
        "  -q          print hits only\n\n"
        "Prefixes use a-z and 2-7. Base32 has no 0, 1, 8 or 9. Several\n"
        "prefixes are searched at the same time.\n", CHIVE_VERSION, p);
}

int main(int argc, char **argv) {
    Ctx ctx;
    Options &opt = ctx.opt;

    int i = 1;
    for (; i < argc; ++i) {
        const char *a = argv[i];
        if (a[0] != '-' || a[1] == 0) break;
        if      (!strcmp(a, "-d") && i + 1 < argc) opt.outdir = argv[++i];
        else if (!strcmp(a, "-n") && i + 1 < argc) opt.want = atoi(argv[++i]);
        else if (!strcmp(a, "-j") && i + 1 < argc) opt.threads = atoi(argv[++i]);
        else if (!strcmp(a, "--bench")) {
            opt.bench_only = true;
            if (i + 1 < argc && argv[i + 1][0] >= '0' && argv[i + 1][0] <= '9')
                opt.bench_secs = atof(argv[++i]);
        }
        else if (!strcmp(a, "--list")) opt.list_only = true;
        else if (!strcmp(a, "--version")) { printf("chive %s\n", CHIVE_VERSION); return 0; }
        else if (!strcmp(a, "-q")) opt.quiet = true;
        else { usage(argv[0]); return 2; }
    }
    for (; i < argc; ++i) opt.prefixes.push_back(argv[i]);

    int hw = (int)std::thread::hardware_concurrency();
    if (hw < 1) hw = 1;

    if (opt.list_only) {
        printf("hardware threads : %d\n", hw);
        printf("AVX-512 IFMA     : %s\n", cpu_has_avx512ifma() ? "yes" : "no");
        return cpu_has_avx512ifma() ? 0 : 1;
    }

    // chive is built around AVX-512 IFMA and has no half-speed fallback on
    // purpose: without it, mkp224o and onion-vanity-address already cover the
    // ground better than a scalar version of this would.
    if (!cpu_has_avx512ifma()) {
        fprintf(stderr,
            "This CPU has no AVX-512 IFMA, which chive is built around.\n"
            "\n"
            "AVX-512 IFMA is present on AMD Zen 4 and Zen 5, and on Intel\n"
            "Ice Lake and later server parts. Recent Intel desktop chips do\n"
            "not have it.\n"
            "\n"
            "For those, use one of:\n"
            "  https://github.com/AlexanderYastrebov/onion-vanity-address\n"
            "  https://github.com/cathugger/mkp224o\n");
        return 1;
    }
    if (opt.prefixes.empty()) { usage(argv[0]); return 2; }
    if ((int)opt.prefixes.size() > MAXPFX) {
        fprintf(stderr, "At most %d prefixes.\n", MAXPFX);
        return 2;
    }

    memset(ctx.target, 0, sizeof ctx.target);
    memset(ctx.mask, 0, sizeof ctx.mask);
    memset(ctx.nbytes, 0, sizeof ctx.nbytes);
    double expect = 0;
    for (size_t k = 0; k < opt.prefixes.size(); ++k) {
        const int rc = prefix_to_mask(opt.prefixes[k].c_str(), ctx.target[k], ctx.mask[k],
                                      &ctx.nbytes[k]);
        if (rc == -1) {
            fprintf(stderr, "Prefix \"%s\": length must be between 1 and 49.\n",
                    opt.prefixes[k].c_str());
            return 2;
        }
        if (rc == -2) {
            fprintf(stderr, "Prefix \"%s\" has characters outside the base32 alphabet. "
                            "Use a-z and 2-7; there is no 0, 1, 8 or 9.\n",
                    opt.prefixes[k].c_str());
            return 2;
        }
        expect += pow(2.0, -5.0 * (double)opt.prefixes[k].size());
    }
    ctx.npfx = (int)opt.prefixes.size();

    if (!opt.quiet) {
        fprintf(stderr, "%d prefix(es), about %.3g candidates per hit on average.\n",
                ctx.npfx, 1.0 / expect);
        fprintf(stderr, "Field arithmetic: AVX-512 IFMA, 8 lanes.\n");
    }

    int threads = opt.threads;
    double rate = 0;
    if (threads <= 0 || opt.bench_only) {
        std::vector<Cfg> cfgs = opt.threads > 0 ? std::vector<Cfg>{{opt.threads, 0.0}}
                                                : candidate_configs(hw);
        if (!opt.quiet) fprintf(stderr, "\nMeasuring, %.0fs each:\n", opt.bench_secs);
        for (size_t k = 0; k < cfgs.size() && !g_stop.load(); ++k) {
            cfgs[k].rate = run(ctx, cfgs[k].threads, opt.bench_secs);
            if (!opt.quiet)
                fprintf(stderr, "  %3d threads  %8.1f Mkeys/s\n",
                        cfgs[k].threads, cfgs[k].rate / 1e6);
        }
        const Cfg *best = &cfgs[0];
        for (const Cfg &c : cfgs) if (c.rate > best->rate) best = &c;
        threads = best->threads;
        rate = best->rate;
        if (opt.bench_only) return 0;
        if (!opt.quiet) {
            const double secs = (1.0 / expect) / (rate > 0 ? rate : 1);
            char t[64];
            if (secs < 90)          snprintf(t, sizeof t, "~%.0f s", secs);
            else if (secs < 5400)   snprintf(t, sizeof t, "~%.1f min", secs / 60);
            else if (secs < 1.3e5)  snprintf(t, sizeof t, "~%.1f h", secs / 3600);
            else                    snprintf(t, sizeof t, "~%.1f days", secs / 86400);
            fprintf(stderr, "Using %d threads; expected time to a hit: %s\n\n", threads, t);
        }
    }
    if (g_stop.load()) return 0;      // already found during the measurement

    const auto t0 = std::chrono::steady_clock::now();
    const unsigned long long c0 = g_count.load();
    std::thread worker([&] { run(ctx, threads, 0); });

    if (!opt.quiet) {
        while (!g_stop.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            const double el = std::chrono::duration<double>(
                                  std::chrono::steady_clock::now() - t0).count();
            const double n = (double)(g_count.load() - c0);
            std::lock_guard<std::mutex> lk(g_out);
            fprintf(stderr, "\r%.0f Mkeys/s, %.3g tried, %.0fs   ", n / el / 1e6, n, el);
        }
    }
    worker.join();
    if (!opt.quiet) fprintf(stderr, "\n");
    return g_found.load() > 0 ? 0 : 1;
}
