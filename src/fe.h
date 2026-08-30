// Scalar field arithmetic in GF(2^255-19).
//
// Five limbs of 51 bits held in uint64. Five times 51 is exactly 255, so the
// wrap-around factor is just 19 and every intermediate sum stays inside a
// 128-bit accumulator.
//
// The search itself never runs here -- that is fe8.h, which does eight field
// elements at a time with AVX-512 IFMA and is roughly thirty times faster.
// What is left for this path is setup, re-deriving every hit independently,
// and serving as the reference the vector path is tested against.
#pragma once
#include <stdint.h>
#include <string.h>

typedef uint64_t fe[5];

#define FE_MASK 0x7ffffffffffffULL

// 2*p, limb by limb. Added before a subtraction so the result cannot go
// negative in unsigned arithmetic.
static const uint64_t FE_2P[5] = {
    0xfffffffffffdaULL, 0xffffffffffffeULL, 0xffffffffffffeULL,
    0xffffffffffffeULL, 0xffffffffffffeULL
};

static inline void fe_0(fe h)    { for (int i = 0; i < 5; ++i) h[i] = 0; }
static inline void fe_1(fe h)    { h[0] = 1; for (int i = 1; i < 5; ++i) h[i] = 0; }
static inline void fe_copy(fe h, const fe f) { for (int i = 0; i < 5; ++i) h[i] = f[i]; }


// One carry pass: every limb back to at most 51 bits. Needed because the group
// formulas chain additions and subtractions; without it the limbs would grow
// past the 2p offset and the next subtraction would underflow.
static inline void fe_carry(fe h) {
    uint64_t c;
    c = h[0] >> 51; h[0] &= FE_MASK; h[1] += c;
    c = h[1] >> 51; h[1] &= FE_MASK; h[2] += c;
    c = h[2] >> 51; h[2] &= FE_MASK; h[3] += c;
    c = h[3] >> 51; h[3] &= FE_MASK; h[4] += c;
    c = h[4] >> 51; h[4] &= FE_MASK; h[0] += 19 * c;
    c = h[0] >> 51; h[0] &= FE_MASK; h[1] += c;
}

static inline void fe_add(fe h, const fe f, const fe g) {
    for (int i = 0; i < 5; ++i) h[i] = f[i] + g[i];
    fe_carry(h);
}
static inline void fe_sub(fe h, const fe f, const fe g) {
    for (int i = 0; i < 5; ++i) h[i] = f[i] + FE_2P[i] - g[i];
    fe_carry(h);
}

static inline void fe_mul(fe out, const fe a, const fe b) {
    const uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4];
    const uint64_t b0 = b[0], b1 = b[1], b2 = b[2], b3 = b[3], b4 = b[4];
    // Terms that spill past limb 4 carry weight 2^255, which is 19.
    const uint64_t B1 = 19 * b1, B2 = 19 * b2, B3 = 19 * b3, B4 = 19 * b4;

    // One output limb at a time, so only a single 128-bit accumulator is live.
    // Keeping all five alive makes the compiler spill, which measured about
    // twenty percent slower.
    __uint128_t t;
    uint64_t c, r0, r1, r2, r3, r4;
    t = (__uint128_t)a0 * b0 + (__uint128_t)a1 * B4 + (__uint128_t)a2 * B3
      + (__uint128_t)a3 * B2 + (__uint128_t)a4 * B1;
    r0 = (uint64_t)t & FE_MASK; c = (uint64_t)(t >> 51);
    t = (__uint128_t)a0 * b1 + (__uint128_t)a1 * b0 + (__uint128_t)a2 * B4
      + (__uint128_t)a3 * B3 + (__uint128_t)a4 * B2 + c;
    r1 = (uint64_t)t & FE_MASK; c = (uint64_t)(t >> 51);
    t = (__uint128_t)a0 * b2 + (__uint128_t)a1 * b1 + (__uint128_t)a2 * b0
      + (__uint128_t)a3 * B4 + (__uint128_t)a4 * B3 + c;
    r2 = (uint64_t)t & FE_MASK; c = (uint64_t)(t >> 51);
    t = (__uint128_t)a0 * b3 + (__uint128_t)a1 * b2 + (__uint128_t)a2 * b1
      + (__uint128_t)a3 * b0 + (__uint128_t)a4 * B4 + c;
    r3 = (uint64_t)t & FE_MASK; c = (uint64_t)(t >> 51);
    t = (__uint128_t)a0 * b4 + (__uint128_t)a1 * b3 + (__uint128_t)a2 * b2
      + (__uint128_t)a3 * b1 + (__uint128_t)a4 * b0 + c;
    r4 = (uint64_t)t & FE_MASK; c = (uint64_t)(t >> 51);

    r0 += 19 * c; c = r0 >> 51; r0 &= FE_MASK;
    r1 += c;
    out[0] = r0; out[1] = r1; out[2] = r2; out[3] = r3; out[4] = r4;
}

// 15 products instead of 25, using a_i*a_j == a_j*a_i. Only setup and the
// per-hit re-derivation run here, but the inversion inside them is 254
// squarings against 11 multiplications, so it is worth having.
static inline void fe_sq(fe out, const fe a) {
    const uint64_t a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3], a4 = a[4];
    const uint64_t d0 = 2 * a0, d1 = 2 * a1, d2 = 2 * a2, d3 = 2 * a3;
    const uint64_t a3_19 = 19 * a3, a4_19 = 19 * a4;

    __uint128_t t;
    uint64_t c, r0, r1, r2, r3, r4;
    t = (__uint128_t)a0 * a0 + (__uint128_t)d1 * a4_19 + (__uint128_t)d2 * a3_19;
    r0 = (uint64_t)t & FE_MASK; c = (uint64_t)(t >> 51);
    t = (__uint128_t)d0 * a1 + (__uint128_t)d2 * a4_19 + (__uint128_t)a3 * a3_19 + c;
    r1 = (uint64_t)t & FE_MASK; c = (uint64_t)(t >> 51);
    t = (__uint128_t)d0 * a2 + (__uint128_t)a1 * a1 + (__uint128_t)d3 * a4_19 + c;
    r2 = (uint64_t)t & FE_MASK; c = (uint64_t)(t >> 51);
    t = (__uint128_t)d0 * a3 + (__uint128_t)d1 * a2 + (__uint128_t)a4 * a4_19 + c;
    r3 = (uint64_t)t & FE_MASK; c = (uint64_t)(t >> 51);
    t = (__uint128_t)d0 * a4 + (__uint128_t)d1 * a3 + (__uint128_t)a2 * a2 + c;
    r4 = (uint64_t)t & FE_MASK; c = (uint64_t)(t >> 51);

    r0 += 19 * c; c = r0 >> 51; r0 &= FE_MASK;
    r1 += c;
    out[0] = r0; out[1] = r1; out[2] = r2; out[3] = r3; out[4] = r4;
}
static inline void fe_sq2(fe h, const fe f) {
    fe t; fe_sq(t, f);
    for (int i = 0; i < 5; ++i) h[i] = t[i] + t[i];
    fe_carry(h);
}

// Reduce to the unique representative with 0 <= h < p and write it out as 32
// little-endian bytes.
static inline void fe_tobytes(uint8_t s[32], const fe h) {
    uint64_t t[5], c;
    for (int i = 0; i < 5; ++i) t[i] = h[i];
    for (int pass = 0; pass < 2; ++pass) {
        c = t[0] >> 51; t[0] &= FE_MASK; t[1] += c;
        c = t[1] >> 51; t[1] &= FE_MASK; t[2] += c;
        c = t[2] >> 51; t[2] &= FE_MASK; t[3] += c;
        c = t[3] >> 51; t[3] &= FE_MASK; t[4] += c;
        c = t[4] >> 51; t[4] &= FE_MASK; t[0] += 19 * c;
    }
    // t >= p exactly when t + 19 overflows past 2^255.
    uint64_t q = (t[0] + 19) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;
    t[0] += 19 * q;
    c = t[0] >> 51; t[0] &= FE_MASK; t[1] += c;
    c = t[1] >> 51; t[1] &= FE_MASK; t[2] += c;
    c = t[2] >> 51; t[2] &= FE_MASK; t[3] += c;
    c = t[3] >> 51; t[3] &= FE_MASK; t[4] += c;
    t[4] &= FE_MASK;

    memset(s, 0, 32);
    for (int i = 0; i < 5; ++i) {
        const int off = 51 * i, byte = off >> 3, sh = off & 7;
        const __uint128_t v = (__uint128_t)t[i] << sh;
        for (int k = 0; k < 8; ++k)
            if (byte + k < 32) s[byte + k] |= (uint8_t)(v >> (8 * k));
    }
}

static inline void fe_frombytes(fe h, const uint8_t s[32]) {
    for (int i = 0; i < 5; ++i) {
        const int off = 51 * i, byte = off >> 3, sh = off & 7;
        __uint128_t v = 0;
        for (int k = 0; k < 8; ++k)
            if (byte + k < 32) v |= (__uint128_t)s[byte + k] << (8 * k);
        // The mask keeps bits 51*i .. 51*i+50 and so already drops bit 255,
        // which carries the sign of x rather than part of y.
        h[i] = (uint64_t)(v >> sh) & FE_MASK;
    }
}

// h = f^(p-2) = f^-1, via the usual addition chain: 254 squarings, 11 muls.
static inline void fe_invert(fe out, const fe z) {
    fe t0, t1, t2, t3;
    fe_sq(t0, z);
    fe_sq(t1, t0); fe_sq(t1, t1);
    fe_mul(t1, z, t1);
    fe_mul(t0, t0, t1);
    fe_sq(t2, t0);
    fe_mul(t1, t1, t2);
    fe_sq(t2, t1); for (int i = 1; i < 5; ++i) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t2, t1); for (int i = 1; i < 10; ++i) fe_sq(t2, t2);
    fe_mul(t2, t2, t1);
    fe_sq(t3, t2); for (int i = 1; i < 20; ++i) fe_sq(t3, t3);
    fe_mul(t2, t3, t2);
    fe_sq(t2, t2); for (int i = 1; i < 10; ++i) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t2, t1); for (int i = 1; i < 50; ++i) fe_sq(t2, t2);
    fe_mul(t2, t2, t1);
    fe_sq(t3, t2); for (int i = 1; i < 100; ++i) fe_sq(t3, t3);
    fe_mul(t2, t3, t2);
    fe_sq(t2, t2); for (int i = 1; i < 50; ++i) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t1, t1); for (int i = 1; i < 5; ++i) fe_sq(t1, t1);
    fe_mul(out, t1, t0);
}
