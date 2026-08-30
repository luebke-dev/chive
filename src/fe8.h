// Eight-way field arithmetic in GF(2^255-19), using AVX-512 IFMA.
//
// Five limbs of 51 bits; each limb is a __m512i, so one lane holds one complete
// independent field element. Radix 2^51 rather than 2^52 keeps the wrap-around
// factor at a plain 19, at the cost of one shift per limb because the high half
// of an IFMA product then lands one bit low. See docs/algorithm.md.
//
#pragma once
#include <stdint.h>
#include <immintrin.h>

// The target attribute lets these functions emit IFMA code even when the
// translation unit is built for a conservative baseline architecture. That is
// what makes a single binary possible: it starts on any x86-64 CPU and only
// enters this path when the runtime check says IFMA is present. Functions
// sharing the attribute still inline into each other, which matters -- without
// inlining the advantage would be gone.
#define FE8_TARGET __attribute__((target("avx512f,avx512vl,avx512dq,avx512bw,avx512ifma")))
#define FE8_FN static inline FE8_TARGET

typedef struct { __m512i l[5]; } fe8;

#define FE8_MASK 0x7ffffffffffffULL

FE8_FN __m512i fe8_mask(void) { return _mm512_set1_epi64((long long)FE8_MASK); }

// 19x = 16x + 2x + x
FE8_FN __m512i fe8_mul19(__m512i x) {
    return _mm512_add_epi64(_mm512_slli_epi64(x, 4),
           _mm512_add_epi64(_mm512_slli_epi64(x, 1), x));
}

FE8_FN void fe8_zero(fe8 *r) { for (int i = 0; i < 5; ++i) r->l[i] = _mm512_setzero_si512(); }
FE8_FN void fe8_one(fe8 *r)  { fe8_zero(r); r->l[0] = _mm512_set1_epi64(1); }
FE8_FN void fe8_copy(fe8 *r, const fe8 *a) { for (int i = 0; i < 5; ++i) r->l[i] = a->l[i]; }

// One carry pass: every limb back to at most 51 bits.
FE8_FN void fe8_carry(fe8 *r) {
    const __m512i m = fe8_mask();
    __m512i c;
    c = _mm512_srli_epi64(r->l[0], 51); r->l[0] = _mm512_and_si512(r->l[0], m); r->l[1] = _mm512_add_epi64(r->l[1], c);
    c = _mm512_srli_epi64(r->l[1], 51); r->l[1] = _mm512_and_si512(r->l[1], m); r->l[2] = _mm512_add_epi64(r->l[2], c);
    c = _mm512_srli_epi64(r->l[2], 51); r->l[2] = _mm512_and_si512(r->l[2], m); r->l[3] = _mm512_add_epi64(r->l[3], c);
    c = _mm512_srli_epi64(r->l[3], 51); r->l[3] = _mm512_and_si512(r->l[3], m); r->l[4] = _mm512_add_epi64(r->l[4], c);
    c = _mm512_srli_epi64(r->l[4], 51); r->l[4] = _mm512_and_si512(r->l[4], m);
    r->l[0] = _mm512_add_epi64(r->l[0], fe8_mul19(c));
    c = _mm512_srli_epi64(r->l[0], 51); r->l[0] = _mm512_and_si512(r->l[0], m); r->l[1] = _mm512_add_epi64(r->l[1], c);
}

FE8_FN void fe8_add(fe8 *r, const fe8 *a, const fe8 *b) {
    for (int i = 0; i < 5; ++i) r->l[i] = _mm512_add_epi64(a->l[i], b->l[i]);
    fe8_carry(r);
}

// Addition without the closing carry. Safe when both operands are already
// reduced (limbs <= 2^51-1): the sum then stays below 2^52, and that is all
// IFMA requires of its inputs. NOT safe ahead of fe8_sq, which doubles one
// operand and so needs a reduced input.
FE8_FN void fe8_add_nc(fe8 *r, const fe8 *a, const fe8 *b) {
    for (int i = 0; i < 5; ++i) r->l[i] = _mm512_add_epi64(a->l[i], b->l[i]);
}

// Offset by 2p so the subtraction cannot underflow.
FE8_FN void fe8_sub(fe8 *r, const fe8 *a, const fe8 *b) {
    static const long long TWOP[5] = { 0xfffffffffffdaLL, 0xffffffffffffeLL,
                                       0xffffffffffffeLL, 0xffffffffffffeLL,
                                       0xffffffffffffeLL };
    for (int i = 0; i < 5; ++i)
        r->l[i] = _mm512_sub_epi64(_mm512_add_epi64(a->l[i], _mm512_set1_epi64(TWOP[i])), b->l[i]);
    fe8_carry(r);
}

FE8_FN void fe8_mul(fe8 *r, const fe8 *a, const fe8 *b) {
    __m512i lo[9], hi[9];
    for (int k = 0; k < 9; ++k) { lo[k] = _mm512_setzero_si512(); hi[k] = _mm512_setzero_si512(); }

    for (int i = 0; i < 5; ++i)
        for (int j = 0; j < 5; ++j) {
            lo[i + j] = _mm512_madd52lo_epu64(lo[i + j], a->l[i], b->l[j]);
            hi[i + j] = _mm512_madd52hi_epu64(hi[i + j], a->l[i], b->l[j]);
        }

    // The high half of limb k belongs to limb k+1, with weight 2.
    __m512i t[10];
    t[0] = lo[0];
    for (int k = 1; k < 9; ++k)
        t[k] = _mm512_add_epi64(lo[k], _mm512_slli_epi64(hi[k - 1], 1));
    t[9] = _mm512_slli_epi64(hi[8], 1);

    // 2^(51*9) == 19 * 2^(51*4), and 2^(51*k) == 19 * 2^(51*(k-5)) above that.
    t[4] = _mm512_add_epi64(t[4], fe8_mul19(t[9]));
    for (int k = 5; k < 9; ++k)
        t[k - 5] = _mm512_add_epi64(t[k - 5], fe8_mul19(t[k]));

    for (int i = 0; i < 5; ++i) r->l[i] = t[i];
    fe8_carry(r);
}

// 15 products instead of 25, using a_i*a_j == a_j*a_i. The mixed terms are
// doubled by pre-doubling one operand, which is safe because carried limbs are
// at most 2^51-1 and 2*(2^51-1) still fits the 52 bits IFMA accepts.
//
// Precondition: input limbs must be carried.
FE8_FN void fe8_sq(fe8 *r, const fe8 *a) {
    __m512i lo[9], hi[9];
    for (int k = 0; k < 9; ++k) { lo[k] = _mm512_setzero_si512(); hi[k] = _mm512_setzero_si512(); }

    const __m512i a0 = a->l[0], a1 = a->l[1], a2 = a->l[2], a3 = a->l[3], a4 = a->l[4];
    const __m512i d0 = _mm512_slli_epi64(a0, 1), d1 = _mm512_slli_epi64(a1, 1);
    const __m512i d2 = _mm512_slli_epi64(a2, 1), d3 = _mm512_slli_epi64(a3, 1);

    #define FE8_ACC(k, x, y) do { \
        lo[k] = _mm512_madd52lo_epu64(lo[k], (x), (y));  \
        hi[k] = _mm512_madd52hi_epu64(hi[k], (x), (y)); } while (0)

    FE8_ACC(0, a0, a0);
    FE8_ACC(1, d0, a1);
    FE8_ACC(2, d0, a2); FE8_ACC(2, a1, a1);
    FE8_ACC(3, d0, a3); FE8_ACC(3, d1, a2);
    FE8_ACC(4, d0, a4); FE8_ACC(4, d1, a3); FE8_ACC(4, a2, a2);
    FE8_ACC(5, d1, a4); FE8_ACC(5, d2, a3);
    FE8_ACC(6, d2, a4); FE8_ACC(6, a3, a3);
    FE8_ACC(7, d3, a4);
    FE8_ACC(8, a4, a4);
    #undef FE8_ACC

    __m512i t[10];
    t[0] = lo[0];
    for (int k = 1; k < 9; ++k)
        t[k] = _mm512_add_epi64(lo[k], _mm512_slli_epi64(hi[k - 1], 1));
    t[9] = _mm512_slli_epi64(hi[8], 1);

    t[4] = _mm512_add_epi64(t[4], fe8_mul19(t[9]));
    for (int k = 5; k < 9; ++k)
        t[k - 5] = _mm512_add_epi64(t[k - 5], fe8_mul19(t[k]));

    for (int i = 0; i < 5; ++i) r->l[i] = t[i];
    fe8_carry(r);
}

// The low 64 bits of y in each lane -- enough for prefixes up to 12 characters,
// so the whole check is three vector operations for eight candidates.
FE8_FN __m512i fe8_low64(const fe8 *r) {
    return _mm512_or_si512(r->l[0], _mm512_slli_epi64(r->l[1], 51));
}

// Conversion to and from eight scalar fe values; both use radix 2^51, so the
// limbs map straight across.
FE8_FN void fe8_load(fe8 *r, const uint64_t src[8][5]) {
    for (int i = 0; i < 5; ++i)
        r->l[i] = _mm512_set_epi64((long long)src[7][i], (long long)src[6][i],
                                   (long long)src[5][i], (long long)src[4][i],
                                   (long long)src[3][i], (long long)src[2][i],
                                   (long long)src[1][i], (long long)src[0][i]);
}
FE8_FN void fe8_store(uint64_t dst[8][5], const fe8 *r) {
    uint64_t tmp[8];
    for (int i = 0; i < 5; ++i) {
        _mm512_storeu_si512((__m512i *)tmp, r->l[i]);
        for (int L = 0; L < 8; ++L) dst[L][i] = tmp[L];
    }
}

FE8_FN void fe8_invert(fe8 *out, const fe8 *z) {
    fe8 t0, t1, t2, t3;
    fe8_sq(&t0, z);
    fe8_sq(&t1, &t0); fe8_sq(&t1, &t1);
    fe8_mul(&t1, z, &t1);
    fe8_mul(&t0, &t0, &t1);
    fe8_sq(&t2, &t0);
    fe8_mul(&t1, &t1, &t2);
    fe8_sq(&t2, &t1); for (int i = 1; i < 5; ++i) fe8_sq(&t2, &t2);
    fe8_mul(&t1, &t2, &t1);
    fe8_sq(&t2, &t1); for (int i = 1; i < 10; ++i) fe8_sq(&t2, &t2);
    fe8_mul(&t2, &t2, &t1);
    fe8_sq(&t3, &t2); for (int i = 1; i < 20; ++i) fe8_sq(&t3, &t3);
    fe8_mul(&t2, &t3, &t2);
    fe8_sq(&t2, &t2); for (int i = 1; i < 10; ++i) fe8_sq(&t2, &t2);
    fe8_mul(&t1, &t2, &t1);
    fe8_sq(&t2, &t1); for (int i = 1; i < 50; ++i) fe8_sq(&t2, &t2);
    fe8_mul(&t2, &t2, &t1);
    fe8_sq(&t3, &t2); for (int i = 1; i < 100; ++i) fe8_sq(&t3, &t3);
    fe8_mul(&t2, &t3, &t2);
    fe8_sq(&t2, &t2); for (int i = 1; i < 50; ++i) fe8_sq(&t2, &t2);
    fe8_mul(&t1, &t2, &t1);
    fe8_sq(&t1, &t1); for (int i = 1; i < 5; ++i) fe8_sq(&t1, &t1);
    fe8_mul(out, &t1, &t0);
}
