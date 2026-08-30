// Checks the eight-way AVX-512 path against the scalar path, which is itself
// checked against Python in test_scalar.
#include "../src/ge8.h"
#include <cstdio>
#include <cstring>

static uint32_t s = 0x5EED;
static uint64_t rnd51(void) {
    s = s * 1664525u + 1013904223u;
    uint64_t v = (uint64_t)s << 32;
    s = s * 1664525u + 1013904223u;
    return (v | s) & FE_MASK;
}

int main(void) {
    if (!__builtin_cpu_supports("avx512ifma")) {
        printf("no AVX-512 IFMA on this CPU - vector tests skipped\n");
        return 0;
    }
    long bad_mul = 0, bad_sq = 0, bad_inv = 0, n = 0;

    for (long it = 0; it < 100000; ++it) {
        uint64_t A[8][5], B[8][5], R[8][5], S[8][5];
        for (int L = 0; L < 8; ++L)
            for (int j = 0; j < 5; ++j) { A[L][j] = rnd51(); B[L][j] = rnd51(); }
        if (it == 0) memset(A[0], 0, sizeof A[0]);
        if (it == 1) for (int j = 0; j < 5; ++j) A[1][j] = FE_MASK;

        fe8 a, b, r, q;
        fe8_load(&a, A); fe8_load(&b, B);
        fe8_mul(&r, &a, &b);  fe8_store(R, &r);
        fe8_sq(&q, &a);       fe8_store(S, &q);

        for (int L = 0; L < 8; ++L) {
            fe x, y, prod, sq, t;
            memcpy(x, A[L], 40); memcpy(y, B[L], 40);
            fe_mul(prod, x, y);
            fe_mul(sq, x, x);
            uint8_t e1[32], e2[32];
            memcpy(t, R[L], 40); fe_tobytes(e1, prod); fe_tobytes(e2, t);
            if (memcmp(e1, e2, 32)) bad_mul++;
            memcpy(t, S[L], 40); fe_tobytes(e1, sq); fe_tobytes(e2, t);
            if (memcmp(e1, e2, 32)) bad_sq++;
            n++;
        }
    }
    printf("fe8_mul          : %s (%ld/%ld)\n", bad_mul ? "FAIL" : "ok", n - bad_mul, n);
    printf("fe8_sq           : %s (%ld/%ld)\n", bad_sq ? "FAIL" : "ok", n - bad_sq, n);

    for (int it = 0; it < 1000; ++it) {
        uint64_t A[8][5], R[8][5];
        for (int L = 0; L < 8; ++L) for (int j = 0; j < 5; ++j) A[L][j] = rnd51();
        fe8 a, r; fe8_load(&a, A); fe8_invert(&r, &a); fe8_store(R, &r);
        for (int L = 0; L < 8; ++L) {
            fe x, want, t;
            memcpy(x, A[L], 40); fe_invert(want, x); memcpy(t, R[L], 40);
            uint8_t e1[32], e2[32];
            fe_tobytes(e1, want); fe_tobytes(e2, t);
            if (memcmp(e1, e2, 32)) bad_inv++;
        }
    }
    printf("fe8_invert       : %s (%ld off)\n", bad_inv ? "FAIL" : "ok", bad_inv);

    // The chain the search actually walks: eight lanes on the Montgomery form,
    // stepping by 64*B. Every y it produces must match the Edwards chain.
    ge_p3 g8; ge_base8(&g8);
    ge_cached cg8; ge_p3_to_cached(&cg8, &g8);
    ge_p3 eL[8];
    uint8_t kk[32] = {0}; kk[0] = 200; kk[1] = 7;
    ge_scalarmult_base_vartime(&eL[0], kk);
    for (int L = 1; L < 8; ++L) {
        ge_p1p1 t; ge_add(&t, &eL[L - 1], &cg8); ge_p1p1_to_p3(&eL[L], &t);
    }

    uint8_t k64[32] = {0}; k64[0] = 64;
    ge_p3 step; ge_scalarmult_base_vartime(&step, k64);
    ge_cached cstep; ge_p3_to_cached(&cstep, &step);
    ge_p3 stepAff = step; ge_p3_normalize(&stepAff);

    uint64_t CX[8][5], CZ[8][5], PX[8][5], PZ[8][5];
    for (int L = 0; L < 8; ++L) {
        fe mx, mz;
        ge_to_mont(mx, mz, &eL[L]);
        memcpy(CX[L], mx, 40); memcpy(CZ[L], mz, 40);
        ge_p3 pv; ge_p1p1 t;
        ge_sub(&t, &eL[L], &cstep); ge_p1p1_to_p3(&pv, &t);
        ge_to_mont(mx, mz, &pv);
        memcpy(PX[L], mx, 40); memcpy(PZ[L], mz, 40);
    }
    ge8_mont cur, prv;
    ge8_mont_from_lanes(&cur, CX, CZ);
    ge8_mont_from_lanes(&prv, PX, PZ);

    fe qx, qz, qzi, qa, qb;
    ge_to_mont(qx, qz, &stepAff);
    fe_invert(qzi, qz); fe_mul(qx, qx, qzi); fe_1(qz);
    fe_add(qa, qx, qz); fe_sub(qb, qx, qz);
    fe8 QA, QB; fe8_broadcast(&QA, qa); fe8_broadcast(&QB, qb);

    long bad_mont = 0, checked = 0;
    for (int it = 0; it < 400; ++it) {
        fe8 A, B; ge8_mont nxt;
        ge8_mont_step(&nxt, &A, &B, &cur, &prv, &QA, &QB);
        uint64_t Ab[8][5], Bb[8][5];
        fe8_store(Ab, &A); fe8_store(Bb, &B);
        for (int L = 0; L < 8; ++L) {
            fe a, b, ai, y, zs, yr;
            memcpy(a, Ab[L], 40); memcpy(b, Bb[L], 40);
            fe_invert(ai, a); fe_mul(y, b, ai);
            fe_invert(zs, eL[L].Z); fe_mul(yr, eL[L].Y, zs);
            uint8_t e1[32], e2[32];
            fe_tobytes(e1, y); fe_tobytes(e2, yr);
            checked++; if (memcmp(e1, e2, 32)) bad_mont++;
        }
        prv = cur; cur = nxt;
        for (int L = 0; L < 8; ++L) {
            ge_p1p1 t; ge_add(&t, &eL[L], &cstep); ge_p1p1_to_p3(&eL[L], &t);
        }
    }
    printf("Montgomery chain : %s (%ld/%ld y values match Edwards)\n",
           bad_mont ? "FAIL" : "ok", checked - bad_mont, checked);

    return (bad_mul || bad_sq || bad_inv || bad_mont) ? 1 : 0;
}
