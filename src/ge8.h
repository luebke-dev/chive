// Eight-way point arithmetic for the search chain, on the Montgomery form.
//
// Differential addition costs four multiplications and two squarings, works
// purely in (X:Z), and hands back both halves of y = (X-Z)/(X+Z) for free. It
// needs P-Q as well as P and the fixed step Q, so the previous point is carried
// along. See docs/algorithm.md for why this beats the Edwards form here.
//
#pragma once
#include "fe8.h"
#include "ge.h"

typedef struct { fe8 X, Z; } ge8_mont;

// Broadcast one scalar field element into all eight lanes.
FE8_FN void fe8_broadcast(fe8 *r, const fe f) {
    for (int i = 0; i < 5; ++i) r->l[i] = _mm512_set1_epi64((long long)f[i]);
}

// Load eight different points into the eight lanes.
FE8_FN void ge8_mont_from_lanes(ge8_mont *r, const uint64_t X[8][5],
                                const uint64_t Z[8][5]) {
    fe8_load(&r->X, X);
    fe8_load(&r->Z, Z);
}

// r = p + q, given the difference p - q. Four multiplications, two squarings.
// qa = X_q + Z_q and qb = X_q - Z_q are precomputed and identical in every lane.
//
// Side products: A = X_p + Z_p and B = X_p - Z_p, from which y_p = B/A.
FE8_FN void ge8_mont_step(ge8_mont *r, fe8 *outA, fe8 *outB,
                          const ge8_mont *p, const ge8_mont *diff,
                          const fe8 *qa, const fe8 *qb) {
    fe8 A, B, DA, CB, s1, s2;
    fe8_add_nc(&A, &p->X, &p->Z);          // stays below 2^52, no carry needed
    fe8_sub(&B, &p->X, &p->Z);
    fe8_copy(outA, &A);
    fe8_copy(outB, &B);

    fe8_mul(&DA, &B, qa);
    fe8_mul(&CB, &A, qb);
    fe8_add(&s1, &DA, &CB);                // carry required: feeds fe8_sq
    fe8_sub(&s2, &DA, &CB);
    fe8_sq(&s1, &s1);
    fe8_sq(&s2, &s2);

    fe8_mul(&r->X, &diff->Z, &s1);
    fe8_mul(&r->Z, &diff->X, &s2);
}
