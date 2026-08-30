// Group arithmetic on the twisted Edwards curve ed25519, ref10 formulas.
//
//   ge_p3     extended coordinates (X:Y:Z:T), x = X/Z, y = Y/Z, XY = ZT
//   ge_p1p1   completed form (X:Y:Z:T), x = X/Z, y = Y/T
//   ge_p2     projective (X:Y:Z)
//   ge_cached a summand prepared for addition: (Y+X, Y-X, Z, 2dT)
//
// The search loop does not use these -- it runs on the Montgomery form in
// ge8.h, which is cheaper per step. What is left here is setup (deriving the
// starting points), the independent re-derivation of every hit, and the
// reference the vector path is tested against.
#pragma once
#include "fe.h"
#include "consts.h"

typedef struct { fe X, Y, Z, T; } ge_p3;
typedef struct { fe X, Y, Z, T; } ge_p1p1;
typedef struct { fe X, Y, Z;    } ge_p2;
typedef struct { fe YplusX, YminusX, Z, T2d; } ge_cached;

static inline void ge_p3_0(ge_p3 *h) { fe_0(h->X); fe_1(h->Y); fe_1(h->Z); fe_0(h->T); }

static inline void ge_p3_to_p2(ge_p2 *r, const ge_p3 *p) {
    fe_copy(r->X, p->X); fe_copy(r->Y, p->Y); fe_copy(r->Z, p->Z);
}

static inline void ge_p3_to_cached(ge_cached *r, const ge_p3 *p) {
    fe_add(r->YplusX,  p->Y, p->X);
    fe_sub(r->YminusX, p->Y, p->X);
    fe_copy(r->Z, p->Z);
    fe_mul(r->T2d, p->T, ED25519_D2);
}

static inline void ge_p1p1_to_p3(ge_p3 *r, const ge_p1p1 *p) {
    fe_mul(r->X, p->X, p->T);
    fe_mul(r->Y, p->Y, p->Z);
    fe_mul(r->Z, p->Z, p->T);
    fe_mul(r->T, p->X, p->Y);
}


// r = p + q, four field multiplications.
static inline void ge_add(ge_p1p1 *r, const ge_p3 *p, const ge_cached *q) {
    fe t0;
    fe_add(r->X, p->Y, p->X);            // Y1+X1
    fe_sub(r->Y, p->Y, p->X);            // Y1-X1
    fe_mul(r->Z, r->X, q->YplusX);       // A
    fe_mul(r->Y, r->Y, q->YminusX);      // B
    fe_mul(r->T, q->T2d, p->T);          // C
    fe_mul(r->X, p->Z, q->Z);            // Z1*Z2
    fe_add(t0,   r->X, r->X);            // D = 2*Z1*Z2
    fe_sub(r->X, r->Z, r->Y);            // E = A-B
    fe_add(r->Y, r->Z, r->Y);            // H = A+B
    fe_add(r->Z, t0,   r->T);            // G = D+C
    fe_sub(r->T, t0,   r->T);            // F = D-C
}

// r = p - q
static inline void ge_sub(ge_p1p1 *r, const ge_p3 *p, const ge_cached *q) {
    fe t0;
    fe_add(r->X, p->Y, p->X);
    fe_sub(r->Y, p->Y, p->X);
    fe_mul(r->Z, r->X, q->YminusX);      // swapping the two flips the sign of x
    fe_mul(r->Y, r->Y, q->YplusX);
    fe_mul(r->T, q->T2d, p->T);
    fe_mul(r->X, p->Z, q->Z);
    fe_add(t0,   r->X, r->X);
    fe_sub(r->X, r->Z, r->Y);
    fe_add(r->Y, r->Z, r->Y);
    fe_sub(r->Z, t0,   r->T);            // G = D-C
    fe_add(r->T, t0,   r->T);            // F = D+C
}

static inline void ge_p2_dbl(ge_p1p1 *r, const ge_p2 *p) {
    fe t0;
    fe_sq(r->X, p->X);
    fe_sq(r->Z, p->Y);
    fe_sq2(r->T, p->Z);
    fe_add(r->Y, p->X, p->Y);
    fe_sq(t0, r->Y);
    fe_add(r->Y, r->Z, r->X);
    fe_sub(r->Z, r->Z, r->X);
    fe_sub(r->X, t0, r->Y);
    fe_sub(r->T, r->T, r->Z);
}

static inline void ge_p3_dbl(ge_p1p1 *r, const ge_p3 *p) {
    ge_p2 q; ge_p3_to_p2(&q, p); ge_p2_dbl(r, &q);
}

// Normalise to Z = 1. Costs one inversion and is only used during setup.
static inline void ge_p3_normalize(ge_p3 *p) {
    fe zi;
    fe_invert(zi, p->Z);
    fe_mul(p->X, p->X, zi);
    fe_mul(p->Y, p->Y, zi);
    fe_1(p->Z);
    fe_mul(p->T, p->X, p->Y);
}

// Edwards (projective) to Montgomery (projective): u = (1+y)/(1-y), and with
// y = Y/Z that is (Z+Y)/(Z-Y), so the projective pair reads straight off with
// no inversion.
static inline void ge_to_mont(fe mx, fe mz, const ge_p3 *p) {
    fe_add(mx, p->Z, p->Y);
    fe_sub(mz, p->Z, p->Y);
}

// Point encoding: y little-endian, with bit 255 holding the sign of x.
static inline void ge_p3_tobytes(uint8_t *s, const ge_p3 *p) {
    fe recip, x, y;
    fe_invert(recip, p->Z);
    fe_mul(x, p->X, recip);
    fe_mul(y, p->Y, recip);
    fe_tobytes(s, y);
    uint8_t xb[32];
    fe_tobytes(xb, x);
    s[31] ^= (uint8_t)((xb[0] & 1) << 7);
}

static inline void ge_base(ge_p3 *b) {
    fe_copy(b->X, ED25519_BX);
    fe_copy(b->Y, ED25519_BY);
    fe_1(b->Z);
    fe_mul(b->T, ED25519_BX, ED25519_BY);
}

static inline void ge_base8(ge_p3 *b) {
    fe_copy(b->X, ED25519_G8X);
    fe_copy(b->Y, ED25519_G8Y);
    fe_1(b->Z);
    fe_mul(b->T, ED25519_G8X, ED25519_G8Y);
}

// h = e * B for a full 256-bit scalar. Plain double-and-add: this runs once
// per thread at startup and once per hit, so speed does not matter. Not
// constant time, which is fine -- it never touches a secret an attacker can
// observe timing for.
static inline void ge_scalarmult_base_vartime(ge_p3 *h, const uint8_t e[32]) {
    ge_p3 b; ge_base(&b);
    ge_cached cb; ge_p3_to_cached(&cb, &b);
    ge_p3 acc; ge_p3_0(&acc);
    ge_p1p1 t;
    for (int i = 255; i >= 0; --i) {
        ge_p3_dbl(&t, &acc);
        ge_p1p1_to_p3(&acc, &t);
        if ((e[i >> 3] >> (i & 7)) & 1) {
            ge_add(&t, &acc, &cb);
            ge_p1p1_to_p3(&acc, &t);
        }
    }
    *h = acc;
}
