// Checks the scalar path against an independent implementation.
//
// The C code prints its results as hex; verify_scalar.py recomputes them with
// Python big integers and the reference ed25519 in tools/ed25519_ref.py. The
// point is that nothing here is checked against itself.
#include "../src/ge.h"
#include <cstdio>
#include <cstring>

#define NCASE 128

int main(void) {
    uint32_t s = 0xC0FFEEu;
    auto rnd = [&](uint8_t *b) {
        for (int j = 0; j < 32; ++j) { s = s * 1664525u + 1013904223u; b[j] = (uint8_t)(s >> 16); }
    };

    int bad_inv = 0, bad_rt = 0;
    printf("MUL\n");
    for (int i = 0; i < NCASE; ++i) {
        uint8_t ab[32], bb[32];
        rnd(ab); rnd(bb);
        if (i == 0) memset(ab, 0, 32);                                   // zero
        if (i == 1) { memset(ab, 0, 32); ab[0] = 1; }                    // one
        if (i == 2) { memset(ab, 0xff, 32); ab[0] = 0xec; ab[31] = 0x7f; }  // p-1

        fe A, B, C;
        fe_frombytes(A, ab);
        fe_frombytes(B, bb);
        fe_mul(C, A, B);

        uint8_t cb[32];
        fe_tobytes(cb, C);

        // a * a^-1 must be 1, and tobytes(frombytes(x)) must be a fixed point.
        if (i != 0) {
            fe Ai, T;
            fe_invert(Ai, A);
            fe_mul(T, A, Ai);
            uint8_t one[32] = {0}; one[0] = 1;
            uint8_t got[32];
            fe_tobytes(got, T);
            if (memcmp(got, one, 32)) bad_inv++;
        }
        fe R; uint8_t rb[32];
        fe_frombytes(R, cb);
        fe_tobytes(rb, R);
        if (memcmp(rb, cb, 32)) bad_rt++;

        for (int j = 0; j < 32; ++j) printf("%02x", ab[j]); printf(" ");
        for (int j = 0; j < 32; ++j) printf("%02x", bb[j]); printf(" ");
        for (int j = 0; j < 32; ++j) printf("%02x", cb[j]); printf("\n");
    }

    printf("SCALARMULT\n");
    for (int i = 0; i < 32; ++i) {
        uint8_t k[32];
        rnd(k);
        if (i == 0) memset(k, 0, 32);
        if (i == 1) { memset(k, 0, 32); k[0] = 1; }
        if (i == 2) { memset(k, 0, 32); k[0] = 8; }
        ge_p3 P;
        ge_scalarmult_base_vartime(&P, k);
        uint8_t e[32];
        ge_p3_tobytes(e, &P);
        for (int j = 0; j < 32; ++j) printf("%02x", k[j]); printf(" ");
        for (int j = 0; j < 32; ++j) printf("%02x", e[j]); printf("\n");
    }
    printf("END\n");

    printf("a * a^-1 == 1  : %s (%d off)\n", bad_inv ? "FAIL" : "ok", bad_inv);
    printf("bytes roundtrip: %s (%d off)\n", bad_rt ? "FAIL" : "ok", bad_rt);
    return (bad_inv || bad_rt) ? 1 : 0;
}
