// Everything around the search: SHA3-256, base32, onion addresses and the
// key files Tor expects.
#pragma once
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <errno.h>
#include "keccak_tables.h"

// ------------------------------------------------------------------ SHA3-256

#define ROTL64(x, n) (((x) << (n)) | ((x) >> (64 - (n))))

static void keccakf(uint64_t st[25]) {
    for (int r = 0; r < 24; ++r) {
        uint64_t bc[5];
        for (int i = 0; i < 5; ++i)
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        for (int i = 0; i < 5; ++i) {
            const uint64_t t = bc[(i + 4) % 5] ^ ROTL64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) st[j + i] ^= t;
        }
        uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            const int j = KECCAK_PIL[i];
            const uint64_t tmp = st[j];
            st[j] = ROTL64(t, KECCAK_ROTC[i]);
            t = tmp;
        }
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) bc[i] = st[j + i];
            for (int i = 0; i < 5; ++i) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
        }
        st[0] ^= KECCAK_RC[r];
    }
}

// A single absorb is enough: every input here is shorter than the rate (136 bytes).
static void sha3_256(uint8_t out[32], const uint8_t *in, size_t len) {
    uint64_t st[25] = {0};
    uint8_t buf[136] = {0};
    if (len > 135) { fprintf(stderr, "sha3_256: input too long\n"); exit(1); }
    memcpy(buf, in, len);
    buf[len] = 0x06;            // SHA3 domain separation
    buf[135] |= 0x80;           // end of the padding rule
    for (int i = 0; i < 17; ++i) {
        uint64_t w = 0;
        for (int b = 0; b < 8; ++b) w |= (uint64_t)buf[i * 8 + b] << (8 * b);
        st[i] ^= w;
    }
    keccakf(st);
    for (int i = 0; i < 4; ++i)
        for (int b = 0; b < 8; ++b) out[i * 8 + b] = (uint8_t)(st[i] >> (8 * b));
}

// ------------------------------------------------------------------- base32

static const char B32[] = "abcdefghijklmnopqrstuvwxyz234567";

static int b32_val(char c) {
    if (c >= 'a' && c <= 'z') return c - 'a';
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

// RFC 4648, no padding, lower case.
static void b32_encode(char *out, const uint8_t *in, size_t len) {
    size_t nbits = len * 8, i = 0;
    for (size_t bit = 0; bit < nbits; bit += 5) {
        int v = 0;
        for (int k = 0; k < 5; ++k) {
            const size_t b = bit + k;
            const int x = (b < nbits) ? ((in[b >> 3] >> (7 - (b & 7))) & 1) : 0;
            v = (v << 1) | x;
        }
        out[i++] = B32[v];
    }
    out[i] = 0;
}

// ------------------------------------------- onion address (rend-spec-v3)

// checksum = SHA3-256(".onion checksum" || pubkey || version)[0..1]
// address  = base32(pubkey || checksum || version)
static void onion_address(char out[57], const uint8_t pub[32]) {
    uint8_t buf[15 + 32 + 1];
    memcpy(buf, ".onion checksum", 15);
    memcpy(buf + 15, pub, 32);
    buf[47] = 0x03;
    uint8_t h[32];
    sha3_256(h, buf, sizeof buf);

    uint8_t raw[35];
    memcpy(raw, pub, 32);
    raw[32] = h[0];
    raw[33] = h[1];
    raw[34] = 0x03;
    b32_encode(out, raw, 35);
}

// ------------------------------------------------------------ prefix filter

// Translate a base32 prefix into target bits and a mask over the raw public
// key bytes.
//
// The 49-character limit: character 50 would cover stream bit 248, which in
// the base32 stream is the sign bit of x (byte 31, bit 7). For speed the
// search only computes the y coordinate and never learns that bit. No
// practical loss -- anything past ~14 characters is out of reach regardless.
static int prefix_to_mask(const char *pfx, uint8_t target[32], uint8_t mask[32], int *nbytes) {
    memset(target, 0, 32);
    memset(mask, 0, 32);
    const size_t n = strlen(pfx);
    if (n == 0 || n > 49) return -1;
    for (size_t i = 0; i < n; ++i) {
        const int v = b32_val(pfx[i]);
        if (v < 0) return -2;
        for (int k = 0; k < 5; ++k) {
            const size_t bit = 5 * i + k;
            const int bv = (v >> (4 - k)) & 1;
            target[bit >> 3] |= (uint8_t)(bv << (7 - (bit & 7)));
            mask[bit >> 3]   |= (uint8_t)(1  << (7 - (bit & 7)));
        }
    }
    *nbytes = (int)((5 * n + 7) / 8);
    return 0;
}

// --------------------------------------------------------------- key files

static int write_file(const char *dir, const char *name,
                      const uint8_t *data, size_t len, mode_t mode) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f) { perror(path); return -1; }
    const int ok = fwrite(data, 1, len, f) == len;
    fclose(f);
    if (!ok) { fprintf(stderr, "%s: short write\n", path); return -1; }
    chmod(path, mode);
    return 0;
}

// Creates <basedir>/<address>.onion/ with the three files Tor expects.
// secret is the expanded key: 32 bytes clamped scalar || 32 bytes nonce.
static int write_service_dir(const char *basedir, const char *addr,
                             const uint8_t secret[64], const uint8_t pub[32]) {
    char dir[4096];
    snprintf(dir, sizeof dir, "%s/%s.onion", basedir, addr);
    if (mkdir(dir, 0700) != 0 && errno != EEXIST) { perror(dir); return -1; }

    uint8_t sk[96];
    memset(sk, 0, sizeof sk);
    memcpy(sk, "== ed25519v1-secret: type0 ==", 29);
    memcpy(sk + 32, secret, 64);

    uint8_t pk[64];
    memset(pk, 0, sizeof pk);
    memcpy(pk, "== ed25519v1-public: type0 ==", 29);
    memcpy(pk + 32, pub, 32);

    char host[80];
    const int hl = snprintf(host, sizeof host, "%s.onion\n", addr);

    if (write_file(dir, "hs_ed25519_secret_key", sk, sizeof sk, 0600)) return -1;
    if (write_file(dir, "hs_ed25519_public_key", pk, sizeof pk, 0644)) return -1;
    if (write_file(dir, "hostname", (const uint8_t *)host, (size_t)hl, 0644)) return -1;
    return 0;
}

// ----------------------------------------------------------------- randomness

static void random_bytes(uint8_t *out, size_t n) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f || fread(out, 1, n, f) != n) {
        fprintf(stderr, "Could not read /dev/urandom; refusing to continue.\n");
        exit(1);
    }
    fclose(f);
}
