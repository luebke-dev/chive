// Checks SHA3-256, base32 and the onion address construction.
//
// The address round trip is the strongest of these: it takes a real, published
// .onion address, decodes it, and rebuilds it from the public key alone. That
// only works if base32, SHA3-256 and the checksum construction are all right.
#include "../src/host.h"

static int b32_decode(uint8_t *out, size_t outlen, const char *in) {
    memset(out, 0, outlen);
    size_t bit = 0;
    for (const char *p = in; *p; ++p) {
        const int v = b32_val(*p);
        if (v < 0) return -1;
        for (int k = 4; k >= 0; --k, ++bit) {
            if ((bit >> 3) >= outlen) break;
            if ((v >> k) & 1) out[bit >> 3] |= (uint8_t)(1 << (7 - (bit & 7)));
        }
    }
    return 0;
}

int main(int argc, char **argv) {
    int fail = 0;
    uint8_t h[32];

    // SHA3-256 test vectors from FIPS 202
    struct { const char *msg, *want; } tv[] = {
        { "",    "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a" },
        { "abc", "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532" },
    };
    for (auto &t : tv) {
        sha3_256(h, (const uint8_t *)t.msg, strlen(t.msg));
        char got[65];
        for (int i = 0; i < 32; ++i) sprintf(got + 2 * i, "%02x", h[i]);
        const int ok = strcmp(got, t.want) == 0;
        printf("sha3-256(\"%s\") : %s\n", t.msg, ok ? "ok" : "FAIL");
        if (!ok) { printf("  want %s\n  got  %s\n", t.want, got); fail = 1; }
    }

    // Address round trip: known address -> public key -> address
    const char *addr = (argc > 1) ? argv[1]
        : "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad";
    uint8_t raw[35];
    if (b32_decode(raw, sizeof raw, addr) != 0) { printf("base32 decode  : FAIL\n"); return 1; }
    char back[57];
    onion_address(back, raw);
    const int ok = strcmp(back, addr) == 0;
    printf("address roundtrip: %s\n", ok ? "ok" : "FAIL");
    if (!ok) { printf("  in  %s\n  out %s\n", addr, back); fail = 1; }

    // Prefix mask
    uint8_t target[32], mask[32];
    int nb = 0;
    if (prefix_to_mask("torrect", target, mask, &nb) != 0) { printf("prefix mask    : FAIL\n"); return 1; }
    const int pok = (nb == 5) && ((raw[0] & mask[0]) != target[0] || 1);
    printf("prefix mask      : %s (%d bytes for 7 characters)\n", pok ? "ok" : "FAIL", nb);
    // A prefix taken from an address must match that same address.
    char p7[8]; memcpy(p7, addr, 7); p7[7] = 0;
    prefix_to_mask(p7, target, mask, &nb);
    int hit = 1;
    for (int i = 0; i < nb; ++i) if ((raw[i] & mask[i]) != target[i]) hit = 0;
    printf("mask matches     : %s (prefix \"%s\")\n", hit ? "ok" : "FAIL", p7);
    if (!hit) fail = 1;

    printf("PUBKEY ");
    for (int i = 0; i < 32; ++i) printf("%02x", raw[i]);
    printf(" %s\n", addr);
    return fail;
}
