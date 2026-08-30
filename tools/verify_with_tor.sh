#!/bin/sh
# Verify a generated key against a real Tor daemon.
#
# The other checks re-derive the address with our own code or with Python.
# This one hands Tor nothing but the secret key and lets Tor work out the
# public key and the address itself, then compares. If Tor's own derivation
# disagrees with ours, the key would not work in practice.
#
# Usage: tools/verify_with_tor.sh <address>.onion-directory
# Requires podman or docker and network access to pull an Alpine image.

set -eu

dir="${1:-}"
if [ -z "$dir" ] || [ ! -f "$dir/hs_ed25519_secret_key" ]; then
    echo "usage: $0 <keydir>   (a directory holding hs_ed25519_secret_key)" >&2
    exit 2
fi

expected="$(basename "$dir")"
expected="${expected%.onion}"
if [ -f "$dir/hostname" ]; then
    expected="$(sed 's/\.onion$//' "$dir/hostname" | tr -d '\n')"
fi

engine=""
for e in podman docker; do
    command -v "$e" >/dev/null 2>&1 && { engine="$e"; break; }
done
[ -n "$engine" ] || { echo "need podman or docker" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir "$work/hs"
cp "$dir/hs_ed25519_secret_key" "$work/hs/"

cat > "$work/run.sh" <<'INNER'
set -e
apk add --no-cache tor >/dev/null 2>&1
mkdir -p /hs_run /var/lib/tor/data
cp /hs/hs_ed25519_secret_key /hs_run/
chown -R tor:tor /hs_run /var/lib/tor/data
chmod 700 /hs_run /var/lib/tor/data
chmod 600 /hs_run/hs_ed25519_secret_key
cat > /torrc <<'CFG'
SocksPort 0
Log notice stdout
DataDirectory /var/lib/tor/data
HiddenServiceDir /hs_run
HiddenServicePort 80 127.0.0.1:8080
CFG
tor --version | head -1
su tor -s /bin/sh -c "tor -f /torrc" > /tor.log 2>&1 &
pid=$!
for _ in $(seq 1 60); do [ -f /hs_run/hostname ] && break; sleep 1; done
kill $pid 2>/dev/null || true
echo "HOSTNAME $(cat /hs_run/hostname 2>/dev/null || echo none)"
echo "PUBKEY $(od -An -tx1 -j32 /hs_run/hs_ed25519_public_key 2>/dev/null | tr -d ' \n')"
echo "PROBLEMS $(grep -ciE '\[err\]|\[warn\]' /tor.log || true)"
grep -iE '\[err\]|\[warn\]' /tor.log | head -5 || true
INNER

out="$($engine run --rm -v "$work/hs:/hs:z" -v "$work/run.sh:/r.sh:z" \
        docker.io/library/alpine:latest sh /r.sh 2>&1)"

version="$(printf '%s\n' "$out" | grep -m1 '^Tor version' || echo 'Tor version unknown')"
got="$(printf '%s\n' "$out" | sed -n 's/^HOSTNAME //p' | sed 's/\.onion$//')"
gotpub="$(printf '%s\n' "$out" | sed -n 's/^PUBKEY //p')"
problems="$(printf '%s\n' "$out" | sed -n 's/^PROBLEMS //p')"

ourpub=""
if [ -f "$dir/hs_ed25519_public_key" ]; then
    ourpub="$(od -An -tx1 -j32 "$dir/hs_ed25519_public_key" | tr -d ' \n')"
fi

echo "$version"
echo "expected address : $expected"
echo "tor derived      : ${got:-none}"
[ -n "$ourpub" ] && {
    echo "our public key   : $ourpub"
    echo "tor public key   : ${gotpub:-none}"
}
echo "tor errors/warns : ${problems:-unknown}"

fail=0
[ "$got" = "$expected" ] || { echo "MISMATCH: address"; fail=1; }
if [ -n "$ourpub" ] && [ "$gotpub" != "$ourpub" ]; then
    echo "MISMATCH: public key"; fail=1
fi
[ "${problems:-0}" = "0" ] || { echo "tor logged errors or warnings"; fail=1; }

if [ "$fail" = 0 ]; then
    echo
    echo "ok - tor derived the same address and public key from the secret key alone"
else
    printf '%s\n' "$out" | tail -10
fi
exit "$fail"
