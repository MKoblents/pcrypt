#!/bin/sh
set -eu

BIN=${1:-./build/pcrypt}
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
export PCRYPT_DEMO_PASSWORD='demo-only-not-a-real-secret'

expect_auth_failure() {
    if "$BIN" decrypt --in "$1" --out "$WORK/invalid.txt" --password-env "$2" 2>"$WORK/error.txt"; then
        printf 'FAIL: unauthenticated input was accepted\n' >&2
        return 1
    fi
    grep -F 'authentication failed' "$WORK/error.txt"
    if [ -e "$WORK/invalid.txt" ]; then
        printf 'FAIL: unauthenticated output was created\n' >&2
        return 1
    fi
}

printf 'pcrypt demonstration\nAES, SHA-256, HMAC and PBKDF2\n' > "$WORK/original.txt"
printf '\n=== AES-256-CBC encryption ===\n'
"$BIN" encrypt --in "$WORK/original.txt" --out "$WORK/cbc.pcr" --mode cbc --bits 256 --iterations 2000 --password-env PCRYPT_DEMO_PASSWORD
"$BIN" inspect --in "$WORK/cbc.pcr"
"$BIN" decrypt --in "$WORK/cbc.pcr" --out "$WORK/cbc-restored.txt" --password-env PCRYPT_DEMO_PASSWORD
cmp "$WORK/original.txt" "$WORK/cbc-restored.txt"
printf 'CBC round-trip: OK\n'

printf '\n=== AES-128-CTR encryption ===\n'
"$BIN" encrypt --in "$WORK/original.txt" --out "$WORK/ctr.pcr" --mode ctr --bits 128 --iterations 2000 --password-env PCRYPT_DEMO_PASSWORD
"$BIN" inspect --in "$WORK/ctr.pcr"
"$BIN" decrypt --in "$WORK/ctr.pcr" --out "$WORK/ctr-restored.txt" --password-env PCRYPT_DEMO_PASSWORD
cmp "$WORK/original.txt" "$WORK/ctr-restored.txt"
printf 'CTR round-trip: OK\n'

printf '\n=== Incorrect password is rejected ===\n'
export PCRYPT_DEMO_WRONG_PASSWORD='wrong-password'
expect_auth_failure "$WORK/cbc.pcr" PCRYPT_DEMO_WRONG_PASSWORD
printf 'Incorrect password: rejected without output\n'

printf '\n=== Modified ciphertext is rejected ===\n'
cp "$WORK/cbc.pcr" "$WORK/modified.pcr"
byte=$(od -An -tu1 -j 56 -N 1 "$WORK/cbc.pcr")
printf '%b' "\\0$(printf '%03o' "$((byte ^ 1))")" |
    dd of="$WORK/modified.pcr" bs=1 seek=56 conv=notrunc 2>/dev/null
expect_auth_failure "$WORK/modified.pcr" PCRYPT_DEMO_PASSWORD
printf 'Modified ciphertext: rejected without output\n'

printf '\nDemonstration finished successfully\n'
