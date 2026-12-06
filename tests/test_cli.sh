#!/bin/sh
set -eu

BIN=$1
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM
export PCRYPT_TEST_PASSWORD='example-for-cli-test'
printf 'file encryption with a password\n' > "$TMP/source text.txt"
"$BIN" encrypt --in "$TMP/source text.txt" --out "$TMP/encrypted.cpr" --mode ctr --bits 128 --iterations 1000 --password-env PCRYPT_TEST_PASSWORD
"$BIN" inspect --in "$TMP/encrypted.cpr"
"$BIN" decrypt --in "$TMP/encrypted.cpr" --out "$TMP/roundtrip.txt" --password-env PCRYPT_TEST_PASSWORD
cmp "$TMP/source text.txt" "$TMP/roundtrip.txt"
if "$BIN" decrypt --in "$TMP/encrypted.cpr" --out "$TMP/roundtrip.txt" --password-env PCRYPT_TEST_PASSWORD; then
    echo 'Existing output was incorrectly overwritten' >&2
    exit 1
fi
if "$BIN" decrypt --in "$TMP/encrypted.cpr" --out "$TMP/wrong.txt" --password-env PCRYPT_TEST_PASSWORD_DOES_NOT_EXIST; then
    echo 'Missing password variable was accepted' >&2
    exit 1
fi
