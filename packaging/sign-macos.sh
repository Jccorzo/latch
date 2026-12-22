#!/usr/bin/env bash
# Signs the programs in the archives of one macOS target with a Developer ID,
# has Apple notarise them, and packs the archives again. Run by the release
# workflow, only when the secrets exist.
#
#   packaging/sign-macos.sh <unsigned directory> <target> <output directory>
#
# From the environment: CERTIFICATE_P12 and API_KEY_P8 (both base64),
# CERTIFICATE_PASSWORD, IDENTITY ("Developer ID Application: ..."),
# API_KEY_ID, API_ISSUER_ID.
#
# To verify: this has never run. It needs a Mac and the owner's certificate.

set -euo pipefail

unsigned=${1:?unsigned directory}
target=${2:?target}
out=${3:?output directory}
for name in CERTIFICATE_P12 CERTIFICATE_PASSWORD IDENTITY API_KEY_P8 API_KEY_ID API_ISSUER_ID; do
    [ -n "${!name:-}" ] || { echo "sign-macos.sh: the secret for $name is missing" >&2; exit 1; }
done
here=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"

work=$(mktemp -d)
keychain=$work/signing.keychain-db
finish() {
    security delete-keychain "$keychain" 2>/dev/null || true
    rm -rf "$work"
}
trap finish EXIT
umask 077
printf '%s' "$CERTIFICATE_P12" | base64 --decode >"$work/certificate.p12"
printf '%s' "$API_KEY_P8" | base64 --decode >"$work/key.p8"
keychain_password=$(openssl rand -hex 24)
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -t 3600 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$work/certificate.p12" -k "$keychain" -f pkcs12 -P "$CERTIFICATE_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple: -s -k "$keychain_password" "$keychain" >/dev/null
# codesign looks for the certificate in the user's list of keychains.
security list-keychains -d user -s "$keychain" login.keychain-db

for archive in "$unsigned"/*-"$target".tar.gz; do
    name=$(basename "$archive" .tar.gz)
    tar -xzf "$archive" -C "$work"
    programs=()
    for file in "$work/$name"/latch*; do programs+=("$file"); done
    codesign --force --options runtime --timestamp --keychain "$keychain" --sign "$IDENTITY" "${programs[@]}"
    codesign --verify --strict --verbose=2 "${programs[@]}"
    # Apple takes a zip, not a tar. A bare program cannot carry the ticket
    # ("stapling" is for bundles and disk images), so macOS asks Apple for it.
    ditto -c -k "$work/$name" "$work/$name.zip"
    xcrun notarytool submit "$work/$name.zip" --wait --timeout 30m \
        --key "$work/key.p8" --key-id "$API_KEY_ID" --issuer "$API_ISSUER_ID" | tee "$work/notary.log"
    # notarytool can end with 0 for a submission that Apple refused.
    grep -q 'status: Accepted' "$work/notary.log" || { echo "Apple did not accept $name" >&2; exit 1; }
    umask 022
    SOURCE_DATE_EPOCH=$(date +%s) python3 "$here/archive.py" "$out/$name.tar.gz" "$name" "$work/$name"/*
    umask 077
done
