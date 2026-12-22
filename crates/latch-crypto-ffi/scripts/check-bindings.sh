#!/usr/bin/env bash
# Generates the Swift and Kotlin sources from the built library and checks
# them as far as the tools on this machine allow.
#
#   scripts/check-bindings.sh [output directory]
#
# Always: builds the library without the software signer, generates both
# languages, and checks that the files exist.
# With `kotlinc` and a JNA jar: compiles the Kotlin source and runs the
# smoke test in scripts/smoke/kotlin against the example workstation.
# With `swiftc` on macOS: compiles the Swift source and runs the smoke test
# in scripts/smoke/swift.
#
# Settings, all optional:
#   KOTLINC   the Kotlin compiler (default: `kotlinc` on PATH)
#   JNA_JAR   path of jna-<version>.jar (https://github.com/java-native-access/jna)
#   SWIFTC    the Swift compiler (default: `swiftc` on PATH)
#
# The generated sources are build output. They are not committed.

set -euo pipefail

crate_dir=$(cd "$(dirname "$0")/.." && pwd)
workspace=$(cd "$crate_dir/../.." && pwd)
target_dir=${CARGO_TARGET_DIR:-$workspace/target}
out=${1:-$target_dir/bindings}
cd "$workspace"

case "$(uname -s)" in
    Darwin) library="liblatch_crypto_ffi.dylib" ;;
    *) library="liblatch_crypto_ffi.so" ;;
esac

checked=()
skipped=()

kotlinc=${KOTLINC:-$(command -v kotlinc || true)}
swiftc=${SWIFTC:-$(command -v swiftc || true)}

echo "== build the library and the generator"
# The phone build must not hold a decision key in memory.
if cargo tree -p latch-crypto-ffi -e features,no-dev | grep -q 'software-signer'; then
    echo "latch-crypto-ffi builds latch-crypto with its software signer" >&2
    exit 1
fi
if [ -n "$kotlinc" ] || [ -n "$swiftc" ]; then
    # Built first: an example is built with the test-only dependencies, and
    # the library build below then replaces that library with the real one.
    cargo build -p latch-crypto-ffi --example workstation
fi
cargo build -p latch-crypto-ffi --features bindgen
checked+=("library builds without the software signer")

echo "== generate"
rm -rf "$out"
for language in swift kotlin; do
    "$target_dir/debug/uniffi-bindgen" generate --language "$language" --no-format \
        --config "$crate_dir/scripts/bindgen.toml" \
        --out-dir "$out/$language" "$target_dir/debug/$library"
done
for file in swift/LatchCrypto.swift swift/LatchCryptoFFI.h swift/LatchCryptoFFI.modulemap \
    kotlin/latch/crypto/latch_crypto_ffi.kt; do
    test -s "$out/$file" || { echo "$out/$file was not generated" >&2; exit 1; }
done
checked+=("Swift and Kotlin sources generate")

echo "== Kotlin"
if [ -z "$kotlinc" ]; then
    skipped+=("Kotlin compile and smoke test: no kotlinc (set KOTLINC)")
elif [ -z "${JNA_JAR:-}" ] || [ ! -f "$JNA_JAR" ]; then
    skipped+=("Kotlin compile and smoke test: set JNA_JAR to a JNA jar")
else
    "$kotlinc" -nowarn -classpath "$JNA_JAR" -include-runtime -d "$out/kotlin-smoke.jar" \
        "$out/kotlin/latch/crypto/latch_crypto_ffi.kt" "$crate_dir/scripts/smoke/kotlin/Smoke.kt"
    java -classpath "$out/kotlin-smoke.jar:$JNA_JAR" -Djna.library.path="$target_dir/debug" SmokeKt \
        "$target_dir/debug/examples/workstation"
    checked+=("Kotlin source compiles and the Kotlin smoke test passes")
fi

echo "== Swift"
if [ -z "$swiftc" ]; then
    skipped+=("Swift compile and smoke test: no swiftc (set SWIFTC)")
elif [ "$(uname -s)" != "Darwin" ]; then
    skipped+=("Swift compile and smoke test: the smoke test uses CryptoKit, so it needs macOS")
else
    "$swiftc" -module-name LatchSmoke -o "$out/swift-smoke" \
        -Xcc -fmodule-map-file="$out/swift/LatchCryptoFFI.modulemap" -I "$out/swift" \
        -L "$target_dir/debug" -llatch_crypto_ffi \
        "$out/swift/LatchCrypto.swift" "$crate_dir/scripts/smoke/swift/main.swift"
    DYLD_LIBRARY_PATH="$target_dir/debug" "$out/swift-smoke" "$target_dir/debug/examples/workstation"
    checked+=("Swift source compiles and the Swift smoke test passes")
fi

echo
echo "Checked:"
printf '  %s\n' "${checked[@]}"
if [ ${#skipped[@]} -gt 0 ]; then
    echo "Not checked:"
    printf '  %s\n' "${skipped[@]}"
fi
echo "Generated sources are in $out"
