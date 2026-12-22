#!/usr/bin/env bash
# Builds the archive the phone apps use: the generated sources and the native
# libraries of crates/latch-crypto-ffi. docs/bindings.md says how an app uses
# them.
#
#   packaging/build-bindings.sh android --out <directory>
#   packaging/build-bindings.sh ios --out <directory>        (needs a Mac)
#
# android writes latch-bindings-android-v<version>.tar.gz:
#   kotlin/latch/crypto/latch_crypto_ffi.kt
#   jniLibs/<abi>/liblatch_crypto_ffi.so      what the Kotlin source loads
#   static/<target>/liblatch_crypto_ffi.a     for apps that link native code
# ios writes latch-bindings-ios-v<version>.tar.gz:
#   swift/LatchCrypto.swift
#   LatchCryptoFFI.xcframework/               device and simulator
#   static/<target>/liblatch_crypto_ffi.a     the same libraries, by target
#   headers/                                  the C header and module map
#
# android needs ANDROID_NDK_HOME and cargo-ndk. Both need the Rust targets.

set -euo pipefail

platform=${1:-}
[ "${2:-}" = --out ] && [ -n "${3:-}" ] || { echo "usage: build-bindings.sh android|ios --out <directory>" >&2; exit 2; }
mkdir -p "$3"
out=$(cd "$3" && pwd)
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
version=$(packaging/version.sh)
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
fi
export SOURCE_DATE_EPOCH
target_dir=${CARGO_TARGET_DIR:-$root/target}
library=liblatch_crypto_ffi
config=crates/latch-crypto-ffi/scripts/bindgen.toml
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

# check-bindings.sh runs Cargo without --locked. This stops first when the lock
# file does not fit the manifests, so that it cannot be changed on the way.
cargo metadata --locked --format-version 1 >/dev/null

# Generates both languages and tests them as far as this machine can. On a
# Mac that includes compiling and running the Swift. It also refuses a
# library that holds the software signer.
crates/latch-crypto-ffi/scripts/check-bindings.sh "$stage/checked"

parts=()
case "$platform" in
    android)
        : "${ANDROID_NDK_HOME:?set ANDROID_NDK_HOME to the Android NDK}"
        cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -t x86 -o "$stage/jniLibs" \
            build --release --locked -p latch-crypto-ffi
        for abi in arm64-v8a armeabi-v7a x86_64 x86; do test -s "$stage/jniLibs/$abi/$library.so"; done
        # Android devices with 16 KB memory pages load only libraries aligned
        # for them. NDK 28 and newer do that by default.
        for abi in arm64-v8a x86_64; do
            alignment=$(readelf -lW "$stage/jniLibs/$abi/$library.so" | awk '$1 == "LOAD" { print $NF }' | sort -u)
            if [ "$alignment" != 0x4000 ]; then
                echo "$abi/$library.so is not aligned for 16 KB pages; use NDK 28 or newer" >&2
                exit 1
            fi
        done
        targets=(aarch64-linux-android armv7-linux-androideabi x86_64-linux-android i686-linux-android)
        parts+=("$stage/checked/kotlin=kotlin" "$stage/jniLibs=jniLibs")
        ;;
    ios)
        targets=(aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios)
        for target in "${targets[@]}"; do
            cargo rustc --release --locked -p latch-crypto-ffi --target "$target" --crate-type staticlib
        done
        mkdir -p "$stage/simulator"
        lipo -create -output "$stage/simulator/$library.a" \
            "$target_dir/aarch64-apple-ios-sim/release/$library.a" \
            "$target_dir/x86_64-apple-ios/release/$library.a"
        generate() {
            cargo run --quiet --locked -p latch-crypto-ffi --features bindgen --bin uniffi-bindgen-swift -- \
                --config "$config" "$@"
        }
        dylib=$target_dir/debug/$library.dylib
        generate --swift-sources "$dylib" "$stage/swift"
        # Without --xcframework, which writes a `framework module`. This
        # XCFramework holds plain libraries and a headers directory, where a
        # plain module map belongs.
        generate --headers --modulemap --module-name LatchCryptoFFI --modulemap-filename module.modulemap \
            "$dylib" "$stage/headers"
        xcodebuild -create-xcframework \
            -library "$target_dir/aarch64-apple-ios/release/$library.a" -headers "$stage/headers" \
            -library "$stage/simulator/$library.a" -headers "$stage/headers" \
            -output "$stage/LatchCryptoFFI.xcframework"
        # The Swift source must find the module in the XCFramework.
        xcrun --sdk iphonesimulator swiftc -typecheck -target arm64-apple-ios15.0-simulator \
            -I "$(dirname "$(find "$stage/LatchCryptoFFI.xcframework" -path '*simulator*' -name module.modulemap)")" \
            "$stage/swift/LatchCrypto.swift"
        parts+=("$stage/swift=swift" "$stage/headers=headers" "$stage/LatchCryptoFFI.xcframework=LatchCryptoFFI.xcframework")
        ;;
    *) echo "build-bindings.sh: expected android or ios, not \"$platform\"" >&2; exit 2 ;;
esac
for target in "${targets[@]}"; do
    parts+=("$target_dir/$target/release/$library.a=static/$target/$library.a")
done
name=latch-bindings-$platform-v$version
python3 packaging/archive.py "$out/$name.tar.gz" "$name" "${parts[@]}" LICENSE
echo "wrote $out/$name.tar.gz"
