#!/usr/bin/env bash
#
# Builds the FIPS bunker JNI wrapper (src/lib.rs) for Android and copies it to
# app/src/fips/jniLibs/<abi>/libamber_fips.so, where the free and benchmark
# flavors load it from. The outputs are committed; CI does not build them.
#
# Usage: ./build.sh [abi ...]   (default: every ABI split)
#
# Prerequisites: rustup (rust-toolchain.toml pins the compiler), cargo-ndk,
# Android NDK $NDK_VERSION.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$SCRIPT_DIR"

NDK_VERSION="28.2.13676358"
MIN_SDK=26
OUT="$ROOT/app/src/fips/jniLibs"

# The engine crate is also a cdylib, so cargo-ndk copies its own library too;
# only libamber_fips.so (which links the engine in) ships.
# Rust target -> jniLibs ABI. Must match splits.abi in app/build.gradle.kts.
TARGETS=(
    "aarch64-linux-android:arm64-v8a"
    "x86_64-linux-android:x86_64"
    "armv7-linux-androideabi:armeabi-v7a"
    "i686-linux-android:x86"
)

JNI_SYMBOLS=(nativeStart nativeGenerateNodeKey nativeStatusJson nativeShare nativeUnshare nativeStop)

export CARGO_INCREMENTAL=0
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$SCRIPT_DIR=/fips"

find_ndk() {
    local candidate
    for candidate in "${ANDROID_NDK_HOME:-}" "${ANDROID_HOME:-}/ndk/$NDK_VERSION" "${ANDROID_SDK_ROOT:-}/ndk/$NDK_VERSION" \
        "$HOME/Android/Sdk/ndk/$NDK_VERSION" "$HOME/Library/Android/sdk/ndk/$NDK_VERSION"; do
        [ -n "$candidate" ] && [ -f "$candidate/source.properties" ] || continue
        if grep -q "Pkg.Revision *= *$NDK_VERSION" "$candidate/source.properties"; then
            echo "$candidate"
            return
        fi
    done
    echo "Android NDK $NDK_VERSION not found (sdkmanager \"ndk;$NDK_VERSION\")" >&2
    exit 1
}

check_symbols() {
    local lib="$1" exports
    exports="$(nm -D "$lib" 2>/dev/null || "$ANDROID_NDK_HOME"/toolchains/llvm/prebuilt/*/bin/llvm-nm -D "$lib")"
    for sym in "${JNI_SYMBOLS[@]}"; do
        if [[ "$exports" != *"Java_com_greenart7c3_nostrsigner_fips_FipsNative_$sym"* ]]; then
            echo "Missing JNI symbol $sym in $lib" >&2
            exit 1
        fi
    done
}

command -v cargo-ndk > /dev/null || { echo "cargo-ndk not found (cargo install cargo-ndk)" >&2; exit 1; }
ANDROID_NDK_HOME="$(find_ndk)"
export ANDROID_NDK_HOME

wanted=("$@")
for entry in "${TARGETS[@]}"; do
    target="${entry%%:*}" abi="${entry##*:}"
    if [ ${#wanted[@]} -gt 0 ] && [[ " ${wanted[*]} " != *" $abi "* ]]; then continue; fi
    echo "==> Android $abi ($target)"
    rustup target list --installed | grep -qx "$target" || rustup target add "$target"
    cargo ndk -t "$target" --platform "$MIN_SDK" -o "$OUT" build --release --locked
    rm -f "$OUT/$abi"/libnvfips*.so
    check_symbols "$OUT/$abi/libamber_fips.so"
done

( cd "$ROOT" && find app/src/fips/jniLibs -type f -name '*.so' -exec shasum -a 256 {} + | sort -k2 ) || true
