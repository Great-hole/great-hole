#!/bin/bash

set -euo pipefail

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    echo "Usage: $0 <android-project-dir>" >&2
    exit 1
fi

ANDROID_PROJECT="$1"
REPO_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

(cd "$REPO_ROOT" && ./build-android.sh)

VERSION_FILE="$ANDROID_PROJECT/app/src/main/jni/great-hole.version"
FIRST_VERSION_SRC=""

for arch in arm64-v8a x86_64; do
    for build in debug release; do
        echo "Copying libandroidhole_dataplane.so for $arch ($build)..."
        BUILD_DIR="$REPO_ROOT/build-android-${arch}-${build}"
        SRC="$BUILD_DIR/src/android/libandroidhole_dataplane.so"
        DEST="$ANDROID_PROJECT/app/src/main/jni/${build}/${arch}/"
        mkdir -p "$DEST"
        llvm-strip --strip-debug "$SRC"
        cp "$SRC" "$DEST"

        VERSION_SRC="$BUILD_DIR/src/interface/great-hole.version"
        if [ -z "$FIRST_VERSION_SRC" ]; then
            FIRST_VERSION_SRC="$VERSION_SRC"
        elif ! cmp -s "$FIRST_VERSION_SRC" "$VERSION_SRC"; then
            echo "Version mismatch between $FIRST_VERSION_SRC and $VERSION_SRC" >&2
            exit 1
        fi
    done
done

echo "Copying great-hole.version ($(cat "$FIRST_VERSION_SRC"))..."
cp "$FIRST_VERSION_SRC" "$VERSION_FILE"
