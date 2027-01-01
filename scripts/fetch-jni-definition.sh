#!/bin/bash

set -euo pipefail

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    echo "Usage: $0 <android-project-dir>" >&2
    exit 1
fi

ANDROID_PROJECT="$1"
REPO_ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

cp "$ANDROID_PROJECT/app/src/main/cpp/include/info_kghost_android_hole_vpn_dataplane_JniTunnelDataPlaneNative.h" \
    "$REPO_ROOT/src/android/info_kghost_android_hole_vpn_dataplane_JniTunnelDataPlaneNative.h"
cp "$ANDROID_PROJECT/docs/data-plane-jni.md" \
    "$REPO_ROOT/src/android/data-plane-jni.md"
