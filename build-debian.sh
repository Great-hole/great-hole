#!/bin/bash

set -e

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
cd "$SCRIPT_DIR"

REQUIRED_PACKAGES=(
    git-buildpackage
    dpkg-dev
    debhelper
    sbuild
    mmdebstrap
    aptitude
    uidmap
    zstd
)

MISSING_PACKAGES=()
for pkg in "${REQUIRED_PACKAGES[@]}"; do
    if ! dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -q '^install ok installed$'; then
        MISSING_PACKAGES+=("$pkg")
    fi
done

if [ "${#MISSING_PACKAGES[@]}" -gt 0 ]; then
    echo "Installing missing packages: ${MISSING_PACKAGES[*]}"
    if [ "$(id -u)" -eq 0 ]; then
        apt-get update
        apt-get install -y "${MISSING_PACKAGES[@]}"
    else
        sudo apt-get update
        sudo apt-get install -y "${MISSING_PACKAGES[@]}"
    fi
fi

gbp buildpackage -S -d -us -uc --git-export-dir=build-debian --git-submodules

Version=$(dpkg-parsechangelog --show-field Version)

for dist in trixie sid; do
    echo "Building for $dist"
    mkdir -p build-debian/$dist
    pushd build-debian/$dist
    sbuild -d $dist --build-dep-resolver=aptitude ../great-hole_${Version}.dsc
    popd
done
