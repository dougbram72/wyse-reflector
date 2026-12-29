#!/bin/sh
# Compile the reflector programs on Debian 13 (needs git, make, g++): sh build/build-reflectors.sh
# Leaves build/work/bin/*Reflector and build/work/DVReflectors-source.tar.gz.
set -eu
cd "$(dirname "$0")"
# shellcheck source=build/reflectors.env
. ./reflectors.env
mkdir -p work/bin
[ -d work/DVReflectors ] || git clone -q "$REFLECTORS_REPO" work/DVReflectors
source=work/DVReflectors
git -C "$source" -c advice.detachedHead=false checkout -q "$REFLECTORS_COMMIT"
git -C "$source" archive --prefix="DVReflectors-$REFLECTORS_COMMIT/" -o ../DVReflectors-source.tar.gz HEAD
make -C "$source" clean
make -C "$source" -j"$(nproc)"
for mode in P25 YSF NXDN; do
    strip -o "work/bin/${mode}Reflector" "$source/${mode}Reflector/${mode}Reflector"
    "work/bin/${mode}Reflector" -v
done
