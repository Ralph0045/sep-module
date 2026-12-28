#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

if [ ! -d PongoOS ]; then
    git clone --depth 1 --recurse-submodules https://github.com/palera1n/PongoOS.git PongoOS
fi

make PONGO_DIR=PongoOS
