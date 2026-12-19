#!/bin/sh
# Downloads the pinned Limine binary release into third_party/limine and
# builds the host utility that mkiso.sh needs (bios-install).
# Skips work when the tree is already in place.
set -eu

LIMINE_VERSION=12.12.0
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEST="$ROOT/third_party/limine"

if [ ! -f "$DEST/limine-binary/limine-bios.sys" ]; then
    mkdir -p "$DEST"
    curl -fL \
        "https://github.com/limine-bootloader/limine/releases/download/v$LIMINE_VERSION/limine-binary.tar.gz" \
        -o "$DEST/limine-binary.tar.gz"
    tar xzf "$DEST/limine-binary.tar.gz" -C "$DEST"
    rm "$DEST/limine-binary.tar.gz"
fi

make -C "$DEST/limine-binary" limine
