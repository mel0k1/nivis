#!/bin/sh
# Downloads the pinned static busybox (musl, x86_64) the ISO ships in
# /bin. Skips work when the tree is already in place.
set -eu

BUSYBOX_VERSION=1.35.0
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEST="$ROOT/third_party/busybox"
SHA256=6e123e7f3202a8c1e9b1f94d8941580a25135382b99e8d3e34fb858bba311348

if [ ! -f "$DEST/busybox" ]; then
    mkdir -p "$DEST"
    curl -fL "https://busybox.net/downloads/binaries/$BUSYBOX_VERSION-x86_64-linux-musl/busybox" \
        -o "$DEST/busybox"
fi

echo "$SHA256  $DEST/busybox" | sha256sum -c - > /dev/null 2>&1 || {
    echo "busybox checksum mismatch, refusing" >&2
    exit 1
}
echo "busybox $BUSYBOX_VERSION ready in $DEST"
