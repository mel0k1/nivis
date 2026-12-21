#!/bin/sh
# Downloads the pinned Alpine musl userland the ext2 image ships: a
# dynamically linked PIE busybox and the musl loader/libc pair under
# /lib. Skips work when the tree is already in place.
set -eu

ALPINE=https://dl-cdn.alpinelinux.org/alpine/v3.21/main/x86_64
BUSYBOX_APK=busybox-1.37.0-r15.apk
MUSL_APK=musl-1.2.5-r12.apk
BUSYBOX_SHA=67e1e173513bb4d066b8961c3c3c445822567a744d5ed3b3a2c1eb384077cd5c
MUSL_SHA=abfcfe822d37bb6fa621d7d682e26eba95152c642dc5619b768b4e4a9789133e
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DEST="$ROOT/third_party/dyn"

if [ ! -f "$DEST/bin/busybox" ] || [ ! -f "$DEST/lib/ld-musl-x86_64.so.1" ]; then
    mkdir -p "$DEST"
    curl -fL "$ALPINE/$BUSYBOX_APK" -o "$DEST/busybox.apk"
    curl -fL "$ALPINE/$MUSL_APK" -o "$DEST/musl.apk"
    echo "$BUSYBOX_SHA  $DEST/busybox.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "busybox apk checksum mismatch, refusing" >&2
        exit 1
    }
    echo "$MUSL_SHA  $DEST/musl.apk" | sha256sum -c - > /dev/null 2>&1 || {
        echo "musl apk checksum mismatch, refusing" >&2
        exit 1
    }
    # Unpack the two binaries the image needs; the musl package carries
    # the loader as a real file with libc a symlink onto it - the same
    # shape a real Alpine root has, and the identity musl checks when
    # its loader decides libc is already in.
    tmp="$DEST/apk"
    rm -rf "$tmp"
    mkdir -p "$tmp"
    tar xzf "$DEST/busybox.apk" -C "$tmp" bin/busybox 2>/dev/null
    tar xzf "$DEST/musl.apk" -C "$tmp" lib 2>/dev/null
    mkdir -p "$DEST/bin" "$DEST/lib"
    cp "$tmp/bin/busybox" "$DEST/bin/busybox"
    cp "$tmp/lib/ld-musl-x86_64.so.1" "$DEST/lib/ld-musl-x86_64.so.1"
    ln -sf ld-musl-x86_64.so.1 "$DEST/lib/libc.musl-x86_64.so.1"
    rm -rf "$tmp" "$DEST/busybox.apk" "$DEST/musl.apk"
fi

echo "dynamic userland ready in $DEST"
