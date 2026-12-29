#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
IMG="$ROOT/build/ext2.img"
ROOTFS="$ROOT/build/ext2-root"
SIZE=${1:-16}

"$ROOT/scripts/get-busybox.sh" >/dev/null
"$ROOT/scripts/get-dynamic.sh" >/dev/null

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/bin" "$ROOTFS/etc" "$ROOTFS/tmp" "$ROOTFS/lib"
cp "$ROOT/third_party/busybox/busybox" "$ROOTFS/bin/busybox"
cp "$ROOT/third_party/dyn/bin/busybox" "$ROOTFS/bin/busybox-dyn"
cp "$ROOT/third_party/dyn/bin/dash" "$ROOTFS/bin/dash"
cp "$ROOT/third_party/dyn/bin/coreutils" "$ROOTFS/bin/coreutils"
cp "$ROOT/third_party/dyn/bin/env" "$ROOTFS/bin/env"
cp "$ROOT/third_party/dyn/lib/libcrypto.so.3" "$ROOTFS/libcrypto.so.3"
cp "$ROOT/third_party/dyn/lib/libattr.so.1" "$ROOTFS/libattr.so.1"
cp "$ROOT/third_party/dyn/lib/libacl.so.1" "$ROOTFS/libacl.so.1"
cp "$ROOT/third_party/dyn/lib/libutmps.so.0.1" "$ROOTFS/libutmps.so.0.1"
cp "$ROOT/third_party/dyn/lib/libskarnet.so.2.14" "$ROOTFS/libskarnet.so.2.14"
ln -s coreutils "$ROOTFS/bin/ls"
ln -s coreutils "$ROOTFS/bin/cp"
ln -s coreutils "$ROOTFS/bin/mv"
cp "$ROOT/third_party/dyn/lib/ld-musl-x86_64.so.1" "$ROOTFS/lib/ld-musl-x86_64.so.1"
ln -s ld-musl-x86_64.so.1 "$ROOTFS/lib/libc.musl-x86_64.so.1"
cp "$ROOT/third_party/dyn/lib/ld-musl-x86_64.so.1" "$ROOTFS/ld-musl-x86_64.so.1"
ln -s ld-musl-x86_64.so.1 "$ROOTFS/libc.musl-x86_64.so.1"
printf 'nivis ext2: phase 5 part 2\n' > "$ROOTFS/etc/motd"

mke2fs -q -F -t ext2 -b 1024 -I 128 -N 128 -d "$ROOTFS" "$IMG" "${SIZE}M"
echo "built $IMG"
