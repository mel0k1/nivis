#!/bin/sh
# Builds build/ext2.img: a read-only ext2 root the ktest mounts at /mnt.
# Usage: mkext2.sh [size-mib]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
IMG="$ROOT/build/ext2.img"
ROOTFS="$ROOT/build/ext2-root"
SIZE=${1:-8}

# The same busybox the ISO carries: identical bytes let the read check
# compare the ext2 copy against the ramfs twin.
"$ROOT/scripts/get-busybox.sh" >/dev/null

rm -rf "$ROOTFS"
mkdir -p "$ROOTFS/bin" "$ROOTFS/etc" "$ROOTFS/tmp"
cp "$ROOT/third_party/busybox/busybox" "$ROOTFS/bin/busybox"
printf 'nivis ext2: phase 5 part 2\n' > "$ROOTFS/etc/motd"

# mke2fs populates straight from the directory (-d): rev 1, 1-KiB
# blocks, 128-byte inodes, no journal, `lost+found` comes free.
mke2fs -q -F -t ext2 -b 1024 -I 128 -N 96 -d "$ROOTFS" "$IMG" "${SIZE}M"
echo "built $IMG"
