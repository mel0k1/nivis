#!/bin/sh
# Builds build/ext2.img: a read-only ext2 root the ktest mounts at /mnt.
# Usage: mkext2.sh [size-mib]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
IMG="$ROOT/build/ext2.img"
ROOTFS="$ROOT/build/ext2-root"
SIZE=${1:-16}

# The same busybox the ISO carries: identical bytes let the read check
# compare the ext2 copy against the ramfs twin. The dynamic pair - the
# Alpine PIE busybox and the musl loader/libc under /lib - rides along
# for the phase 5 part 3 checks.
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
# The ktest mounts a second disk instance at /lib - the absolute interp
# path the Alpine binary spells. A mount of the whole disk serves its
# root, so the loader pair also lives there: /lib/ld-musl-x86_64.so.1
# and the libc symlink ld.so resolves beside it.
cp "$ROOT/third_party/dyn/lib/ld-musl-x86_64.so.1" "$ROOTFS/ld-musl-x86_64.so.1"
ln -s ld-musl-x86_64.so.1 "$ROOTFS/libc.musl-x86_64.so.1"
printf 'nivis ext2: phase 5 part 2\n' > "$ROOTFS/etc/motd"

# mke2fs populates straight from the directory (-d): rev 1, 1-KiB
# blocks, 128-byte inodes, no journal, `lost+found` comes free.
# Symlinks in the tree go in as symlinks.
mke2fs -q -F -t ext2 -b 1024 -I 128 -N 128 -d "$ROOTFS" "$IMG" "${SIZE}M"
echo "built $IMG"
