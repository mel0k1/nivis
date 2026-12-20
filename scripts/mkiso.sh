#!/bin/sh
# Builds build/nivis.iso from the kernel binary Limine can boot.
# Usage: mkiso.sh [release|debug] [path-to-limine-conf]
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PROFILE=${1:-release}
CONF=${2:-boot/limine.conf}

KERNEL="$ROOT/target/x86_64-unknown-none/$PROFILE/nivis"
LIMINE="$ROOT/third_party/limine/limine-binary"
ISO_ROOT="$ROOT/build/iso-root"
XORRISO=${XORRISO:-xorriso}

if [ ! -f "$KERNEL" ]; then
    echo "kernel not built: $KERNEL" >&2
    echo "run: cargo build --release --target x86_64-unknown-none" >&2
    exit 1
fi

# The userland the ISO ships: busybox goes to /bin, the motd to /etc -
# both land in the ramfs as Limine modules at boot.
"$ROOT/scripts/get-busybox.sh" >/dev/null

rm -rf "$ISO_ROOT"
mkdir -p "$ISO_ROOT/boot/limine" "$ISO_ROOT/EFI/BOOT" "$ISO_ROOT/bin" "$ISO_ROOT/etc"

cp "$KERNEL" "$ISO_ROOT/boot/nivis"
cp "$ROOT/$CONF" "$ISO_ROOT/boot/limine.conf"
printf 'nivis ramfs: phase 4 part 2\n' > "$ISO_ROOT/etc/motd"
cp "$ROOT/third_party/busybox/busybox" "$ISO_ROOT/bin/busybox"

cp "$KERNEL" "$ISO_ROOT/boot/nivis"
cp "$ROOT/$CONF" "$ISO_ROOT/boot/limine.conf"
cp "$LIMINE/limine-bios.sys" "$LIMINE/limine-bios-cd.bin" \
    "$LIMINE/limine-uefi-cd.bin" "$ISO_ROOT/boot/limine/"
cp "$LIMINE/BOOTX64.EFI" "$ISO_ROOT/EFI/BOOT/BOOTX64.EFI"
cp "$LIMINE/BOOTIA32.EFI" "$ISO_ROOT/EFI/BOOT/BOOTIA32.EFI"

"$XORRISO" -as mkisofs \
    -o "$ROOT/build/nivis.iso" \
    -b boot/limine/limine-bios-cd.bin \
    -no-emul-boot -boot-load-size 4 -boot-info-table \
    --efi-boot boot/limine/limine-uefi-cd.bin \
    -efi-boot-part --efi-boot-image \
    --protective-msdos-label \
    "$ISO_ROOT"

"$LIMINE/limine" bios-install "$ROOT/build/nivis.iso"
echo "built $ROOT/build/nivis.iso"
