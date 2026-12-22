#!/bin/sh
# Builds build/nivis-usb.img - a dd-able disk image for real machines.
# One FAT32 partition, Limine's BIOS boot code in the MBR and
# BOOTX64.EFI where UEFI firmware expects it, so the same stick boots
# a BIOS machine, a UEFI machine and every UEFI VM. The menu carries
# two entries: the shell (default) and the ktest, the self-test the
# phases use as their criterion carrier.
#
# Usage: mkusb.sh [release|debug] [shell|ktest] [size-mb]
#   ktest mode puts the self-test first with timeout 0, the shape the
#   automated gates read: the image boots straight into the ktest.
# The real-machine write is: dd if=nivis-usb.img of=/dev/sdX bs=4M
# conv=fsync - then pick "Nivis" in the firmware's boot menu.
#
# mtools speaks to the partition through an MTOOLSRC drive record with
# partition=1 - it parses the MBR itself; the @offset filename form is
# a trap: mtools takes it as a literal second file.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
PROFILE=${1:-release}
MODE=${2:-shell}
SIZE_MB=${3:-96}

KERNEL="$ROOT/target/x86_64-unknown-none/$PROFILE/nivis"
LIMINE="$ROOT/third_party/limine/limine-binary"
IMG="$ROOT/build/nivis-usb.img"

for tool in mformat mmd mcopy; do
    command -v "$tool" >/dev/null || {
        echo "mtools not found: install mformat/mmd/mcopy (mtools)" >&2
        exit 1
    }
done

if [ ! -f "$KERNEL" ]; then
    echo "kernel not built: $KERNEL" >&2
    exit 1
fi

"$ROOT/scripts/get-busybox.sh" >/dev/null

# Partition table first: FAT32 LBA, bootable, from 1 MiB to the end.
# The gap holds Limine's BIOS stage 2 at byte offset 0x1000.
SECTORS=$((SIZE_MB * 2048))
truncate -s "${SIZE_MB}M" "$IMG"
python3 "$ROOT/scripts/usb-part.py" "$IMG" "$SECTORS"

# The mtools window onto partition 1, then FAT32 inside it (-F forces
# FAT32: Limine's lookup wants the long name this file carries).
cat > "$ROOT/build/mtoolsrc" <<EOF
drive u:
    file="$IMG"
    partition=1
EOF
export MTOOLSRC="$ROOT/build/mtoolsrc"

mformat -F u: >/dev/null
mmd u:/boot u:/boot/limine u:/EFI u:/EFI/BOOT u:/bin u:/etc
mcopy -n -o "$KERNEL" u:/boot/nivis
mcopy -n -o "$LIMINE/limine-bios.sys" u:/boot/limine/limine-bios.sys
mcopy -n -o "$LIMINE/BOOTX64.EFI" u:/EFI/BOOT/BOOTX64.EFI
mcopy -n -o "$LIMINE/BOOTIA32.EFI" u:/EFI/BOOT/BOOTIA32.EFI
mcopy -n -o "$ROOT/third_party/busybox/busybox" u:/bin/busybox
printf 'nivis ramfs: phase 4 part 2\n' > "$ROOT/build/usb-motd"
mcopy -n -o "$ROOT/build/usb-motd" u:/etc/motd

# The menu: shell first (default) for the shipped image; ktest mode
# puts the self-test first with timeout 0 so a boot runs it straight
# away - the automated gates read the exit code.
if [ "$MODE" = "ktest" ]; then
    TIMEOUT=0
    FIRST_CMDLINE='kernel_cmdline: ktest'
    SECOND_CMDLINE='# no cmdline: the shell'
    FIRST_NAME='/Nivis (ktest)'
    SECOND_NAME='/Nivis (shell)'
else
    TIMEOUT=5
    FIRST_CMDLINE='# no cmdline: the shell'
    SECOND_CMDLINE='kernel_cmdline: ktest'
    FIRST_NAME='/Nivis (shell)'
    SECOND_NAME='/Nivis (ktest)'
fi

{
    echo "# Nivis USB boot menu."
    echo "timeout: $TIMEOUT"
    echo ""
    echo "$FIRST_NAME"
    echo "protocol: limine"
    echo "kaslr: no"
    echo "kernel_path: boot():/boot/nivis"
    echo "$FIRST_CMDLINE"
    echo "module_path: boot():/bin/busybox"
    echo "module_path: boot():/etc/motd"
    echo ""
    echo "$SECOND_NAME"
    echo "protocol: limine"
    echo "kaslr: no"
    echo "kernel_path: boot():/boot/nivis"
    echo "$SECOND_CMDLINE"
    echo "module_path: boot():/bin/busybox"
    echo "module_path: boot():/etc/motd"
} > "$ROOT/build/usb-limine.conf"
mcopy -n -o "$ROOT/build/usb-limine.conf" u:/boot/limine.conf

# BIOS boot code into the MBR: stage 1 there, stage 2 into the gap
# before the partition. UEFI needs nothing more - the ESP entry is in.
"$LIMINE/limine" bios-install "$IMG"
echo "built $IMG (mode: $MODE) - write to media with dd"
