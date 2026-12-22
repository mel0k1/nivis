#!/usr/bin/env python3
"""Writes the MBR partition table of the nivis USB image.

One partition: FAT32 LBA (type 0x0C), bootable, starting at LBA 2048
(1 MiB in - the gap Limine's BIOS stage 2 needs at byte offset 0x1000),
running to the end of the image. The boot code area stays zero here:
`limine bios-install` fills it after the filesystem exists.

Usage: usb-part.py <image> <total-512B-sectors>
"""

import struct
import sys


def chs(lba: int) -> bytes:
    """CHS triple the BIOS way; large values saturate, every real
    consumer reads the LBA fields anyway."""
    head = (lba // 63) % 255
    sector = lba % 63 + 1
    cyl = min(lba // (255 * 63), 1023)
    return struct.pack("<BBB", sector | ((cyl >> 8) << 6), head, cyl & 0xFF)


def main() -> None:
    image, total = sys.argv[1], int(sys.argv[2])
    start, count = 2048, total - 2048
    entry = struct.pack(
        "<B3sB3sII",
        0x80,          # bootable
        chs(start),    # start CHS (advisory)
        0x0C,          # FAT32 LBA
        chs(start + count - 1),
        start,
        count,
    )
    with open(image, "r+b") as fd:
        fd.seek(446)
        fd.write(entry)
        fd.seek(510)
        fd.write(b"\x55\xaa")


if __name__ == "__main__":
    main()
