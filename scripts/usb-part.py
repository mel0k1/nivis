#!/usr/bin/env python3
import struct
import sys


def chs(lba: int) -> bytes:
    head = (lba // 63) % 255
    sector = lba % 63 + 1
    cyl = min(lba // (255 * 63), 1023)
    return struct.pack("<BBB", sector | ((cyl >> 8) << 6), head, cyl & 0xFF)


def main() -> None:
    image, total = sys.argv[1], int(sys.argv[2])
    start, count = 2048, total - 2048
    entry = struct.pack(
        "<B3sB3sII",
        0x80,
        chs(start),
        0x0C,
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
