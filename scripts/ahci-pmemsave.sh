#!/bin/sh
# The hypothesis-2 evidence run: boot the ktest guest, freeze it the
# moment the AHCI bring-up prints its banner, and pull a full RAM dump
# through the monitor (pmemsave 0 0x40000000 - one GiB, the whole
# guest). The dump then answers where the HBA's DMA really landed.
#
# QEMU runs with its working directory inside scripts/ and takes the
# dump by a bare filename: the 10.x monitor's expression parser eats
# the slashes of an absolute path as division operators.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
DUMPDIR=/home/z/my-project/scripts
cd "$ROOT"
. /home/z/my-project/scripts/qemu-env.sh

rm -f "$DUMPDIR/ahci-ram.bin" build/ahci-dump-monitor.sock build/ahci-dump-serial.log

(
    cd "$DUMPDIR"
    qemu-system-x86_64 -M pc -m 1G ${QEMU_BIOS_DIRS:-} \
        -cdrom "$ROOT/build/nivis.iso" \
        -drive "file=$ROOT/build/ext2.img,if=ide,format=raw" \
        -drive "if=none,id=nv0,file=$ROOT/build/ext2-nvme.img,format=raw" \
        -device nvme,drive=nv0,serial=nivis01 \
        -drive "if=none,id=ah0,file=$ROOT/build/ext2-ahci.img,format=raw" \
        -device ich9-ahci,id=ahci \
        -device ide-hd,drive=ah0,bus=ahci.0 \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
        -display none -vga std -serial "file:$ROOT/build/ahci-dump-serial.log" -no-reboot \
        -monitor unix:"$ROOT/build/ahci-dump-monitor.sock",server,nowait &
    echo $! > "$ROOT/build/ahci-dump-qemu.pid"
    wait $! || true
) &
LAUNCHER=$!
trap 'kill "$LAUNCHER" 2>/dev/null; kill "$(cat "$ROOT/build/ahci-dump-qemu.pid" 2>/dev/null)" 2>/dev/null || true' EXIT INT TERM

python3 - <<'PYEOF'
import os, socket, time

serial = "/home/z/my-project/nivis/build/ahci-dump-serial.log"
sock_path = "/home/z/my-project/nivis/build/ahci-dump-monitor.sock"
deadline = time.time() + 120

# Wait for the AHCI banner on the serial line.
while time.time() < deadline:
    try:
        with open(serial, "rb") as f:
            if b"ahci: hba" in f.read():
                break
    except FileNotFoundError:
        pass
    time.sleep(0.05)
else:
    raise SystemExit("no ahci banner within 120s")

sock = socket.socket(socket.AF_UNIX)
sock.settimeout(2)
for _ in range(100):
    try:
        sock.connect(sock_path)
        break
    except OSError:
        time.sleep(0.05)
else:
    raise SystemExit("monitor never showed up")

def hmp(cmd):
    sock.sendall((cmd + "\n").encode())
    time.sleep(0.3)
    out = ""
    try:
        while True:
            chunk = sock.recv(65536).decode(errors="replace")
            out += chunk
            if chunk.endswith("(qemu) ") or not chunk:
                break
    except socket.timeout:
        pass
    tail = out[-300:].replace("\x1b[K", "").replace("\r\n", " | ")
    print(f"[hmp] {cmd!r} -> {tail!r}", flush=True)
    return out

hmp("stop")
hmp("pmemsave 0 0x40000000 ahci-ram.bin")
last = -1
for _ in range(240):
    size = os.path.getsize("ahci-ram.bin") if os.path.exists("ahci-ram.bin") else 0
    if size > 0 and size == last:
        break
    last = size
    time.sleep(0.5)
if last == 0:
    # Hex size refused? Try the decimal spelling before giving up.
    hmp("pmemsave 0 1073741824 ahci-ram.bin")
    for _ in range(240):
        size = os.path.getsize("ahci-ram.bin") if os.path.exists("ahci-ram.bin") else 0
        if size > 0 and size == last:
            break
        last = size
        time.sleep(0.5)
print(f"dump size: {last}", flush=True)
hmp("quit")
PYEOF

sleep 1
ls -la "$DUMPDIR/ahci-ram.bin"
