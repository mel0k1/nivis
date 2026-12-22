#!/bin/sh
# The canonical phase 6 ktest run: build, ISO, both disk images, the
# HTTP server the wget check fetches from, then QEMU with the virtio
# pair. Exit status is QEMU's: 33 green, 35 red.
#
# Lessons baked in (see the phase 6 relay notes):
# - the ISO is rebuilt every run - a stale ISO cost three debug loops;
# - the virtio disk is a SEPARATE file copy: two QEMU handles on one
#   image fight over its lock;
# - the HTTP server binds the loopback and dies with the script, so a
#   crashed run never leaves a stray server on :8360.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

PORT=8360
# The position under test: off (netd, the shipped policy) or in
# (crystallized). The same checks must pass in both.
NET=${NET:-off}

echo "== kernel (net ray: $NET) =="
NIVIS_NET=$NET cargo build --release --target x86_64-unknown-none

echo "== iso =="
./scripts/get-limine.sh >/dev/null
./scripts/mkiso.sh release boot/limine-ktest.conf

echo "== disks =="
./scripts/mkext2.sh
cp build/ext2.img build/ext2-virtio.img

echo "== http server (motd for the wget check) =="
mkdir -p build/ktest-www
printf 'nivis net: phase 6 wget\n' > build/ktest-www/motd
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory build/ktest-www \
    >/dev/null 2>&1 &
SERVER=$!
trap 'kill "$SERVER" 2>/dev/null || true' EXIT INT TERM
# Give the server a moment to bind before the guest dials it.
sleep 1

echo "== qemu ktest =="
status=0
# QEMU_BIOS_DIRS comes from the local sysroot's qemu-env.sh when the
# sandbox runs its own extracted QEMU; a system install needs nothing.
# The monitor socket lets the script pull a framebuffer screenshot as
# a CI artifact once the guest exits.
rm -f build/ktest-monitor.sock
# shellcheck disable=SC2086
qemu-system-x86_64 -M pc -m 1G ${QEMU_BIOS_DIRS:-} \
    -cdrom build/nivis.iso \
    -drive file=build/ext2.img,if=ide,format=raw \
    -drive if=none,id=dv0,file=build/ext2-virtio.img,format=raw \
    -device virtio-blk-pci,drive=dv0 \
    -netdev user,id=n0 \
    -device virtio-net-pci,netdev=n0 \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -display none -vga std -serial stdio -no-reboot \
    -monitor unix:path=build/ktest-monitor.sock,server,nowait > build/ktest-serial.log || status=$?

# Framebuffer screenshot: the banner and the ktest journal live
# there. HMP screendump writes PPM; CI uploads it as an artifact. The
# capture runs in the background - the guest exits through
# isa-debug-exit the moment the last check lands, and a monitor call
# issued after that would find nobody home.
(
    sleep 10
    python3 - <<'PYEOF' || true
import socket, time
sock = socket.socket(socket.AF_UNIX)
for _ in range(50):
    try:
        sock.connect("build/ktest-monitor.sock")
        break
    except OSError:
        time.sleep(0.2)
else:
    raise SystemExit(1)
sock.settimeout(2)
try:
    sock.recv(4096)
except socket.timeout:
    pass
sock.sendall(b"screendump build/ktest-screen.ppm\n")
time.sleep(1)
sock.close()
PYEOF
) &
tail -5 build/ktest-serial.log
grep -E "PASS|FAIL" build/ktest-serial.log | tail -20 || true
exit "$status"
