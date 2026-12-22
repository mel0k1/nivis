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
# The firmware under test: bios (SeaBIOS, the default) or ovmf - the
# same ISO through real firmware, the UEFI half of the phase 9 gate.
FIRMWARE=${FIRMWARE:-bios}
# The sandbox sysroot carries OVMF when the system paths do not.
OVMF_SYS=/usr/share/OVMF
[ -d "$OVMF_SYS" ] || OVMF_SYS=/home/z/my-project/scripts/sysroot/usr/share/OVMF
OVMF_CODE=${OVMF_CODE:-$OVMF_SYS/OVMF_CODE_4M.fd}
OVMF_VARS=${OVMF_VARS:-$OVMF_SYS/OVMF_VARS_4M.fd}

echo "== kernel (net ray: $NET) =="
NIVIS_NET=$NET cargo build --release --target x86_64-unknown-none

echo "== iso =="
./scripts/get-limine.sh >/dev/null
./scripts/mkiso.sh release boot/limine-ktest.conf

echo "== disks =="
./scripts/mkext2.sh
cp build/ext2.img build/ext2-virtio.img
cp build/ext2.img build/ext2-nvme.img
cp build/ext2.img build/ext2-ahci.img

echo "== http server (motd for the wget check) =="
mkdir -p build/ktest-www
printf 'nivis net: phase 6 wget\n' > build/ktest-www/motd
python3 -m http.server "$PORT" --bind 127.0.0.1 --directory build/ktest-www \
    >/dev/null 2>&1 &
SERVER=$!
trap 'kill "$SERVER" 2>/dev/null || true' EXIT INT TERM
# Give the server a moment to bind before the guest dials it.
sleep 1

echo "== qemu ktest (firmware: $FIRMWARE) =="
status=0
FW_ARGS=""
if [ "$FIRMWARE" = "ovmf" ]; then
    # OVMF rides pflash: read-only code, a writable VARS copy. The
    # paths are the Debian trixie package's; the env overrides them
    # for a local sysroot.
    cp -f "$OVMF_VARS" build/ovmf-vars.fd
    FW_ARGS="-drive if=pflash,format=raw,readonly=on,file=$OVMF_CODE -drive if=pflash,format=raw,file=build/ovmf-vars.fd"
fi
# QEMU_BIOS_DIRS comes from the local sysroot's qemu-env.sh when the
# sandbox runs its own extracted QEMU; a system install needs nothing.
# The monitor socket lets the script pull a framebuffer screenshot as
# a CI artifact once the guest exits.
rm -f build/ktest-monitor.sock
# shellcheck disable=SC2086
# shellcheck disable=SC2086
qemu-system-x86_64 -M pc -m 1G ${QEMU_BIOS_DIRS:-} $FW_ARGS \
    -cdrom build/nivis.iso \
    -drive file=build/ext2.img,if=ide,format=raw \
    -drive if=none,id=dv0,file=build/ext2-virtio.img,format=raw \
    -device virtio-blk-pci,drive=dv0 \
    -drive if=none,id=nv0,file=build/ext2-nvme.img,format=raw \
    -device nvme,drive=nv0,serial=nivis01 \
    -device ich9-ahci,id=ahci \
    -drive if=none,id=ah0,file=build/ext2-ahci.img,format=raw \
    -device ide-hd,drive=ah0,bus=ahci.0 \
    -trace enable=ahci* -trace enable=ide_* \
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
