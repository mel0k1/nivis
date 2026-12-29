#!/bin/sh
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"

PORT=8360
NET=${NET:-off}
FIRMWARE=${FIRMWARE:-bios}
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
sleep 1

echo "== qemu ktest (firmware: $FIRMWARE) =="
status=0
FW_ARGS=""
if [ "$FIRMWARE" = "ovmf" ]; then
    cp -f "$OVMF_VARS" build/ovmf-vars.fd
    FW_ARGS="-drive if=pflash,format=raw,readonly=on,file=$OVMF_CODE -drive if=pflash,format=raw,file=build/ovmf-vars.fd"
fi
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
    -drive if=none,id=ah0,file=build/ext2-ahci.img,format=raw \
    -device ich9-ahci,id=ahci \
    -device ide-hd,drive=ah0,bus=ahci.0 \
    -netdev user,id=n0 \
    -device virtio-net-pci,netdev=n0 \
    -device isa-debug-exit,iobase=0xf4,iosize=0x04 \
    -display none -vga std -serial stdio -no-reboot \
    -monitor unix:path=build/ktest-monitor.sock,server,nowait > build/ktest-serial.log || status=$?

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
