PROFILE ?= release
QEMU ?= qemu-system-x86_64
QEMU_FLAGS ?= -M pc -m 1G
# Where the net ray lives: off (the netd process, the shipped policy)
# or in (crystallized into the kernel). One flag, one interface.
NET ?= off

.PHONY: kernel iso ext2 run ktest clean

kernel:
	NIVIS_NET=$(NET) cargo build --release --target x86_64-unknown-none

iso: kernel
	./scripts/get-limine.sh
	./scripts/mkiso.sh release

ext2:
	./scripts/mkext2.sh

run: iso
	$(QEMU) $(QEMU_FLAGS) -cdrom build/nivis.iso -nographic

usb: kernel
	./scripts/get-limine.sh >/dev/null
	./scripts/mkusb.sh release shell

ktest: iso ext2
	./scripts/run-ktest.sh

clean:
	cargo clean
	rm -rf build
