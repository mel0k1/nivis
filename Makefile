PROFILE ?= release
QEMU ?= qemu-system-x86_64
QEMU_FLAGS ?= -M pc -m 1G

.PHONY: kernel iso ext2 run ktest clean

kernel:
	cargo build --release --target x86_64-unknown-none

iso: kernel
	./scripts/get-limine.sh
	./scripts/mkiso.sh release

ext2:
	./scripts/mkext2.sh

run: iso
	$(QEMU) $(QEMU_FLAGS) -cdrom build/nivis.iso -nographic

ktest: iso ext2
	./scripts/mkiso.sh release boot/limine-ktest.conf
	$(QEMU) $(QEMU_FLAGS) -cdrom build/nivis.iso -hda build/ext2.img \
		-device isa-debug-exit,iobase=0xf4,iosize=0x04 \
		-nographic -no-reboot

clean:
	cargo clean
	rm -rf build
