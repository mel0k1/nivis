<div align="center">

<img src="assets/logo.jpg" alt="nivis snowflake" width="280"/>

# nivis

A 64-bit Rust kernel that runs unmodified Linux programs.
Framekernel inside, hybrid outside - the mix is called the flake architecture.

[![CI](https://github.com/mel0k1/nivis/actions/workflows/ci.yml/badge.svg)](https://github.com/mel0k1/nivis/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org)
[![ABI](https://img.shields.io/badge/ABI-linux--x86_64-blueviolet.svg)](ROADMAP.md)

🇬🇧 English | 🇷🇺 [Русский](README.md)

</div>

## What it does

- boot through Limine 12 (long mode, higher half, framebuffer, memory map) on x86-64
- physical memory: bump → bitmap, own page tables, kernel heap behind `GlobalAlloc`
- kernel threads and a preemptive round-robin scheduler (100 Hz tick from the PIT)
- ring-3 processes: GDT/TSS, SYSCALL, an ELF64 loader, `fork` with a copied address space
- in-kernel ramfs; boot files arrive from the ISO via Limine modules; a VFS layer with a mount table - ramfs is the first backend, ext2 is next
- Linux ABI: `read`/`write`/`writev`, `open`/`openat`/`close`, `lseek`, `getdents64`, `brk`/`mmap`/`munmap`, `stat`/`lstat`, `dup2`, `fcntl`, `chdir`/`getcwd`, `uname`, `arch_prctl`, `fork`/`wait4`, `execve`, plus uid/gid and signal stubs
- static busybox runs in QEMU: `sh`, `echo`, `ls`, `cat`, `mkdir`, `rm` and other applets through a symlink farm
- ktest: 35 checks in QEMU; CI runs fmt/clippy/tests/boot

```bash
git clone https://github.com/mel0k1/nivis.git
cd nivis
cargo build && cargo test
make run    # busybox shell in QEMU, exit: Ctrl-A, X
make ktest  # 35 checks, exit code 33 or 35
```

Rust is required (pinned in rust-toolchain.toml); to boot - qemu-system-x86 and xorriso.

## Flake architecture

A small unsafe-Rust frame hides the hardware: serial, framebuffer, IDT, GDT, PIC/PIT,
page tables. Everything else - memory, processes, VFS, the ABI layer - is safe Rust.
Each ray lives either in the frame (direct calls) or outside it as a process (IPC) -
the position is a build-time choice, the interface stays the same. The network stack
defaults to off-frame, everything else crystallizes in.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). The framekernel terminology comes from
the [Asterinas](https://github.com/asterinas/asterinas) project; no code is shared,
their license is MPL-2.0, ours is MIT.

## Layout

```
crates/
├── nivis-core/    # frame + memory ray: serial, framebuffer, IDT/GDT, PIC/PIT, allocators, paging
├── nivis-abi/     # syscall numbers, errno and flags from the Linux ABI
└── nivis-kernel/  # the kernel binary: boot, vfs, ramfs, processes, scheduler, syscalls, ktest
boot/              # Limine menu configs
scripts/           # get-limine.sh, get-busybox.sh, mkiso.sh
docs/ARCHITECTURE.md
ROADMAP.md         # phases and done criteria
```

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Good entry points are the phase 5-6 roadmap
tasks: ext2, the dynamic linker, virtio. Architecture ideas go to discussions.

## License

[MIT](LICENSE).
