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
- physical memory: bump first, then a bitmap, own page tables, kernel heap behind `GlobalAlloc`
- kernel threads and a preemptive round-robin scheduler (100 Hz tick from the PIT)
- ring-3 processes: GDT/TSS, SYSCALL, an ELF64 loader, `fork` with a copied address space
- in-kernel ramfs; boot files arrive from the ISO via Limine modules; a VFS layer with a mount table: ramfs at the root, read-only ext2 on a real disk (ATA PIO LBA48: superblock, groups, inodes, directories, symlinks) - busybox reads and executes from ext2
- dynamic linking: ET_DYN/PIE, the loader reads PT_INTERP, maps ld.so through the VFS next to the stack and hands it the auxv (AT_BASE/AT_PHDR/AT_ENTRY/AT_EXECFN/AT_RANDOM); musl and a dynamic busybox (Alpine) run off the ext2 disk, libc behind a symlink
- broken executables: `execve` on an empty or corrupt file answers ENOEXEC instead of panicking
- Linux ABI: `read`/`write`/`writev`, `open`/`openat`/`close`, `lseek`, `getdents64`, `brk`/`mmap`/`mprotect`/`munmap` (mmap is file-backed too), `stat`/`lstat`/`fstat`, `dup2`, `fcntl`, `chdir`/`getcwd`, `uname`, `arch_prctl`, `fork`/`wait4`, `execve`, `kill`/`tgkill`/`rt_sigprocmask`
- virtio: virtio-blk (PCI legacy, DMA, bounce buffers) as a second disk; virtio-net and a hand-rolled TCP/IP stack (Ethernet/ARP/IPv4/ICMP/UDP/DHCP, a TCP client)
- real-hardware storage: NVMe (admin and I/O queue pairs, PRP reads through the HHDM) and AHCI (SATA through the HBA: a PRDT with 16-byte entries, a PCI MMIO window bypassing the HHDM) - ext2 mounts from each of the four disks: ATA, virtio-blk, NVMe, AHCI
- socket ABI: `socket`/`connect`/`bind`/`sendto`/`recvfrom`/`getsockopt`/`sendfile`/`poll`/`clock_gettime` for AF_INET; the address is leased over DHCP from slirp, busybox `wget` fetches a file from a host HTTP server
- the network stack outside the frame: it builds both into the kernel and as a user-space `netd` process (`NIVIS_NET=in|off`, off by default) - one code base, two call transports (direct and messages over capability-checked IPC channels); busybox `wget` works in both positions
- containers: pid/uts/mount namespaces (clone with the NEW* flags), chroot with symlink isolation, mount/umount2 tmpfs and procfs per namespace, and RLIMIT_AS that answers a violator with SIGKILL; the busybox container in the ktest is isolated by pid and by root
- procfs: `/proc` mounted in the VFS, `ls /proc` reads it, `/proc/self/cmdline` and `/proc/self/status` (Name/State/Pid/PPid) render from the process registry
- signals: delivery by default action - the terminate set kills the process and `wait4` reports the signal number; the mask lives behind `rt_sigprocmask` (SIGKILL/SIGSTOP unblockable), a SIGSEGV from a page fault kills the process instead of panicking the kernel
- pipes and sleep (phase 11): `pipe2`/`pipe`/`dup3` - real shell pipes (`echo | cat`, `yes | head` with SIGPIPE on EPIPE), `nanosleep`/`clock_nanosleep` (TIMER_ABSTIME included) on the tick clock, `readlink` on an ext2 symlink; a 64 KiB ring, EOF on the last writer
- static busybox runs in QEMU: `sh`, `echo`, `ls`, `cat`, `mkdir`, `rm`, `kill` and other applets through a symlink farm; the dynamic busybox survives the whole musl startup: ld.so brings up libc, the applet prints its greeting, `kill` from the shell terminates a process (wait reports 128 plus the signal number)
- ktest: 93 checks in QEMU; CI runs fmt/clippy/tests/boot - and the ktest in both positions of the network ray
- UEFI and real hardware: the hybrid ISO boots through BIOS and UEFI alike (CI runs the ktest through OVMF); `mkusb.sh` builds a dd-able USB image for real machines - BIOS and UEFI, shell by default, ktest in the menu
- the system face: the `fetch` command (a fastfetch-style panel with the bee mascot, uptime, memory and live `storage:` lines from the drivers); no boot banner

```bash
git clone https://github.com/mel0k1/nivis.git
cd nivis
cargo build && cargo test
make run           # busybox shell in QEMU, exit: Ctrl-A, X
make ktest         # 93 checks, exit code 33 or 35
make ktest NET=in  # the same with the network stack in frame
make usb           # dd-able USB image: BIOS and UEFI, shell by default
```

Real machine (x86_64): `dd if=build/nivis-usb.img of=/dev/sdX bs=4M conv=fsync`. The UEFI run in QEMU: `FIRMWARE=ovmf ./scripts/run-ktest.sh`.

Rust is required (pinned in rust-toolchain.toml); to boot - qemu-system-x86, xorriso and e2fsprogs.

## Flake architecture

A small unsafe-Rust frame hides the hardware: serial, framebuffer, IDT, GDT, PIC/PIT,
page tables. Everything else - memory, processes, VFS, the ABI layer - is safe Rust.
Each ray lives either in the frame (direct calls) or outside it as a process (IPC) -
the position is a build-time choice, the interface stays the same. The network stack
defaults to off-frame, everything else crystallizes in.

```
     ┌──────┐            ┌─────┬──────┐            ┌──────────┐
     │ net  │────────────│FRAME│unsafe│────────────│ processes│
     └──────┘            └─────┴──────┘            └──────────┘
     ┌──────┐            │  VFS  Linux ABI  │          ┌──────────┐
     │drivers│───────────│   memory  sched  │──────────│ Linux ABI│
     └──────┘            └──────────────────┘          └──────────┘
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). The framekernel terminology comes from
the [Asterinas](https://github.com/asterinas/asterinas) project; no code is shared,
their license is MPL-2.0, ours is MIT.

## Layout

```
crates/
├── nivis-core/    # frame + memory ray: serial, framebuffer, IDT/GDT, PIC/PIT, allocators, paging
├── nivis-abi/     # syscall numbers, errno and flags from the Linux ABI
├── nivis-user/    # the ktest's ring-3 fixture: hello/segv via the syscall instruction
├── nivis-netd/    # the net ray outside the frame: the same stack as a ring-3 process (NIVIS_NET=off)
├── nivis-fetch/   # the fetch applet: a fastfetch-style panel, /proc/bootinfo lines
└── nivis-kernel/  # the kernel binary: boot, vfs, ramfs, processes, scheduler, syscalls, ktest
boot/              # Limine menu configs
scripts/           # get-limine.sh, get-busybox.sh, mkiso.sh, mkext2.sh
docs/ARCHITECTURE.md
ROADMAP.md         # phases and done criteria
```

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Good entry points are the phase 5-6 roadmap
tasks: ext2, the dynamic linker, virtio. Architecture ideas go to discussions.

## License

[MIT](LICENSE).
