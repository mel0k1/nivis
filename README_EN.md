<div align="center">

<img src="assets/logo.jpg" alt="nivis snowflake" width="300"/>

# nivis

A 64-bit kernel in Rust that runs unmodified Linux programs.
Framekernel inside, hybrid outside: the mix is called the flake architecture.

[![CI](https://github.com/mel0k1/nivis/actions/workflows/ci.yml/badge.svg)](https://github.com/mel0k1/nivis/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org)
[![ABI](https://img.shields.io/badge/ABI-linux--x86_64-blueviolet.svg)](ROADMAP.md)

🇬🇧 English | 🇷🇺 [Русский](README.md)

</div>

## What it is

nivis is an operating system kernel in Rust for 64-bit machines, with a practical goal: take an ordinary Linux binary (ELF, the Linux executable format) and run it without recompiling. For that, the kernel implements the Linux ABI, the set of system calls, formats and conventions that programs built for Linux rely on. A program does not care who answers its `write` call, as long as the answer is right.

The foundation is the framekernel approach developed by the Asterinas project. The kernel splits into two parts. A small frame is written in unsafe Rust and hides hardware work behind checked APIs. Everything else, file systems, drivers, the network stack, must stay safe Rust. The memory safety of the whole kernel then reduces to the safety of the frame, and the frame is kept small.

The second root is the hybrid kernel in the spirit of Windows NT or XNU (the macOS kernel): some services live in kernel space, some are pushed out to user processes. We combined both. The result is the flake architecture, a name honestly designed after the icon: a snowflake has a crystal lattice in the center and rays around it, and the kernel works the same way.

<details>
<summary>Why a snowflake</summary>

nivis is the genitive of the Latin word nix, "snow". In physics a snowflake grows from a single seed: the lattice in the center sets the symmetry, and conditions around it decide how the rays grow. The kernel does the same: the frame sets the rules, and the position of each ray is build policy, not a verdict. There is also the beauty argument, and we are not hiding it.

</details>

## The flake architecture

The frame sits in the center: boot, memory pages, interrupt handling, rights checks. Six rays grow out of it: memory, processes, VFS, network, drivers, and the Linux ABI layer.

```
                         ┌──────────┐
                         │  memory  │
                         └────┬─────┘
     ┌──────┐            ┌─────┴──────┐            ┌──────────┐
     │ net  │────────────│   FRAME    │────────────│ proc     │
     └──────┘            │  (frame)   │            └──────────┘
     ┌──────┐            │ unsafe only│            ┌──────────┐
     │ VFS  │────────────│   here     │────────────│ drivers  │
     └──────┘            └─────┬──────┘            └──────────┘
                         ┌─────┴──────┐
                         │ Linux ABI  │
                         └────────────┘
```

Each ray can live in one of two positions:

| Position | Where it lives | How it is called | What it gives |
|----------|----------------|------------------|---------------|
| in the frame ("crystallized") | kernel address space | direct call through a checked frame API | monolith speed |
| outside the frame | separate process | messages over the syscall/IPC shim | microkernel isolation |

The position is decided at build time, separately for each ray. The same subsystem can start outside the frame as a process and later crystallize into the kernel without a rewrite: the ray keeps one interface, only the transport of the call changes. By default everything is in the frame except the network. A network stack parses data from untrusted hosts in bulk, so isolating it buys the most.

How this looks against the classic approaches:

| Kernel | Speed | TCB | Subsystem placement |
|--------|-------|-----|----------------------|
| Monolithic (Linux) | high | all kernel code | inside the kernel only |
| Microkernel (seL4) | IPC overhead | small | outside the kernel only |
| Hybrid (NT, XNU) | high | all kernel code | free, without type safety |
| Flake (nivis) | high in the frame | the frame | free, through checked APIs |

TCB (trusted computing base) is the amount of code whose failure can break the security promises of the system. The smaller it is, the fewer places to look for holes.

The full synthesis, the frame boundary rules and open questions live in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Status

Roadmap phases 1-3 are closed: memory is under kernel control, and threads are run by a preemptive scheduler.

- Done: boot through Limine (long mode, higher half, framebuffer and memory map come from the protocol, no hand-written tables), a 16550 serial console, pixel drawing of the snowflake and text with a built-in 8x8 font, a ktest harness with a deterministic QEMU exit, a panic handler. CI runs fmt, clippy, unit tests and a boot run of the kernel in QEMU.
- Done in phase 2: the physical allocator - the firmware memory map is split into aligned regions, a bump stage serves the frames for the bitmap, the bitmap allocator hands frames out and takes them back, and the kernel image plus framebuffer are out of circulation for good. x86-64 page tables under kernel control: the kernel's own PML4 clones the upper half of the Limine tables, CR3 switches to them, and the heap is mapped into a free address-space slot. A kernel heap through GlobalAlloc: Box, Vec and String work in no_std, free blocks merge on release, and byte accounting proves there are no leaks. Every exception is caught through an IDT and explained: a page fault gets its address, its error code and the table level the walk stopped at.
- Done in phase 3: kernel threads and a preemptive scheduler. A thread's context is a TrapFrame parked on its own stack: the interrupt stub parks a preempted thread, a software interrupt parks a yielding one, a synthetic frame makes a fresh thread indistinguishable from a long-preempted one, and a single assembly resume routine unwinds any of them. A 100 Hz tick comes from the PIT behind the remapped PIC (the local APIC stays off until SMP: it swallowed INTR behind a masked LINT0), the quantum is one tick, ready threads rotate round-robin; yield, deadline sleep and exit all go through one park trap; dead threads' stacks are freed by the next thread, because interrupt handlers never touch the heap; spinlocks gained an irq-safe capture. Along the way a phase-2 bug was found and fixed: the IDT stubs pushed the frame in the opposite order from the TrapFrame fields, so fault diagnostics read the wrong registers. ktest grew to 25 checks, including multi-threaded ones.

- Done in phase 4, part 1: ring 3, SYSCALL and the ELF64 loader. The kernel owns its descriptor tables: a GDT with user segments and a TSS whose RSP0 takes every interrupt that lands in ring 3; the SYSCALL instruction is armed against those selectors (SCE/STAR/LSTAR/FMASK) and its stub builds the same TrapFrame by hand on the task's kernel stack, handed over by the scheduler at every switch. The ELF64 loader of static ET_EXEC images maps PT_LOAD with rights straight from the header (writable only where the file asks, no-execute outside code, bss zeroed), places a 64 KiB stack at the top of the lower half and starts a task in ring 3 through iretq; when a process dies its address space is taken apart table by table. The syscall table grows out of nivis-abi: write to the standard streams through checked page-by-page reads of user memory, exit through the scheduler, getpid, everything else ENOSYS. The first Linux-ABI ELF is built by the kernel's build step with its own linker script and embedded into the binary; in QEMU it prints from ring 3, gets preempted by the tick and exits with code 0. Four bugs were fixed along the way: swapped base bytes in the TSS descriptor (ltr loaded the table with a garbage RSP0), repr(C) padding in the TSS struct that made the CPU read RSP0 at its own +4 offset and see a non-canonical address (hence #SS on every ring-3 delivery), a missing USER bit in intermediate page-table entries, and NX on those entries, which made user code unrunnable. ktest grew to 26 checks.
- Not done: a slab allocator on top of the heap (deferred until real consumers appear), no system calls yet, no ELF execution. Those are phase 4.
- Next milestone: first syscalls and ELF64 - busybox in QEMU (phase 4).

![nivis banner in QEMU](assets/banner-qemu.png)

The snowflake and the text are drawn by the kernel itself: Limine provides a linear 1280x800x32 framebuffer, and beyond that it is all Rust.

We keep promises small, so the plan is written as phases with checkable readiness criteria: [ROADMAP.md](ROADMAP.md).

## Build and run

You need Rust. The toolchain version is pinned in rust-toolchain.toml, and rustup fetches it on the first cargo call.

```bash
git clone https://github.com/mel0k1/nivis.git
cd nivis
cargo build
cargo test
```

Host checks (unit tests of frame structures) run without an emulator. The kernel builds separately for the freestanding x86_64-unknown-none target. For the bootable image, install qemu-system-x86 and xorriso:

```bash
make run    # kernel, ISO with Limine, QEMU: banner on screen and serial console
make ktest  # same boot with the ktest run: 26 checks, exit code 33 or 35
```

To leave QEMU: Ctrl-A, then X.

## Repository layout

```
nivis/
├── crates/
│   ├── nivis-core/    # the frame: serial, framebuffer, addresses, IDT stubs, PIC and PIT, irq-safe spinlocks; the mm ray: allocators, page tables, heap; ray policy
│   ├── nivis-abi/     # syscall numbers and errno from the Linux ABI
│   └── nivis-kernel/  # kernel binary: Limine requests, banner, physical allocator, virtual memory and heap, thread scheduler, fault handling, ktest
├── boot/              # Limine menu configs: normal and ktest
├── scripts/           # get-limine.sh and mkiso.sh, build the bootable ISO
├── docs/
│   └── ARCHITECTURE.md
├── assets/            # logo and banner screenshot
├── Makefile           # make run / make ktest
├── ROADMAP.md         # phases and readiness criteria
└── CONTRIBUTING.md
```

## Contributing

Read [CONTRIBUTING.md](CONTRIBUTING.md). Good entry points are tasks of the current roadmap phases: allocator tests, the syscall coverage table. Architecture ideas go to discussions.

## Acknowledgements

The framekernel terminology and the idea itself come from the [Asterinas](https://github.com/asterinas/asterinas) project. We read their book and learned from them. The code does not overlap: there is not a line of Asterinas in this repository, and their license is MPL-2.0 while ours is MIT.

## License

[MIT](LICENSE).
