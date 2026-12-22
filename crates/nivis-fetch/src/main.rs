//! The fetch applet: the face of the system, the fastfetch-style panel
//! the shell raises on demand - where the boot banner used to be.
//!
//! Left column: the project's bee, the braille mascot the owner drew,
//! printed verbatim. Right column: the info panel - who, OS, kernel,
//! uptime, memory, processes - then the `/proc/bootinfo` lines the
//! kernel renders live (firmware, bootloader, framebuffer, one
//! `storage:` line per probed block device), so the panel grows a new
//! driver without growing itself.
//!
//! Everything is raw syscalls: `uname`, `sysinfo`, `open`/`read` on
//! the procfs file, `write` to the console. No heap, no libc - fixed
//! stack buffers and a hand-rolled number printer, the same discipline
//! the kernel's other ring-3 fixtures keep. Exit code 0; a missing
//! procfs file costs the panel its lines, not the exit.

#![no_std]
#![no_main]
#![allow(named_asm_labels)]

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

// Linux x86-64 syscall numbers (nivis-abi::syscall::number, kernel side).
const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_OPEN: u64 = 2;
const SYS_CLOSE: u64 = 3;
const SYS_UNAME: u64 = 63;
const SYS_SYSINFO: u64 = 99;
const SYS_EXIT: u64 = 60;

// ANSI: the bee wears honey yellow, the labels cyan, the title bold.
const ART_COLOR: &str = "\x1b[1;33m";
const LABEL_COLOR: &str = "\x1b[1;36m";
const RESET: &str = "\x1b[0m";

/// The mascot, verbatim from the owner's drawing (пчеламаскот.txt).
/// Braille: one glyph per cell, so the panel can measure its width in
/// characters, not bytes.
const ART: &str = concat!(
    "⠀⠀⠀⠀⠀⠀⢀⠀⢀⡀⠀⠀⠀⠀⢀⠀⠀⠀⠀\n",
    "⠀⠀⢠⠀⠀⠀⡈⢻⠟⡀⠀⠀⢰⡀⣸⣤⣤⠄⠀\n",
    "⠠⣄⣸⣄⡇⠀⠙⢻⡞⠁⠀⠀⢠⡿⠷⠦⠄⠀⠀\n",
    "⠀⠀⠼⠿⢷⣤⡆⢾⣧⠆⢱⣴⣏⠀⠀⢀⠀⠀⠀\n",
    "⠀⠀⡄⠀⠈⠉⠳⣄⡇⢠⠞⠁⢀⡄⢀⣾⣰⠇⠀\n",
    "⢧⣄⣙⣦⣼⣦⡤⢼⣿⣿⡒⠚⠛⠿⠛⢯⡙⠲⠄\n",
    "⠞⠉⠹⠋⠀⣏⣠⠞⢷⠈⠻⣶⡤⠀⠀⠀⠉⠀⠀\n",
    "⠀⠀⠀⠶⢤⣼⠻⠀⣸⡀⠀⠛⠙⣷⣖⣲⠆⠀⠀\n",
    "⠀⠀⠶⢶⡟⠇⠀⠘⢹⡛⠀⠀⠀⠃⢹⠄⠀⠀⠀\n",
    "⠀⠀⠀⠚⠀⠀⠀⢀⡼⣷⢤⡀⠀⠀⠀⠀⠀⠀⠀\n",
    "⠀⠀⠀⠀⠀⠀⠀⠉⣰⠛⠦⠀⠀⠀⠀⠀⠀⠀⠀\n",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀\n",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀\n",
    "⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀\n",
    "⠀⠤⠴⠤⠤⠠⠴⠠⠤⠄⠀⠂⠶⠢⠴⠦⠦⠴⠀",
);

global_asm!(
    ".globl _start",
    "_start:",
    "call nivis_fetch_main",
    "ud2",
);

/// A three-argument syscall: the Linux x86-64 register convention, the
/// kernel replying in rax; rcx and r11 come back clobbered.
fn syscall3(number: u64, arg1: u64, arg2: u64, arg3: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") arg1,
            in("rsi") arg2,
            in("rdx") arg3,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

/// Writes one slice to the console fd.
fn say(bytes: &[u8]) {
    let _ = syscall3(SYS_WRITE, 1, bytes.as_ptr() as u64, bytes.len() as u64);
}

/// The &str shape of the same write - the color wraps and the art
/// lines are str constants.
fn say_str(text: &str) {
    say(text.as_bytes());
}

/// One composed info line: a fixed buffer and a cursor, no heap.
#[derive(Clone, Copy)]
struct Line {
    buf: [u8; 112],
    len: usize,
}

impl Line {
    const fn new() -> Self {
        Self {
            buf: [0; 112],
            len: 0,
        }
    }

    fn push_str(&mut self, text: &str) {
        let take = text.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + take].copy_from_slice(&text.as_bytes()[..take]);
        self.len += take;
    }

    fn push_u64(&mut self, mut value: u64) {
        let mut digits = [0u8; 20];
        let mut at = digits.len();
        if value == 0 {
            digits[at - 1] = b'0';
            at -= 1;
        }
        while value > 0 {
            at -= 1;
            digits[at] = b'0' + (value % 10) as u8;
            value /= 10;
        }
        self.push_str(core::str::from_utf8(&digits[at..]).unwrap_or("?"));
    }

    fn text(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

/// Reads `/proc/bootinfo` into the stage buffer; the byte count the
/// kernel moved, `0` when the file is absent.
fn read_bootinfo(out: &mut [u8]) -> usize {
    let path = b"/proc/bootinfo\0";
    let fd = syscall3(SYS_OPEN, path.as_ptr() as u64, 0, 0);
    if fd < 0 {
        return 0;
    }
    let mut got = 0;
    while got < out.len() {
        let moved = syscall3(
            SYS_READ,
            fd as u64,
            out[got..].as_mut_ptr() as u64,
            (out.len() - got) as u64,
        );
        if moved <= 0 {
            break;
        }
        got += moved as usize;
    }
    let _ = syscall3(SYS_CLOSE, fd as u64, 0, 0);
    got
}

/// The first NUL-terminated field of the utsname block at `slot`*65.
fn uts_field(uts: &[u8; 6 * 65], slot: usize) -> &str {
    let field = &uts[slot * 65..(slot + 1) * 65];
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    core::str::from_utf8(&field[..end]).unwrap_or("")
}

/// The Rust half: gather, compose, print, exit 0.
#[unsafe(no_mangle)]
extern "C" fn nivis_fetch_main() -> ! {
    // uname: identity and kernel strings; sysinfo: uptime and memory.
    let mut uts = [0u8; 6 * 65];
    let _ = syscall3(SYS_UNAME, uts.as_mut_ptr() as u64, 0, 0);
    let nodename = uts_field(&uts, 1);
    let release = uts_field(&uts, 2);
    let machine = uts_field(&uts, 4);

    let mut sysinfo = [0u8; 104];
    let _ = syscall3(SYS_SYSINFO, sysinfo.as_mut_ptr() as u64, 0, 0);
    let uptime = i64::from_le_bytes(sysinfo[0..8].try_into().expect("sized")) as u64;
    let totalram = u64::from_le_bytes(sysinfo[32..40].try_into().expect("sized"));
    let freeram = u64::from_le_bytes(sysinfo[40..48].try_into().expect("sized"));
    let procs = u16::from_le_bytes(sysinfo[80..82].try_into().expect("sized"));

    // The info panel, one composed line at a time.
    let mut info: [Line; 14] = [Line::new(); 14];
    let mut used = 0usize;

    info[used].push_str(LABEL_COLOR);
    info[used].push_str("root@");
    info[used].push_str(nodename);
    info[used].push_str(RESET);
    used += 1;

    info[used].push_str("───────────");
    used += 1;

    info[used].push_str(LABEL_COLOR);
    info[used].push_str("OS: ");
    info[used].push_str(RESET);
    info[used].push_str("Nivis ");
    info[used].push_str(release);
    info[used].push_str(" (");
    info[used].push_str(machine);
    info[used].push_str(")");
    used += 1;

    info[used].push_str(LABEL_COLOR);
    info[used].push_str("Kernel: ");
    info[used].push_str(RESET);
    info[used].push_str("nivis ");
    info[used].push_str(release);
    used += 1;

    info[used].push_str(LABEL_COLOR);
    info[used].push_str("Uptime: ");
    info[used].push_str(RESET);
    if uptime < 60 {
        info[used].push_u64(uptime);
        info[used].push_str(" secs");
    } else {
        info[used].push_u64(uptime / 60);
        info[used].push_str(" mins");
    }
    used += 1;

    info[used].push_str(LABEL_COLOR);
    info[used].push_str("Memory: ");
    info[used].push_str(RESET);
    let mib = 1024 * 1024;
    info[used].push_u64((totalram.saturating_sub(freeram)) / mib);
    info[used].push_str(" MiB / ");
    info[used].push_u64(totalram / mib);
    info[used].push_str(" MiB");
    used += 1;

    info[used].push_str(LABEL_COLOR);
    info[used].push_str("Processes: ");
    info[used].push_str(RESET);
    info[used].push_u64(procs as u64);
    used += 1;

    // The kernel-rendered lines, verbatim: firmware, bootloader,
    // framebuffer, storage - the drivers speak for themselves.
    let mut bootinfo = [0u8; 2048];
    let got = read_bootinfo(&mut bootinfo);
    let text = core::str::from_utf8(&bootinfo[..got]).unwrap_or("");
    if got == 0 {
        info[used].push_str("bootinfo: (unavailable)");
        used += 1;
    }
    for line in text.lines() {
        if used >= info.len() {
            break;
        }
        let (label, value) = match line.split_once(": ") {
            Some((label, value)) => (label, value),
            None => (line, ""),
        };
        info[used].push_str(LABEL_COLOR);
        info[used].push_str(label);
        info[used].push_str(": ");
        info[used].push_str(RESET);
        info[used].push_str(value);
        used += 1;
    }

    // The layout: art line, padded to the art's widest row, gutter,
    // info line. The bee has 15 rows, the panel fewer - the tail rows
    // print art-only, the art column carries them.
    let mut art_width = 0usize;
    for line in ART.lines() {
        art_width = art_width.max(line.chars().count());
    }
    let art_rows = ART.lines().count();
    let rows = art_rows.max(used);
    for row in 0..rows {
        say_str(ART_COLOR);
        if let Some(line) = ART.lines().nth(row) {
            say(line.as_bytes());
            let pad = art_width - line.chars().count();
            for _ in 0..pad {
                say(b" ");
            }
        } else {
            for _ in 0..art_width {
                say(b" ");
            }
        }
        say_str(RESET);
        say(b"  ");
        if let Some(line) = info.get(row).filter(|_| row < used) {
            say(line.text().as_bytes());
        }
        say(b"\n");
    }

    syscall3(SYS_EXIT, 0, 0, 0);
    unreachable!("exit never returns");
}

/// The user-side panic path: one last line down the console, then a
/// distinctive exit code the ktest check would catch.
#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    let msg = b"nivis-fetch: panic\n";
    let _ = syscall3(SYS_WRITE, 1, msg.as_ptr() as u64, msg.len() as u64);
    syscall3(SYS_EXIT, 126, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}
