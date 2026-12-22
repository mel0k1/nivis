//! netd: the net ray outside the frame.
//!
//! Roadmap phase 7, the third piece. This process runs the very same
//! stack the kernel runs in the in-frame position: the `netray`
//! module, the slab ray and the heap engine are compiled from the
//! same source files the kernel compiles - the `#[path]` includes
//! below point at `nivis-core/src` - over a host whose every move is
//! a syscall. Frames cross the frame boundary through the packet
//! channels, ticks come from the clock call, the journal goes to
//! stdout. Nothing else about the stack changes. Position is a build
//! flag; this file is what the flag puts in ring 3.
//!
//! The frame hands us four channels with rights in argv: calls in,
//! replies out, and the packet pair. Ownership is enforced kernel
//! side - a process that is not us gets EACCES. The loop is one
//! shape: take a call, `perform` it, answer with the same tag.
//! Blocking waits park in the frame (the packet recv pumps the card
//! while we sleep), so the tick keeps rotating everyone throughout.
//!
//! The heap is this process's own: two mebibytes of bss cut into
//! blocks by the kernel heap's engine. One unsafe at boot turns the
//! static storage into a slice; after that the whole ray is safe
//! Rust. The lock over it is a local spin - the frame's own lock
//! pulls in CPU-register code a user process must not carry.

#![no_std]
#![no_main]
#![allow(named_asm_labels)]
// The naked entry calls into this file by name; the linter cannot
// see through `global_asm!`.
#![allow(dead_code)]

use core::arch::asm;
use core::arch::global_asm;
use core::panic::PanicInfo;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

// The shared net ray: the same files the kernel builds, included by
// path. `crate::mm` mirrors the nivis-core module tree the stack's
// internals reference - the file module keeps the `#[path]` climbs
// real directories.
#[path = "../../nivis-core/src/netray/mod.rs"]
pub mod netray;

pub mod mm;

use crate::mm::heap::FreeListHeap;
use crate::netray::host::NetHost;
use crate::netray::stack::Mac;
use crate::netray::{NetStack, perform, ticks_from_ms};

// Linux x86-64 syscall numbers, the values nivis-abi pins kernel-side.
const SYS_WRITE: u64 = 1;
const SYS_EXIT: u64 = 60;
const SYS_CLOCK_GETTIME: u64 = 228;
/// Private nivis calls, past the Linux table.
const NIVIS_IPC_SEND: u64 = 1024;
const NIVIS_IPC_RECV: u64 = 1025;

const CLOCK_MONOTONIC: u64 = 1;

// The naked entry: read the initial stack before anything can move
// rsp, then hand the facts to Rust. `rsp` opens on argc; the argv
// pointers follow. The heap goes up first - the rest of the process
// allocates.
global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, [rsp]",
    "lea rsi, [rsp + 8]",
    "call netd_boot",
    "ud2",
);

/// A tiny spinlock for this process's allocator: one atomic flag, a
/// guard that releases on drop. Single-task, but `GlobalAlloc` wants
/// `Sync`, and the lock is one compare-exchange on the cold path.
pub struct Spin<T> {
    flag: AtomicBool,
    value: UnsafeCell<T>,
}

impl<T> Spin<T> {
    pub const fn new(value: T) -> Self {
        Self {
            flag: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    fn lock(&self) -> SpinGuard<'_, T> {
        while self.flag.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        SpinGuard { spin: self }
    }
}

/// The lock held: derefs to the value, releases on drop.
pub struct SpinGuard<'a, T> {
    spin: &'a Spin<T>,
}

impl<T> core::ops::Deref for SpinGuard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        unsafe { &*self.spin.value.get() }
    }
}

impl<T> core::ops::DerefMut for SpinGuard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        unsafe { &mut *self.spin.value.get() }
    }
}

impl<T> Drop for SpinGuard<'_, T> {
    fn drop(&mut self) {
        self.spin.flag.store(false, Ordering::Release);
    }
}

unsafe impl<T: Send> Sync for Spin<T> {}

/// Two mebibytes of process-owned heap, zero-filled by the loader's
/// bss mapping. The free-list engine cuts it into blocks once, at
/// boot, before anything allocates. The newtype carries the
/// alignment - `repr` does not ride on statics.
#[repr(C, align(16))]
struct HeapStorage([u8; 2 * 1024 * 1024]);

static mut HEAP_STORAGE: HeapStorage = HeapStorage([0; 2 * 1024 * 1024]);

enum HeapSlot {
    Uninit,
    Ready(FreeListHeap),
}

/// The process allocator: the kernel heap's engine over our own bss.
static HEAP: Spin<HeapSlot> = Spin::new(HeapSlot::Uninit);

/// The one unsafe in the process: turning our own static bss into a
/// slice for the free-list constructor - our memory, boot-time,
/// range fixed by the type.
fn init_heap() {
    let storage: &'static mut [u8] =
        unsafe { &mut *core::ptr::addr_of_mut!(HEAP_STORAGE) }.0.as_mut_slice();
    let Ok(heap) = FreeListHeap::new(storage) else {
        die(125);
    };
    *HEAP.lock() = HeapSlot::Ready(heap);
}

struct Alloc;

unsafe impl core::alloc::GlobalAlloc for Alloc {
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        let mut heap = HEAP.lock();
        match &mut *heap {
            HeapSlot::Uninit => core::ptr::null_mut(),
            HeapSlot::Ready(heap) => heap.alloc(layout).unwrap_or(core::ptr::null_mut()),
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: core::alloc::Layout) {
        let mut heap = HEAP.lock();
        if let HeapSlot::Ready(heap) = &mut *heap {
            let _ = heap.free(ptr);
        }
    }
}

#[global_allocator]
static ALLOC: Alloc = Alloc;

// ---- syscalls ----

fn syscall4(number: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    let ret: i64;
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    ret
}

fn syscall3(number: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    syscall4(number, a1, a2, a3, 0)
}

fn write_all(fd: u64, bytes: &[u8]) {
    let _ = syscall3(SYS_WRITE, fd, bytes.as_ptr() as u64, bytes.len() as u64);
}

fn die(code: i64) -> ! {
    let _ = syscall3(SYS_EXIT, code as u64, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

/// The monotonic clock as ticks, the unit the stack's deadlines
/// speak: the clock call returns seconds and nanoseconds, the tick
/// rate divides them.
fn now_ticks() -> u64 {
    let mut ts = [0u64; 2];
    let _ = syscall3(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, ts.as_mut_ptr() as u64, 0);
    ts[0] * 100 + ts[1] / 10_000_000
}

// ---- argv ----

/// Reads a NUL-terminated decimal number out of user memory; the
/// loader's argv strings end at the byte after the digits.
fn parse_number(mut ptr: u64) -> Option<u64> {
    let mut value: u64 = 0;
    loop {
        let byte: u8;
        unsafe {
            asm!(
                "mov {byte}, [{ptr}]",
                byte = out(reg_byte) byte,
                ptr = in(reg) ptr,
                options(nostack)
            );
        }
        match byte {
            b'0'..=b'9' => {
                value = value.checked_mul(10)?.checked_add((byte - b'0') as u64)?;
                ptr += 1;
            }
            0 => return Some(value),
            _ => return None,
        }
    }
}

/// Reads a NUL-terminated string of up to `cap` bytes.
fn parse_string(mut ptr: u64, cap: usize) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    loop {
        let byte: u8;
        unsafe {
            asm!(
                "mov {byte}, [{ptr}]",
                byte = out(reg_byte) byte,
                ptr = in(reg) ptr,
                options(nostack)
            );
        }
        if byte == 0 {
            return Some(bytes);
        }
        if bytes.len() >= cap {
            return None;
        }
        bytes.push(byte);
        ptr += 1;
    }
}

/// Parses `52:54:00:12:34:56`, the shape the spawner spells.
fn parse_mac(raw: &[u8]) -> Option<Mac> {
    if raw.len() != 17 {
        return None;
    }
    let mut out = [0u8; 6];
    for group in 0..6 {
        let at = group * 3;
        let hi = (raw[at] as char).to_digit(16)?;
        let lo = (raw[at + 1] as char).to_digit(16)?;
        out[group] = (hi * 16 + lo) as u8;
        if group < 5 && raw[at + 2] != b':' {
            return None;
        }
    }
    Some(Mac(out))
}

// ---- the host: every move a syscall ----

struct IpcHost {
    pkt_in: u64,
    pkt_out: u64,
    /// Scratch for the journal line: the writer below is alloc-free.
    line: [u8; 512],
}

impl IpcHost {
    /// Sends one frame through the packet channel; the frame drops
    /// straight onto the card - no double buffering on the wire path.
    fn ipc_send_frame(&self, frame: &[u8]) -> Result<(), ()> {
        let ret = syscall3(
            NIVIS_IPC_SEND,
            self.pkt_out,
            frame.as_ptr() as u64,
            frame.len() as u64,
        );
        if ret == 0 {
            Ok(())
        } else {
            Err(())
        }
    }

    /// Pops one frame, bounded: a quiet wire answers within the
    /// timeout so the poll loops keep checking their deadlines. The
    /// frame's kernel-side handler pumps the card while we park.
    fn ipc_recv_frame(&self, buf: &mut [u8]) -> Option<usize> {
        let ret = syscall4(
            NIVIS_IPC_RECV,
            self.pkt_in,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            20, // ms
        );
        if ret > 0 {
            Some(ret as usize)
        } else {
            None
        }
    }
}

impl NetHost for IpcHost {
    fn ticks(&self) -> u64 {
        now_ticks()
    }

    fn yield_now(&mut self) {
        // The waits below park in the frame - a yield here would only
        // spin.
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ()> {
        self.ipc_send_frame(frame)
    }

    fn recv_frame(&mut self, buf: &mut [u8]) -> Option<usize> {
        self.ipc_recv_frame(buf)
    }

    fn log(&mut self, args: core::fmt::Arguments<'_>) {
        // One line into the scratch buffer, then one write: the
        // journal lands on the same serial line the kernel speaks.
        struct Line<'a>(&'a mut [u8], usize);
        impl core::fmt::Write for Line<'_> {
            fn write_str(&mut self, piece: &str) -> core::fmt::Result {
                let rest = &mut self.0[self.1..];
                let bytes = piece.as_bytes();
                let take = bytes.len().min(rest.len());
                rest[..take].copy_from_slice(&bytes[..take]);
                self.1 += take;
                Ok(())
            }
        }
        let used;
        {
            let mut line = Line(&mut self.line, 0);
            let _ = core::fmt::write(&mut line, format_args!("netd: {args}\n"));
            used = line.1;
        }
        write_all(1, &self.line[..used]);
    }
}

// ---- the serving loop ----

/// Takes one call message off the calls channel (the frame enqueues
/// it on the caller's behalf), runs it through the one dispatcher,
/// answers with the same tag.
fn serve(stack: &mut NetStack, host: &mut IpcHost, replies: u64, raw: &[u8]) {
    let Some((tag, call)) = crate::netray::wire::decode_call(raw) else {
        return; // a malformed message dies quietly; the waiter times out
    };
    let reply = perform(stack, host, call);
    let mut out = Vec::new();
    crate::netray::wire::encode_reply(&reply, tag, &mut out);
    let _ = syscall3(
        NIVIS_IPC_SEND,
        replies,
        out.as_ptr() as u64,
        out.len() as u64,
    );
}

/// The Rust half of the entry: heap up, argv in, serve.
/// `argc` counts; `argv` points at the array of pointers.
#[unsafe(no_mangle)]
extern "C" fn netd_boot(argc: u64, argv: u64) -> ! {
    init_heap();

    // argv: [0] "netd", [1] calls, [2] replies, [3] pkt_in, [4]
    // pkt_out, [5] the card's MAC. A missing argument means the frame
    // started us wrong - nothing to serve, exit loud.
    let arg_at = |index: u64| -> u64 {
        let ptr_slot = argv + index * 8;
        let mut ptr: u64 = 0;
        unsafe {
            asm!(
                "mov {ptr}, [{slot}]",
                ptr = out(reg) ptr,
                slot = in(reg) ptr_slot,
                options(nostack)
            );
        }
        ptr
    };
    if argc < 6 {
        let msg = b"netd: argv too short, refusing to serve\n";
        write_all(1, msg);
        die(126);
    }
    let Some(calls) = parse_number(arg_at(1)) else { die(126) };
    let Some(replies) = parse_number(arg_at(2)) else { die(126) };
    let Some(pkt_in) = parse_number(arg_at(3)) else { die(126) };
    let Some(pkt_out) = parse_number(arg_at(4)) else { die(126) };
    let Some(raw_mac) = parse_string(arg_at(5), 32) else { die(126) };
    let Some(mac) = parse_mac(&raw_mac) else {
        let msg = b"netd: MAC unreadable, refusing to serve\n";
        write_all(1, msg);
        die(126);
    };

    let mut host = IpcHost {
        pkt_in,
        pkt_out,
        line: [0; 512],
    };
    let mut stack = NetStack::new(Some(mac));
    host.log(format_args!(
        "serving the net ray from ring 3, channels {calls}/{replies}/{pkt_in}/{pkt_out}"
    ));

    // No lease hunt at boot: the exchange runs when the first Dhcp
    // call arrives. slirp answers one DORA per client and quiets down
    // after - a boot-time hunt would eat the answer the caller's own
    // exchange needs.

    loop {
        // One call at a time. The buffer is ours: the frame copies
        // the message into it and returns the length - a hostile
        // pointer is the frame's problem, ours is just to serve.
        let mut buffer = vec![0u8; 64 * 1024];
        let ret = syscall4(
            NIVIS_IPC_RECV,
            calls,
            buffer.as_mut_ptr() as u64,
            buffer.len() as u64,
            0, // forever: the next call is the only thing worth waiting for
        );
        if ret <= 0 {
            continue;
        }
        serve(&mut stack, &mut host, replies, &buffer[..ret as usize]);
    }
}

/// The netd-side panic path: one last line, then exit 126 - the
/// kernel journal shows which position died.
#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    let msg = b"netd: panic\n";
    write_all(1, msg);
    die(126);
}
