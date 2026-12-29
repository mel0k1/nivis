#![no_std]
#![no_main]
#![allow(named_asm_labels)]
#![allow(dead_code)]

use core::arch::asm;
use core::arch::global_asm;
use core::panic::PanicInfo;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

extern crate alloc;

use alloc::vec;
use alloc::vec::Vec;

#[path = "../../nivis-core/src/netray/mod.rs"]
pub mod netray;

pub mod mm;

use crate::mm::heap::FreeListHeap;
use crate::netray::host::NetHost;
use crate::netray::stack::Mac;
use crate::netray::{NetStack, perform, ticks_from_ms};

const SYS_WRITE: u64 = 1;
const SYS_EXIT: u64 = 60;
const SYS_CLOCK_GETTIME: u64 = 228;
const NIVIS_IPC_SEND: u64 = 1024;
const NIVIS_IPC_RECV: u64 = 1025;

const CLOCK_MONOTONIC: u64 = 1;

global_asm!(
    ".globl _start",
    "_start:",
    "mov rdi, [rsp]",
    "lea rsi, [rsp + 8]",
    "call netd_boot",
    "ud2",
);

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

#[repr(C, align(16))]
struct HeapStorage([u8; 2 * 1024 * 1024]);

static mut HEAP_STORAGE: HeapStorage = HeapStorage([0; 2 * 1024 * 1024]);

enum HeapSlot {
    Uninit,
    Ready(FreeListHeap),
}

static HEAP: Spin<HeapSlot> = Spin::new(HeapSlot::Uninit);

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

fn now_ticks() -> u64 {
    let mut ts = [0u64; 2];
    let _ = syscall3(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, ts.as_mut_ptr() as u64, 0);
    ts[0] * 100 + ts[1] / 10_000_000
}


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


struct IpcHost {
    pkt_in: u64,
    pkt_out: u64,
    line: [u8; 512],
}

impl IpcHost {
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

    fn ipc_recv_frame(&self, buf: &mut [u8]) -> Option<usize> {
        let ret = syscall4(
            NIVIS_IPC_RECV,
            self.pkt_in,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
            20,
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
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), ()> {
        self.ipc_send_frame(frame)
    }

    fn recv_frame(&mut self, buf: &mut [u8]) -> Option<usize> {
        self.ipc_recv_frame(buf)
    }

    fn log(&mut self, args: core::fmt::Arguments<'_>) {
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


fn serve(stack: &mut NetStack, host: &mut IpcHost, replies: u64, raw: &[u8]) {
    let Some((tag, call)) = crate::netray::wire::decode_call(raw) else {
        return;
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

#[unsafe(no_mangle)]
extern "C" fn netd_boot(argc: u64, argv: u64) -> ! {
    init_heap();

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


    loop {
        let mut buffer = vec![0u8; 64 * 1024];
        let ret = syscall4(
            NIVIS_IPC_RECV,
            calls,
            buffer.as_mut_ptr() as u64,
            buffer.len() as u64,
            0,
        );
        if ret <= 0 {
            continue;
        }
        serve(&mut stack, &mut host, replies, &buffer[..ret as usize]);
    }
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    let msg = b"netd: panic\n";
    write_all(1, msg);
    die(126);
}
