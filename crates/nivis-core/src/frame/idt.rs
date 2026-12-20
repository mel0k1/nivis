//! The interrupt descriptor table: the frame primitive for exceptions
//! and hardware interrupts.
//!
//! Phase 2 needs exactly one thing from the CPU: when something goes
//! wrong, the machine must stop with an explanation instead of resetting
//! silently. All 32 x86-64 exceptions get registered. Phase 3 adds the
//! interrupt half: the remapped PIC delivers its 16 lines at vectors
//! 32..48, and the scheduler raises a software interrupt to park the
//! running thread. Both arrive through the same stubs and the same
//! [`TrapFrame`] the exceptions use.
//!
//! The assembly stubs below save the general purpose registers, push the
//! vector number and an error code (the CPU's own where it has one, zero
//! elsewhere), then call the Rust dispatcher with a [`TrapFrame`]. No
//! `x86-interrupt` ABI: the stubs are plain `asm`, so the frame carries
//! no unstable features and the frame layout is exactly what the stubs
//! push.

use super::sync::SpinLock;
use super::{FrameError, FrameResult};

/// The x86-64 exception vectors a handler can be registered for.
pub const EXCEPTION_COUNT: u8 = 32;

/// First vector of the remapped PIC: IRQ0 (the timer) lands here.
pub const IRQ_VECTOR_BASE: u8 = 32;

/// The 16 lines the remapped 8259 pair delivers, vectors 32..48.
pub const IRQ_VECTOR_COUNT: u8 = 16;

/// Software interrupt the scheduler raises to park the running thread:
/// the CPU builds the same frame a hardware IRQ would, and the handler
/// switches to the next ready task. A dedicated vector, so yields never
/// masquerade as timer ticks.
pub const SOFTWARE_YIELD_VECTOR: u8 = 64;

/// The code segment the CPU is executing in right now: the selector the
/// boot protocol loaded, whatever number it chose. The interrupt gates
/// must run at that segment, and hardcoding it has bitten once already -
/// Limine 12 runs the kernel at CS 0x28, older setups at 0x08. Reading
/// the register beats owning a GDT layout we do not.
#[cfg(target_arch = "x86_64")]
pub fn current_cs() -> u16 {
    let cs: u16;
    // A `mov` from a segment register touches no Rust-visible memory.
    unsafe {
        core::arch::asm!(
            "mov {:x}, cs",
            out(reg) cs,
            options(nomem, nostack, preserves_flags)
        )
    }
    cs
}

/// Non-x86 builds only reach this through host tests; there is no GDT.
#[cfg(not(target_arch = "x86_64"))]
pub fn current_cs() -> u16 {
    0x08
}

/// Vectors whose CPU frame carries an error code (SDM vol. 3, table 6-8):
/// double fault, invalid TSS, segment not present, stack fault, general
/// protection, page fault, alignment check, control protection,
/// virtualization exception, security exception.
pub const fn pushes_error_code(vector: u8) -> bool {
    matches!(vector, 8 | 10..=14 | 17 | 21 | 29 | 30)
}

/// Register state a stub leaves on the stack, CPU frame included.
///
/// The fields list memory in ascending address order, which is also the
/// order the stub pushes: the CPU frame (rip..ss) went down first, the
/// stub adds vector, error code and the saved registers on top, so the
/// last push lands `rax` at the lowest address, right where `rsp` points
/// when the dispatcher runs. One wrong field and every fault diagnosis
/// lies - the layout test below pins the order against a synthetic
/// pushed frame.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct TrapFrame {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    /// Vector number, pushed by the stub itself.
    pub vector: u64,
    /// Error code: the CPU's where it pushes one, zero elsewhere.
    pub error_code: u64,
    /// Instruction pointer of the faulting instruction.
    pub rip: u64,
    /// Code segment selector.
    pub cs: u64,
    /// Flags register.
    pub rflags: u64,
    /// Stack pointer before the exception.
    pub rsp: u64,
    /// Stack segment selector.
    pub ss: u64,
}

/// A handler a registered vector runs. `cr2` carries the faulting
/// address for page faults and is meaningless elsewhere.
pub type Handler = fn(&TrapFrame, u64);

/// Builds the synthetic frame a new task starts its life from.
///
/// The words land on the task's fresh kernel stack, laid out exactly as
/// a stub leaves a frame, so the resume path treats a never-run task
/// like any preempted one. `trampoline` is where `iretq` jumps to; the
/// SysV convention puts the call arguments in `rdi`/`rsi`, so the
/// trampoline receives the entry function and its argument through the
/// restored registers. `stack_top` is the first byte past the task's
/// stack buffer; the frame sits at its very end on a 16-byte boundary so
/// the trampoline starts on an aligned stack.
///
/// Returns the 22 words in struct order plus the address to park the
/// task at (the frame's lowest byte, where `rsp` points).
pub fn initial_frame_words(
    stack_top: usize,
    trampoline: usize,
    entry: usize,
    entry_arg: u64,
    rflags: u64,
    cs: u16,
    ss: u16,
) -> ([u64; 22], usize) {
    let aligned_top = stack_top & !0xf;
    let frame_addr = aligned_top - core::mem::size_of::<TrapFrame>();
    let mut words = [0u64; 22];
    words[4] = entry_arg; // rsi
    words[5] = entry as u64; // rdi
    words[17] = trampoline as u64; // rip
    words[18] = cs as u64;
    words[19] = rflags;
    words[20] = aligned_top as u64; // rsp
    words[21] = ss as u64;
    (words, frame_addr)
}

/// Returns the address to park an interrupt frame at.
///
/// A frame that caught a thread in ring 3 sits on the TSS interrupt
/// stack - one landing zone shared by every ring-3 entry - and must move
/// onto the thread's own kernel stack before it can be parked: the next
/// interrupt from user mode would otherwise overwrite a sleeping
/// thread's context. Kernel frames stay where their stub pushed them.
///
/// `kernel_stack_top` is the interrupted thread's kernel stack top; the
/// frame is written just below it, where the syscall entry stub builds
/// its frames too - the two never coexist, because a parked thread is
/// not running and a running thread's last frame was already popped.
pub fn parked_frame_at(frame: &TrapFrame, kernel_stack_top: usize) -> usize {
    let addr = core::ptr::from_ref(frame) as usize;
    if frame.cs & 3 != 3 {
        return addr;
    }
    let dst = kernel_stack_top - core::mem::size_of::<TrapFrame>();
    // TEMP debug via raw write log through serial is unavailable in the
    // frame; the caller logs the relocation itself.
    unsafe {
        core::ptr::write(dst as *mut TrapFrame, *frame);
    }
    dst
}

/// One 16-byte interrupt gate (SDM vol. 3, figure 6-7).
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy)]
struct Gate {
    offset_low: u16,
    selector: u16,
    /// IST slot (0: run on the interrupted stack) in the low bits.
    ist_and_reserved: u8,
    /// Type and attributes: 0x8e is present | 64-bit interrupt gate.
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl Gate {
    const ABSENT: Gate = Gate {
        offset_low: 0,
        selector: 0,
        ist_and_reserved: 0,
        type_attr: 0,
        offset_mid: 0,
        offset_high: 0,
        reserved: 0,
    };

    /// An interrupt gate into kernel code at `target`.
    fn interrupt(target: usize, selector: u16) -> Self {
        Self {
            offset_low: target as u16,
            selector,
            ist_and_reserved: 0,
            type_attr: 0x8e,
            offset_mid: (target >> 16) as u16,
            offset_high: (target >> 32) as u32,
            reserved: 0,
        }
    }

    /// The handler address the gate encodes.
    #[cfg(test)]
    fn target(self) -> usize {
        (self.offset_high as usize) << 32
            | (self.offset_mid as usize) << 16
            | self.offset_low as usize
    }
}

/// LIDT operand: 16-bit limit, 64-bit base, packed with no padding.
#[repr(C, packed)]
struct Descriptor {
    limit: u16,
    base: u64,
}

/// Gates and handlers, set up before `load` and read by the dispatcher.
struct State {
    gates: [Gate; 256],
    handlers: [Option<Handler>; 256],
}

impl State {
    const fn new() -> Self {
        Self {
            gates: [Gate::ABSENT; 256],
            handlers: [None; 256],
        }
    }
}

static STATE: SpinLock<State> = SpinLock::new(State::new());

/// Emits one stub without a CPU error code: the stub pushes a zero in
/// its place, so every vector sees the same [`TrapFrame`] shape.
///
/// The frame builds bottom-up in struct order: error code first, then
/// the vector, then the registers descending - the last push lands rax
/// at the lowest address. An interrupt may fire at any instruction, so
/// the stack pointer is realigned before the call: the dispatcher is a
/// Rust function and may spill with aligned SSE moves.
macro_rules! plain_stub {
    ($name:ident, $vector:literal) => {
        ::core::arch::global_asm!(
            ::core::concat!(
                ::core::stringify!($name), ":\n",
                "push qword ptr 0\n",
                "push qword ptr {vector}\n",
                "mov dx, 0x3f8\nmov al, 0x50\nout dx, al\n", // P = iret frame saved
                "push r15\npush r14\npush r13\npush r12\npush r11\npush r10\npush r9\npush r8\n",
                "push rbp\npush rdi\npush rsi\npush rdx\npush rcx\npush rbx\npush rax\n",
                "mov dx, 0x3f8\nmov al, 0x52\nout dx, al\n", // R = before reg pushes
                "push r15\npush r14\npush r13\npush r12\npush r11\npush r10\npush r9\npush r8\n",
                "push rbp\npush rdi\npush rsi\npush rdx\npush rcx\npush rbx\npush rax\n",
                "mov dx, 0x3f8\nmov al, 0x47\nout dx, al\n", // G = gprs saved
                "mov rdi, rsp\n",
                "mov rsi, cr2\n",
                "and rsp, -16\n",
                "sub rsp, 8\n",
                "push rdi\n",
                "mov dx, 0x3f8\nmov al, 0x44\nout dx, al\n", // D = before dispatch
                "call {dispatch}\n",
                "pop rsp\n",
                "pop rax\npop rbx\npop rcx\npop rdx\npop rsi\npop rdi\npop rbp\n",
                "pop r8\npop r9\npop r10\npop r11\npop r12\npop r13\npop r14\npop r15\n",
                "add rsp, 16\n",
                "iretq\n",
            ),
            vector = const $vector,
            dispatch = sym dispatch,
        );
    };
}

/// Same, for vectors the CPU pushes an error code for: the code is
/// already on the stack under rip, and the stub drops both it and the
/// vector it pushed itself before `iretq`.
macro_rules! err_stub {
    ($name:ident, $vector:literal) => {
        ::core::arch::global_asm!(
            ::core::concat!(
                ::core::stringify!($name), ":\n",
                "push qword ptr {vector}\n",
                "push r15\npush r14\npush r13\npush r12\npush r11\npush r10\npush r9\npush r8\n",
                "push rbp\npush rdi\npush rsi\npush rdx\npush rcx\npush rbx\npush rax\n",
                "mov dx, 0x3f8\nmov al, 0x52\nout dx, al\n", // R = before reg pushes
                "push r15\npush r14\npush r13\npush r12\npush r11\npush r10\npush r9\npush r8\n",
                "push rbp\npush rdi\npush rsi\npush rdx\npush rcx\npush rbx\npush rax\n",
                "mov dx, 0x3f8\nmov al, 0x47\nout dx, al\n", // G = gprs saved
                "mov rdi, rsp\n",
                "mov rsi, cr2\n",
                "and rsp, -16\n",
                "sub rsp, 8\n",
                "push rdi\n",
                "mov dx, 0x3f8\nmov al, 0x44\nout dx, al\n", // D = before dispatch
                "call {dispatch}\n",
                "pop rsp\n",
                "pop rax\npop rbx\npop rcx\npop rdx\npop rsi\npop rdi\npop rbp\n",
                "pop r8\npop r9\npop r10\npop r11\npop r12\npop r13\npop r14\npop r15\n",
                "add rsp, 16\n",
                "iretq\n",
            ),
            vector = const $vector,
            dispatch = sym dispatch,
        );
    };
}

/// The stub address table: one arm per emitted stub, so registering a
/// vector without its stub is a compile error away, not a linker one.
macro_rules! stub_symbols {
    ($($vector:literal => $name:ident),* $(,)?) => {
        unsafe extern "C" {
            $(
                fn $name();
            )*
        }

        fn stub_symbol(vector: u8) -> Option<usize> {
            match vector {
                $(
                    $vector => Some($name as unsafe extern "C" fn() as usize),
                )*
                _ => None,
            }
        }
    };
}

plain_stub!(nivis_stub_0, 0);
plain_stub!(nivis_stub_1, 1);
plain_stub!(nivis_stub_2, 2);
plain_stub!(nivis_stub_3, 3);
plain_stub!(nivis_stub_4, 4);
plain_stub!(nivis_stub_5, 5);
plain_stub!(nivis_stub_6, 6);
plain_stub!(nivis_stub_7, 7);
err_stub!(nivis_stub_8, 8);
plain_stub!(nivis_stub_9, 9);
err_stub!(nivis_stub_10, 10);
err_stub!(nivis_stub_11, 11);
err_stub!(nivis_stub_12, 12);
err_stub!(nivis_stub_13, 13);
err_stub!(nivis_stub_14, 14);
plain_stub!(nivis_stub_15, 15);
plain_stub!(nivis_stub_16, 16);
err_stub!(nivis_stub_17, 17);
plain_stub!(nivis_stub_18, 18);
plain_stub!(nivis_stub_19, 19);
plain_stub!(nivis_stub_20, 20);
err_stub!(nivis_stub_21, 21);
plain_stub!(nivis_stub_22, 22);
plain_stub!(nivis_stub_23, 23);
plain_stub!(nivis_stub_24, 24);
plain_stub!(nivis_stub_25, 25);
plain_stub!(nivis_stub_26, 26);
plain_stub!(nivis_stub_27, 27);
plain_stub!(nivis_stub_28, 28);
err_stub!(nivis_stub_29, 29);
err_stub!(nivis_stub_30, 30);
plain_stub!(nivis_stub_31, 31);

// The remapped PIC delivers its sixteen lines here, IRQ0 at 32.
plain_stub!(nivis_stub_32, 32);
plain_stub!(nivis_stub_33, 33);
plain_stub!(nivis_stub_34, 34);
plain_stub!(nivis_stub_35, 35);
plain_stub!(nivis_stub_36, 36);
plain_stub!(nivis_stub_37, 37);
plain_stub!(nivis_stub_38, 38);
plain_stub!(nivis_stub_39, 39);
plain_stub!(nivis_stub_40, 40);
plain_stub!(nivis_stub_41, 41);
plain_stub!(nivis_stub_42, 42);
plain_stub!(nivis_stub_43, 43);
plain_stub!(nivis_stub_44, 44);
plain_stub!(nivis_stub_45, 45);
plain_stub!(nivis_stub_46, 46);
plain_stub!(nivis_stub_47, 47);

// The scheduler's software trap: same shape as an IRQ frame.
plain_stub!(nivis_stub_64, 64);

stub_symbols!(
    0 => nivis_stub_0,
    1 => nivis_stub_1,
    2 => nivis_stub_2,
    3 => nivis_stub_3,
    4 => nivis_stub_4,
    5 => nivis_stub_5,
    6 => nivis_stub_6,
    7 => nivis_stub_7,
    8 => nivis_stub_8,
    9 => nivis_stub_9,
    10 => nivis_stub_10,
    11 => nivis_stub_11,
    12 => nivis_stub_12,
    13 => nivis_stub_13,
    14 => nivis_stub_14,
    15 => nivis_stub_15,
    16 => nivis_stub_16,
    17 => nivis_stub_17,
    18 => nivis_stub_18,
    19 => nivis_stub_19,
    20 => nivis_stub_20,
    21 => nivis_stub_21,
    22 => nivis_stub_22,
    23 => nivis_stub_23,
    24 => nivis_stub_24,
    25 => nivis_stub_25,
    26 => nivis_stub_26,
    27 => nivis_stub_27,
    28 => nivis_stub_28,
    29 => nivis_stub_29,
    30 => nivis_stub_30,
    31 => nivis_stub_31,
    32 => nivis_stub_32,
    33 => nivis_stub_33,
    34 => nivis_stub_34,
    35 => nivis_stub_35,
    36 => nivis_stub_36,
    37 => nivis_stub_37,
    38 => nivis_stub_38,
    39 => nivis_stub_39,
    40 => nivis_stub_40,
    41 => nivis_stub_41,
    42 => nivis_stub_42,
    43 => nivis_stub_43,
    44 => nivis_stub_44,
    45 => nivis_stub_45,
    46 => nivis_stub_46,
    47 => nivis_stub_47,
    64 => nivis_stub_64,
);

/// Registers `handler` for an exception vector and arms its gate.
///
/// Fails for anything outside the exception range. Every vector 0..32
/// has a stub, so a registered gate always has code behind it; the CPU
/// reads the table from memory on every exception, so handlers may be
/// added after `load` too.
pub fn set_exception(vector: u8, handler: Handler) -> FrameResult<()> {
    if vector >= EXCEPTION_COUNT {
        return Err(FrameError::InvalidArgument);
    }
    let Some(target) = stub_symbol(vector) else {
        return Err(FrameError::InvalidArgument);
    };
    let mut state = STATE.lock();
    state.gates[vector as usize] = Gate::interrupt(target, current_cs());
    state.handlers[vector as usize] = Some(handler);
    Ok(())
}

/// Registers `handler` for an interrupt vector and arms its gate.
///
/// Accepts the remapped PIC range (vectors 32..48) and the scheduler's
/// software trap at [`SOFTWARE_YIELD_VECTOR`]. Every accepted vector has
/// a stub, so a registered gate always has code behind it; the CPU reads
/// the table from memory on every interrupt, so handlers may be added
/// after `load` too.
pub fn set_irq(vector: u8, handler: Handler) -> FrameResult<()> {
    let pic_range = IRQ_VECTOR_BASE..IRQ_VECTOR_BASE + IRQ_VECTOR_COUNT;
    if !pic_range.contains(&vector) && vector != SOFTWARE_YIELD_VECTOR {
        return Err(FrameError::InvalidArgument);
    }
    let Some(target) = stub_symbol(vector) else {
        return Err(FrameError::InvalidArgument);
    };
    let mut state = STATE.lock();
    state.gates[vector as usize] = Gate::interrupt(target, current_cs());
    state.handlers[vector as usize] = Some(handler);
    Ok(())
}

/// Points the CPU at the table.
///
/// # Safety
///
/// The table lives in a `static` and stays pinned for the whole run; the
/// kernel loads it once from `_start`, where the boot stack is active and
/// every registered handler has a stack to run on.
pub unsafe fn load() {
    let state = STATE.lock();
    let base = core::ptr::addr_of!(state.gates);
    assert!((base as usize) % 8 == 0, "idt base must be 8-byte aligned");
    let descriptor = Descriptor {
        limit: (256 * core::mem::size_of::<Gate>() - 1) as u16,
        base: base as u64,
    };
    unsafe {
        // No `nomem`: the gate writes must be visible to the instruction.
        core::arch::asm!("lidt [{}]", in(reg) &descriptor, options(nostack));
    }
}

/// Rust side of the stubs: runs the handler registered for the vector.
///
/// The stubs call with the SysV convention they were written for: frame
/// in `rdi`, CR2 in `rsi`. No handler means a bug in the frame or a
/// stray exception - both deserve a loud stop, not a silent reset.
extern "C" fn dispatch(frame: &TrapFrame, cr2: u64) {
    let vector = frame.vector as usize;
    let handler = if vector < 256 {
        STATE.lock().handlers[vector]
    } else {
        None
    };
    match handler {
        Some(handler) => handler(frame, cr2),
        None => panic!(
            "nivis: exception {} at rip {:#x}, code {:#x} has no handler",
            frame.vector, frame.rip, frame.error_code
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_exception_vector_has_a_stub() {
        for vector in 0..EXCEPTION_COUNT {
            assert!(stub_symbol(vector).is_some(), "vector {vector} has no stub");
        }
        // Vectors past the exceptions are covered by the interrupt test
        // below; nothing at all resolves at the very top of the space.
        assert!(stub_symbol(u8::MAX).is_none());
    }

    #[test]
    fn every_pic_line_and_the_yield_trap_have_stubs() {
        let pic_range = IRQ_VECTOR_BASE..IRQ_VECTOR_BASE + IRQ_VECTOR_COUNT;
        for vector in pic_range {
            assert!(
                stub_symbol(vector).is_some(),
                "IRQ vector {vector} has no stub"
            );
        }
        assert!(stub_symbol(SOFTWARE_YIELD_VECTOR).is_some());
        // Vectors outside the two accepted ranges must not resolve.
        assert!(stub_symbol(48).is_none());
        assert!(stub_symbol(63).is_none());
        assert!(stub_symbol(65).is_none());
    }

    #[test]
    fn error_code_classification_matches_the_sdm() {
        assert!(pushes_error_code(14)); // page fault
        assert!(pushes_error_code(13)); // general protection
        assert!(pushes_error_code(8)); // double fault
        assert!(pushes_error_code(29)); // virtualization exception
        assert!(pushes_error_code(30)); // security exception
        assert!(!pushes_error_code(0)); // divide by zero
        assert!(!pushes_error_code(16)); // x87 floating point
        assert!(!pushes_error_code(32)); // not an exception vector
    }

    #[test]
    fn trap_frame_matches_the_stub_stack_layout() {
        // 15 saved registers, the vector, the error code, then the five
        // CPU-pushed words: rip, cs, rflags, rsp, ss.
        assert_eq!(core::mem::size_of::<TrapFrame>(), 22 * 8);
    }

    #[test]
    fn trap_frame_fields_match_the_push_order() {
        // A synthetic frame exactly as a stub leaves it: the CPU frame
        // went down first (rip..ss at the top), then vector, error code
        // and registers - rax lands at the lowest address, where the
        // struct's first field reads it.
        let words = [
            1u64, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, // rax..r15
            100, 200, // vector, error code
            300, 0x310, 400, 500, 600, // rip, cs, rflags, rsp, ss
        ];
        assert_eq!(words.len(), core::mem::size_of::<TrapFrame>() / 8);
        let frame = unsafe { &*(words.as_ptr() as *const TrapFrame) };
        assert_eq!(frame.rax, 1);
        assert_eq!(frame.rbx, 2);
        assert_eq!(frame.rcx, 3);
        assert_eq!(frame.rdx, 4);
        assert_eq!(frame.rsi, 5);
        assert_eq!(frame.rdi, 6);
        assert_eq!(frame.rbp, 7);
        assert_eq!(frame.r8, 8);
        assert_eq!(frame.r9, 9);
        assert_eq!(frame.r10, 10);
        assert_eq!(frame.r11, 11);
        assert_eq!(frame.r12, 12);
        assert_eq!(frame.r13, 13);
        assert_eq!(frame.r14, 14);
        assert_eq!(frame.r15, 15);
        assert_eq!(frame.vector, 100);
        assert_eq!(frame.error_code, 200);
        assert_eq!(frame.rip, 300);
        assert_eq!(frame.cs, 0x310);
        assert_eq!(frame.rflags, 400);
        assert_eq!(frame.rsp, 500);
        assert_eq!(frame.ss, 600);
    }

    #[test]
    fn gate_encodes_the_handler_address() {
        let gate = Gate::interrupt(0x1234_5678_9abc, 0x08);
        assert_eq!(gate.offset_low, 0x9abc);
        assert_eq!(gate.offset_mid, 0x5678);
        assert_eq!(gate.offset_high, 0x1234);
        assert_eq!(gate.selector, 0x08);
        assert_eq!(gate.type_attr, 0x8e);
        assert_eq!(gate.target(), 0x1234_5678_9abc);
        assert_eq!(Gate::ABSENT.type_attr, 0);
    }

    #[test]
    fn initial_frame_places_entry_and_keeps_the_stack_aligned() {
        // A stack top that is not 16-aligned: the frame slides down to
        // the nearest boundary, the restored rsp lands 16-aligned, and
        // the entry convention reaches the trampoline through rdi/rsi.
        let (words, frame_addr) = initial_frame_words(0x8008, 0x1000, 0x2000, 42, 0x202, 0x08, 0);
        assert_eq!(frame_addr, 0x8000 - 176);
        let frame = unsafe { &*(words.as_ptr() as *const TrapFrame) };
        assert_eq!(frame.rdi, 0x2000);
        assert_eq!(frame.rsi, 42);
        assert_eq!(frame.rip, 0x1000);
        assert_eq!(frame.cs, 0x08);
        assert_eq!(frame.rflags, 0x202);
        assert_eq!(frame.rsp, 0x8000);
        assert_eq!(frame.ss, 0);
        // Everything else stays zeroed: a fresh task starts clean.
        assert_eq!(frame.rax, 0);
        assert_eq!(frame.rbx, 0);
        assert_eq!(frame.vector, 0);
        assert_eq!(frame.error_code, 0);
        // An aligned top needs no slide: the frame ends exactly there.
        let (_, top_aligned) = initial_frame_words(0x9000, 0x1000, 0x2000, 0, 0x202, 0x08, 0);
        assert_eq!(top_aligned, 0x9000 - 176);
    }
}
