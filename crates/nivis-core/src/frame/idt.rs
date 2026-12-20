//! The interrupt descriptor table: the frame primitive for exceptions.
//!
//! Phase 2 needs exactly one thing from the CPU: when something goes
//! wrong, the machine must stop with an explanation instead of resetting
//! silently. All 32 x86-64 exceptions get registered; hardware interrupt
//! vectors stay unregistered until the APIC timer of phase 3 arrives.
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

/// Kernel code segment in the boot GDT: Limine enters with CS = 0x08 and
/// the gates run at the same privilege level.
const KERNEL_CODE: u16 = 0x08;

/// Vectors whose CPU frame carries an error code (SDM vol. 3, table 6-8):
/// double fault, invalid TSS, segment not present, stack fault, general
/// protection, page fault, alignment check, control protection,
/// virtualization exception, security exception.
pub const fn pushes_error_code(vector: u8) -> bool {
    matches!(vector, 8 | 10..=14 | 17 | 21 | 29 | 30)
}

/// Register state a stub leaves on the stack, CPU frame included.
///
/// The field order is the stack order: 15 saved registers, the vector
/// the stub pushed, the error code, then the five words the CPU pushed.
/// One wrong field and every fault diagnosis lies - the size test below
/// pins the layout.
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
macro_rules! plain_stub {
    ($name:ident, $vector:literal) => {
        ::core::arch::global_asm!(
            ::core::concat!(
                ::core::stringify!($name), ":\n",
                "push rax\npush rbx\npush rcx\npush rdx\npush rsi\npush rdi\npush rbp\n",
                "push r8\npush r9\npush r10\npush r11\npush r12\npush r13\npush r14\npush r15\n",
                "push qword ptr {vector}\n",
                "push qword ptr 0\n",
                "mov rdi, rsp\n",
                "mov rsi, cr2\n",
                "call {dispatch}\n",
                "add rsp, 16\n",
                "pop r15\npop r14\npop r13\npop r12\npop r11\npop r10\npop r9\npop r8\n",
                "pop rbp\npop rdi\npop rsi\npop rdx\npop rcx\npop rbx\npop rax\n",
                "iretq\n",
            ),
            vector = const $vector,
            dispatch = sym dispatch,
        );
    };
}

/// Same, for vectors the CPU pushes an error code for: the code is
/// already on the stack, and the stub drops it before `iretq`.
macro_rules! err_stub {
    ($name:ident, $vector:literal) => {
        ::core::arch::global_asm!(
            ::core::concat!(
                ::core::stringify!($name), ":\n",
                "push rax\npush rbx\npush rcx\npush rdx\npush rsi\npush rdi\npush rbp\n",
                "push r8\npush r9\npush r10\npush r11\npush r12\npush r13\npush r14\npush r15\n",
                "push qword ptr {vector}\n",
                "mov rdi, rsp\n",
                "mov rsi, cr2\n",
                "call {dispatch}\n",
                "add rsp, 8\n",
                "pop r15\npop r14\npop r13\npop r12\npop r11\npop r10\npop r9\npop r8\n",
                "pop rbp\npop rdi\npop rsi\npop rdx\npop rcx\npop rbx\npop rax\n",
                "add rsp, 8\n",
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
    state.gates[vector as usize] = Gate::interrupt(target, KERNEL_CODE);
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
        assert!(stub_symbol(EXCEPTION_COUNT).is_none());
        assert!(stub_symbol(u8::MAX).is_none());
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
}
