use super::sync::SpinLock;
use super::{FrameError, FrameResult};

pub const EXCEPTION_COUNT: u8 = 32;

pub const IRQ_VECTOR_BASE: u8 = 32;

pub const IRQ_VECTOR_COUNT: u8 = 16;

pub const SOFTWARE_YIELD_VECTOR: u8 = 64;

#[cfg(target_arch = "x86_64")]
pub fn current_cs() -> u16 {
    let cs: u16;
    unsafe {
        core::arch::asm!(
            "mov {:x}, cs",
            out(reg) cs,
            options(nomem, nostack, preserves_flags)
        )
    }
    cs
}

#[cfg(not(target_arch = "x86_64"))]
pub fn current_cs() -> u16 {
    0x08
}

pub const fn pushes_error_code(vector: u8) -> bool {
    matches!(vector, 8 | 10..=14 | 17 | 21 | 29 | 30)
}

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
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

pub type Handler = fn(&TrapFrame, u64);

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
    words[4] = entry_arg;
    words[5] = entry as u64;
    words[17] = trampoline as u64;
    words[18] = cs as u64;
    words[19] = rflags;
    words[20] = aligned_top as u64;
    words[21] = ss as u64;
    (words, frame_addr)
}

pub fn parked_frame_at(frame: &TrapFrame, kernel_stack_top: usize) -> usize {
    let addr = core::ptr::from_ref(frame) as usize;
    if frame.cs & 3 != 3 {
        return addr;
    }
    let dst = kernel_stack_top - core::mem::size_of::<TrapFrame>();
    unsafe {
        core::ptr::write(dst as *mut TrapFrame, *frame);
    }
    dst
}

#[repr(C, align(8))]
#[derive(Debug, Clone, Copy)]
struct Gate {
    offset_low: u16,
    selector: u16,
    ist_and_reserved: u8,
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

    #[cfg(test)]
    fn target(self) -> usize {
        (self.offset_high as usize) << 32
            | (self.offset_mid as usize) << 16
            | self.offset_low as usize
    }
}

#[repr(C, packed)]
struct Descriptor {
    limit: u16,
    base: u64,
}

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

macro_rules! plain_stub {
    ($name:ident, $vector:literal) => {
        ::core::arch::global_asm!(
            ::core::concat!(
                ::core::stringify!($name), ":\n",
                "push qword ptr 0\n",
                "push qword ptr {vector}\n",
                "push r15\npush r14\npush r13\npush r12\npush r11\npush r10\npush r9\npush r8\n",
                "push rbp\npush rdi\npush rsi\npush rdx\npush rcx\npush rbx\npush rax\n",
                "mov rdi, rsp\n",
                "mov rsi, cr2\n",
                "and rsp, -16\n",
                "sub rsp, 8\n",
                "push rdi\n",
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

macro_rules! err_stub {
    ($name:ident, $vector:literal) => {
        ::core::arch::global_asm!(
            ::core::concat!(
                ::core::stringify!($name), ":\n",
                "push qword ptr {vector}\n",
                "push r15\npush r14\npush r13\npush r12\npush r11\npush r10\npush r9\npush r8\n",
                "push rbp\npush rdi\npush rsi\npush rdx\npush rcx\npush rbx\npush rax\n",
                "mov rdi, rsp\n",
                "mov rsi, cr2\n",
                "and rsp, -16\n",
                "sub rsp, 8\n",
                "push rdi\n",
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

pub unsafe fn load() {
    let state = STATE.lock();
    let base = core::ptr::addr_of!(state.gates);
    assert!((base as usize) % 8 == 0, "idt base must be 8-byte aligned");
    let descriptor = Descriptor {
        limit: (256 * core::mem::size_of::<Gate>() - 1) as u16,
        base: base as u64,
    };
    unsafe {
        core::arch::asm!("lidt [{}]", in(reg) &descriptor, options(nostack));
    }
}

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
        assert!(stub_symbol(48).is_none());
        assert!(stub_symbol(63).is_none());
        assert!(stub_symbol(65).is_none());
    }

    #[test]
    fn error_code_classification_matches_the_sdm() {
        assert!(pushes_error_code(14));
        assert!(pushes_error_code(13));
        assert!(pushes_error_code(8));
        assert!(pushes_error_code(29));
        assert!(pushes_error_code(30));
        assert!(!pushes_error_code(0));
        assert!(!pushes_error_code(16));
        assert!(!pushes_error_code(32));
    }

    #[test]
    fn trap_frame_matches_the_stub_stack_layout() {
        assert_eq!(core::mem::size_of::<TrapFrame>(), 22 * 8);
    }

    #[test]
    fn trap_frame_fields_match_the_push_order() {
        let words = [
            1u64, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
            100, 200,
            300, 0x310, 400, 500, 600,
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
        assert_eq!(frame.rax, 0);
        assert_eq!(frame.rbx, 0);
        assert_eq!(frame.vector, 0);
        assert_eq!(frame.error_code, 0);
        let (_, top_aligned) = initial_frame_words(0x9000, 0x1000, 0x2000, 0, 0x202, 0x08, 0);
        assert_eq!(top_aligned, 0x9000 - 176);
    }
}
