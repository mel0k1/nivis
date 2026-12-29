use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

use alloc::vec;
use alloc::vec::Vec;

use nivis_core::frame::idt::{self, TrapFrame};
use nivis_core::frame::sync::SpinLock;
use nivis_core::frame::{
    cr3_write, disable_local_apic, enable_interrupts, halt_until_interrupt, pic, pit, syscall,
};
use nivis_core::mm::addr_of_frame;

use crate::vmem;

pub const TICK_HZ: u64 = 100;

const QUANTUM_TICKS: u32 = 1;

const MAX_TASKS: usize = 128;

pub const KERNEL_STACK_WORDS: usize = 16 * 1024 / 8;

const FRESH_RFLAGS: u64 = 0x202;

const BOOT_TASK_ID: u64 = 0;

pub type Entry = unsafe extern "C" fn(u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedError {
    NoSuchTask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Ready,
    Running,
    Sleeping { wake_at: u64 },
    Done,
}

struct Task {
    id: u64,
    name: &'static str,
    state: State,
    stack: Option<Vec<u64>>,
    saved_rsp: Option<usize>,
    quanta: u64,
    address_space: u64,
    kernel_rsp: usize,
    exit_code: i32,
    exit_sig: u8,
    parent: u64,
    waited: bool,
    fs_base: u64,
}

struct Scheduler {
    tasks: Vec<Task>,
    current: usize,
    ticks: u64,
    switches: u64,
    quantum_left: u32,
}

static SCHED: SpinLock<Scheduler> = SpinLock::new(Scheduler {
    tasks: Vec::new(),
    current: 0,
    ticks: 0,
    switches: 0,
    quantum_left: QUANTUM_TICKS,
});

static NEXT_ID: AtomicU64 = AtomicU64::new(1);
static PENDING_SLEEP: AtomicU64 = AtomicU64::new(0);
static PENDING_EXIT: AtomicBool = AtomicBool::new(false);
static KERNEL_SS: AtomicU16 = AtomicU16::new(0);
static CURRENT_SPACE: AtomicU64 = AtomicU64::new(u64::MAX);

unsafe extern "C" {
    fn nivis_resume(saved_rsp: usize) -> !;
}

core::arch::global_asm!(
    ".globl nivis_resume",
    "nivis_resume:",
    "mov rsp, rdi",
    "pop rax",
    "pop rbx",
    "pop rcx",
    "pop rdx",
    "pop rsi",
    "pop rdi",
    "pop rbp",
    "pop r8",
    "pop r9",
    "pop r10",
    "pop r11",
    "pop r12",
    "pop r13",
    "pop r14",
    "pop r15",
    "add rsp, 16",
    "iretq",
);

core::arch::global_asm!(
    ".globl nivis_task_entry",
    "nivis_task_entry:",
    "xor ebp, ebp",
    "call nivis_task_run",
    "call nivis_task_exit",
    "ud2",
);

unsafe extern "C" {
    fn nivis_task_entry();
}

#[unsafe(no_mangle)]
extern "C" fn nivis_task_run(entry: Entry, arg: u64) {
    unsafe { entry(arg) };
}

#[unsafe(no_mangle)]
extern "C" fn nivis_task_exit() -> ! {
    PENDING_EXIT.store(true, Ordering::Relaxed);
    unsafe {
        core::arch::asm!(
            "int {v}",
            v = const idt::SOFTWARE_YIELD_VECTOR,
        )
    }
    unreachable!("a Done thread must never be resumed");
}

pub fn init() {
    let ss: u16;
    unsafe {
        core::arch::asm!("mov {:x}, ss", out(reg) ss, options(nomem, nostack, preserves_flags))
    }
    KERNEL_SS.store(ss, Ordering::Relaxed);

    let rsp: u64;
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack)) };
    let kernel_space = vmem::kernel_pml4().expect("the scheduler boots after its page tables");
    CURRENT_SPACE.store(kernel_space, Ordering::Relaxed);

    let mut s = SCHED.lock_irq();
    s.tasks.reserve(MAX_TASKS);
    s.tasks.push(Task {
        id: BOOT_TASK_ID,
        name: "boot",
        state: State::Running,
        stack: None,
        saved_rsp: None,
        quanta: 0,
        address_space: kernel_space,
        kernel_rsp: rsp as usize,
        exit_code: 0,
        exit_sig: 0,
        parent: 0,
        waited: false,
        fs_base: 0,
    });
    s.current = 0;
    s.quantum_left = QUANTUM_TICKS;
    klog!(
        "sched: {} thread in the table, ss {:#x}",
        s.tasks[0].name,
        ss
    );
}

pub fn start_timer() {
    let tick_vector = idt::IRQ_VECTOR_BASE + pic::IRQ_TIMER;
    idt::set_irq(tick_vector, on_tick).expect("the timer vector must register");
    idt::set_irq(idt::SOFTWARE_YIELD_VECTOR, on_park_trap).expect("the yield vector must register");
    disable_local_apic();
    pic::remap();
    pit::start_channel0(TICK_HZ).expect("the tick rate must be programmable");
    pic::unmask(pic::IRQ_TIMER);
    enable_interrupts();

    let tasks = SCHED.lock_irq().tasks.len();
    klog!(
        "sched: tick {} Hz, quantum {} tick(s), {} task(s) in the table",
        TICK_HZ,
        QUANTUM_TICKS,
        tasks,
    );
}

impl Scheduler {
    fn tick(&mut self, frame: &TrapFrame) -> Option<usize> {
        self.ticks += 1;
        crate::vdso::publish(self.ticks);
        let now = self.ticks;
        for task in &mut self.tasks {
            if let State::Sleeping { wake_at } = task.state
                && wake_at <= now
            {
                task.state = State::Ready;
            }
        }
        self.quantum_left -= 1;
        if self.quantum_left > 0 {
            return None;
        }
        self.quantum_left = QUANTUM_TICKS;
        let next = self.pick_next()?;
        let current = &mut self.tasks[self.current];
        let frame_addr = idt::parked_frame_at(frame, current.kernel_rsp);
        if current.state != State::Done {
            current.state = State::Ready;
        }
        current.saved_rsp = Some(frame_addr);
        current.quanta += 1;
        self.switch_to(next)
    }

    fn park(&mut self, frame: &TrapFrame) -> Option<usize> {
        let next = match self.pick_next() {
            Some(next) => next,
            None => {
                if PENDING_EXIT.swap(false, Ordering::Relaxed) {
                    panic!("sched: the last thread exited with nothing left to run");
                }
                if PENDING_SLEEP.swap(0, Ordering::Relaxed) != 0 {
                    klog!("sched: sleep with no other ready thread ignored");
                }
                return None;
            }
        };
        let state = if PENDING_EXIT.swap(false, Ordering::Relaxed) {
            State::Done
        } else {
            match PENDING_SLEEP.swap(0, Ordering::Relaxed) {
                0 => State::Ready,
                span => State::Sleeping {
                    wake_at: self.ticks + span,
                },
            }
        };
        let current = &mut self.tasks[self.current];
        let frame_addr = idt::parked_frame_at(frame, current.kernel_rsp);
        current.state = state;
        current.saved_rsp = Some(frame_addr);
        current.quanta += 1;
        self.switch_to(next)
    }

    fn pick_next(&self) -> Option<usize> {
        let count = self.tasks.len();
        for step in 1..=count {
            let index = (self.current + step) % count;
            if self.tasks[index].state == State::Ready {
                return Some(index);
            }
        }
        None
    }

    fn switch_to(&mut self, next: usize) -> Option<usize> {
        let rsp = self.tasks[next]
            .saved_rsp
            .take()
            .expect("a ready thread always has a parked frame");
        let next_task = &mut self.tasks[next];
        next_task.state = State::Running;
        let space = next_task.address_space;
        if CURRENT_SPACE.load(Ordering::Relaxed) != space {
            cr3_write(addr_of_frame(space).as_u64());
            CURRENT_SPACE.store(space, Ordering::Relaxed);
        }
        syscall::set_kernel_rsp(next_task.kernel_rsp);
        let fs_base = next_task.fs_base;
        if read_fs_base() != fs_base {
            write_fs_base(fs_base);
        }
        self.current = next;
        self.switches += 1;
        Some(rsp)
    }

    fn take_dead_remains(&mut self) -> Vec<(u64, Vec<u64>, u64)> {
        let mut dead = Vec::new();
        for task in &mut self.tasks {
            if task.state == State::Done
                && let Some(stack) = task.stack.take()
            {
                dead.push((task.id, stack, task.address_space));
            }
        }
        dead
    }
}

fn on_tick(frame: &TrapFrame, _cr2: u64) {
    pic::end_of_interrupt(pic::IRQ_TIMER);
    let next = SCHED.lock_irq().tick(frame);
    if let Some(next) = next {
        unsafe { nivis_resume(next) };
    }
}

fn on_park_trap(frame: &TrapFrame, _cr2: u64) {
    let next = SCHED.lock_irq().park(frame);
    if let Some(next) = next {
        unsafe { nivis_resume(next) };
    }
}

pub fn spawn(name: &'static str, entry: Entry, arg: u64) -> Result<u64, SchedError> {
    let mut stack = vec![0u64; KERNEL_STACK_WORDS];
    let base = stack.as_ptr() as usize;
    let top = base + KERNEL_STACK_WORDS * core::mem::size_of::<u64>();
    let (words, frame_addr) = idt::initial_frame_words(
        top,
        nivis_task_entry as unsafe extern "C" fn() as usize,
        entry as usize,
        arg,
        FRESH_RFLAGS,
        idt::current_cs(),
        KERNEL_SS.load(Ordering::Relaxed),
    );
    let first_word = (frame_addr - base) / core::mem::size_of::<u64>();
    stack[first_word..first_word + words.len()].copy_from_slice(&words);

    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    {
        let mut s = SCHED.lock_irq();
        s.tasks.push(Task {
            id,
            name,
            state: State::Ready,
            stack: Some(stack),
            saved_rsp: Some(frame_addr),
            quanta: 0,
            address_space: vmem::kernel_pml4().expect("threads live on the kernel's tables"),
            kernel_rsp: top,
            exit_code: 0,
            exit_sig: 0,
            parent: 0,
            waited: false,
            fs_base: 0,
        });
    }
    klog!("sched: spawn {} (id {})", name, id);
    Ok(id)
}

pub struct UserTask {
    pub name: &'static str,
    pub address_space: u64,
    pub saved_rsp: usize,
    pub kernel_stack: Vec<u64>,
}

pub fn spawn_user_reserved(id: u64, user: UserTask, parent: u64) -> Result<u64, SchedError> {
    let kernel_rsp =
        user.kernel_stack.as_ptr() as usize + KERNEL_STACK_WORDS * core::mem::size_of::<u64>();
    {
        let mut s = SCHED.lock_irq();
        s.tasks.push(Task {
            id,
            name: user.name,
            state: State::Ready,
            stack: Some(user.kernel_stack),
            saved_rsp: Some(user.saved_rsp),
            quanta: 0,
            address_space: user.address_space,
            kernel_rsp,
            exit_code: 0,
            exit_sig: 0,
            parent,
            waited: false,
            fs_base: 0,
        });
    }
    klog!("sched: spawn {} (id {}, ring 3)", user.name, id);
    Ok(id)
}

pub fn spawn_forked_reserved(
    id: u64,
    name: &'static str,
    address_space: u64,
    saved_rsp: usize,
    kernel_stack: Vec<u64>,
    parent: u64,
    fs_base: u64,
) -> Result<u64, SchedError> {
    let kernel_rsp =
        kernel_stack.as_ptr() as usize + KERNEL_STACK_WORDS * core::mem::size_of::<u64>();
    {
        let mut s = SCHED.lock_irq();
        s.tasks.push(Task {
            id,
            name,
            state: State::Ready,
            stack: Some(kernel_stack),
            saved_rsp: Some(saved_rsp),
            quanta: 0,
            address_space,
            kernel_rsp,
            exit_code: 0,
            exit_sig: 0,
            parent,
            waited: false,
            fs_base,
        });
    }
    klog!("sched: fork child {} (parent {})", id, parent);
    Ok(id)
}

pub fn reserve_task_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

pub fn exit_from_syscall(frame_addr: usize, code: i32) -> ! {
    finish_exit(frame_addr, code, 0)
}

pub fn exit_from_signal(frame_addr: usize, sig: u8) -> ! {
    finish_exit(frame_addr, 0, sig)
}

fn finish_exit(frame_addr: usize, code: i32, sig: u8) -> ! {
    let next = {
        let mut s = SCHED.lock_irq();
        let next = s.pick_next();
        let current_index = s.current;
        let current = &mut s.tasks[current_index];
        current.state = State::Done;
        current.exit_code = code;
        current.exit_sig = sig;
        current.saved_rsp = Some(frame_addr);
        current.quanta += 1;
        next.map(|next| s.switch_to(next))
    };
    if let Some(rsp) = next {
        unsafe { nivis_resume(rsp.expect("a chosen thread always has a parked frame")) }
    }
    enable_interrupts();
    loop {
        halt_until_interrupt();
    }
}

pub fn exit_from_fault(frame: &TrapFrame, sig: u8) -> ! {
    let frame_addr = {
        let s = SCHED.lock_irq();
        let current = &s.tasks[s.current];
        idt::parked_frame_at(frame, current.kernel_rsp)
    };
    finish_exit(frame_addr, 0, sig)
}

pub fn join(id: u64) -> Result<i32, SchedError> {
    loop {
        {
            let mut s = SCHED.lock_irq();
            let Some(task) = s.tasks.iter_mut().find(|task| task.id == id) else {
                return Err(SchedError::NoSuchTask);
            };
            if task.state == State::Done {
                let code = task.exit_code;
                let dead = s.take_dead_remains();
                drop(s);
                release_dead(dead);
                return Ok(code);
            }
        }
        core::hint::spin_loop();
    }
}

pub fn wait4(pid: i64) -> Result<(u64, i32, u8), SchedError> {
    loop {
        let mut reaped = None;
        let mut alive = false;
        {
            let mut s = SCHED.lock_irq();
            let me = s.tasks[s.current].id;
            for task in s.tasks.iter_mut() {
                if task.parent != me || (pid >= 0 && task.id != pid as u64) {
                    continue;
                }
                if task.state == State::Done && !task.waited {
                    reaped = Some((task.id, task.exit_code, task.exit_sig));
                    task.waited = true;
                    break;
                }
                if task.state != State::Done {
                    alive = true;
                }
            }
        }
        if let Some((id, code, sig)) = reaped {
            release_dead({
                let mut s = SCHED.lock_irq();
                s.take_dead_remains()
            });
            return Ok((id, code, sig));
        }
        if !alive {
            return Err(SchedError::NoSuchTask);
        }
        sleep_ticks(1);
    }
}

pub fn yield_now() {
    unsafe {
        core::arch::asm!(
            "int {v}",
            v = const idt::SOFTWARE_YIELD_VECTOR,
        )
    }
    sweep();
}

pub fn sleep_ticks(ticks: u64) {
    if ticks == 0 {
        yield_now();
        return;
    }
    PENDING_SLEEP.store(ticks, Ordering::Relaxed);
    unsafe {
        core::arch::asm!(
            "int {v}",
            v = const idt::SOFTWARE_YIELD_VECTOR,
        )
    }
    sweep();
}

fn sweep() {
    let dead = {
        let mut s = SCHED.lock_irq();
        s.take_dead_remains()
    };
    release_dead(dead);
}

fn release_dead(dead: Vec<(u64, Vec<u64>, u64)>) {
    let kernel_space = vmem::kernel_pml4().unwrap_or(0);
    for (id, stack, space) in dead {
        drop(stack);
        crate::proc::release(id);
        if space != kernel_space {
            crate::user::release_space(space);
        }
    }
}

pub fn ticks() -> u64 {
    SCHED.lock_irq().ticks
}

pub fn current_id() -> u64 {
    let s = SCHED.lock_irq();
    s.tasks[s.current].id
}

pub fn current_parent() -> u64 {
    let s = SCHED.lock_irq();
    s.tasks[s.current].parent
}

pub fn current_name() -> &'static str {
    let s = SCHED.lock_irq();
    s.tasks[s.current].name
}

pub fn terminate(id: u64, sig: u8) -> bool {
    let mut s = SCHED.lock_irq();
    if s.tasks[s.current].id == id {
        return false;
    }
    let Some(task) = s.tasks.iter_mut().find(|task| task.id == id) else {
        return false;
    };
    task.state = State::Done;
    task.exit_sig = sig;
    true
}

pub struct TaskInfo {
    pub state: &'static str,
    pub parent: u64,
}

pub fn describe(id: u64) -> Option<TaskInfo> {
    let s = SCHED.lock_irq();
    s.tasks
        .iter()
        .find(|task| task.id == id)
        .map(|task| TaskInfo {
            state: match task.state {
                State::Done => "Z (zombie)",
                State::Sleeping { .. } => "S (sleeping)",
                State::Ready | State::Running => "R (running)",
            },
            parent: task.parent,
        })
}

const MSR_FS_BASE: u32 = 0xc000_0100;

fn read_fs_base() -> u64 {
    nivis_core::frame::read_msr(MSR_FS_BASE)
}

fn write_fs_base(value: u64) {
    nivis_core::frame::write_msr(MSR_FS_BASE, value);
}

pub fn set_current_fs_base(value: u64) {
    write_fs_base(value);
    let mut s = SCHED.lock_irq();
    let current = s.current;
    s.tasks[current].fs_base = value;
}

pub fn current_fs_base() -> u64 {
    let s = SCHED.lock_irq();
    s.tasks[s.current].fs_base
}

pub fn exec_replace(space: u64, saved_rsp: usize) -> u64 {
    let old = {
        let mut s = SCHED.lock_irq();
        let current = s.current;
        let task = &mut s.tasks[current];
        let old = task.address_space;
        task.address_space = space;
        task.saved_rsp = Some(saved_rsp);
        old
    };
    cr3_write(addr_of_frame(space).as_u64());
    CURRENT_SPACE.store(space, Ordering::Relaxed);
    old
}

pub unsafe fn resume_now(saved_rsp: usize) -> ! {
    unsafe { nivis_resume(saved_rsp) }
}

pub fn current_space() -> u64 {
    CURRENT_SPACE.load(Ordering::Relaxed)
}

pub fn run_idle() -> ! {
    enable_interrupts();
    loop {
        sweep();
        halt_until_interrupt();
    }
}
