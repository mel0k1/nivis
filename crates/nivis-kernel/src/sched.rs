//! Kernel threads and the preemptive round-robin scheduler.
//!
//! Roadmap phase 3, on top of the phase-2 layers: every thread owns a
//! kernel stack carved out of the heap and one parked [`TrapFrame`]. The
//! frame is the whole context - the timer stub parks a preempted thread
//! on its own stack, the software trap parks a yielding one, and a fresh
//! thread starts life with a synthetic frame built by
//! [`idt::initial_frame_words`]. One resume routine unwinds any of them:
//! `mov rsp, saved_rsp`, pop the registers, `iretq`.
//!
//! The timer tick (PIT behind the remapped PIC) expires the quantum and
//! rotates the ready queue; a task that never yields still loses the CPU
//! every tick. Sleepers park with a wake deadline and the tick revives
//! them. Exiting threads hand their stack to a sweep that runs in task
//! context - the interrupt handlers themselves never touch the heap, so
//! a preempted heap holder cannot deadlock the tick.
//!
//! Locking rules, from the single-core preemption model:
//!
//! - scheduler state rides `lock_irq`: the tick handler and the yield
//!   trap run with interrupts off and take it alone;
//! - nothing in a trap path allocates or takes a plain lock - the heap
//!   and the frame allocator are preemptible and progress on their own;
//! - the boot thread joins the same queue as everyone else, with no
//!   stack of its own - it runs on the boot stack the protocol handed
//!   over and simply never frees it.

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};

use alloc::vec;
use alloc::vec::Vec;

use nivis_core::frame::idt::{self, TrapFrame};
use nivis_core::frame::sync::SpinLock;
use nivis_core::frame::{disable_local_apic, enable_interrupts, halt_until_interrupt, pic, pit};

/// Timer rate: a hundred quanta a second, a 10 ms slice. Fast enough to
/// interleave the ktest threads, slow enough to stay cheap under TCG.
const TICK_HZ: u64 = 100;

/// Quanta a thread keeps the CPU before the tick rotates it out.
const QUANTUM_TICKS: u32 = 1;

/// Upper bound on threads in the table; the table reserves this once at
/// boot and never grows again. Plenty for the kernel's whole life so far.
const MAX_TASKS: usize = 64;

/// Kernel stack per thread: 16 KiB covers every ktest depth with room.
const STACK_WORDS: usize = 16 * 1024 / 8;

/// Flags a fresh task starts with: interrupts on, bit 1 always reads 1.
const FRESH_RFLAGS: u64 = 0x202;

/// The boot thread: index and id zero, born running on the boot stack.
const BOOT_TASK_ID: u64 = 0;

/// What a thread does for a living: a plain function and its argument.
/// The C ABI keeps the trampoline's jump FFI-honest.
pub type Entry = unsafe extern "C" fn(u64);

/// Everything that can go wrong in a scheduler call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedError {
    /// The id names no task the scheduler ever knew.
    NoSuchTask,
}

/// Lifecycle of one thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// In the rotation, waiting for its next quantum.
    Ready,
    /// On the CPU right now.
    Running,
    /// Parked until the tick counter passes `wake_at`.
    Sleeping { wake_at: u64 },
    /// Entry function returned; the stack waits for the sweep.
    Done,
}

/// One thread of the kernel: identity, lifecycle and parked context.
struct Task {
    id: u64,
    /// A static label for the boot journal; thread names are compile-time
    /// constants, so no heap lives in the TCB itself.
    name: &'static str,
    state: State,
    /// The thread's kernel stack, word-aligned. `None` for the boot
    /// thread, which runs on the stack the boot protocol handed over.
    stack: Option<Vec<u64>>,
    /// Where the parked frame sits on that stack, once the thread has
    /// been stopped at least once - or, for a fresh spawn, the synthetic
    /// frame it starts from.
    saved_rsp: Option<usize>,
    /// Quanta consumed, for the boot journal.
    quanta: u64,
}

/// The whole scheduler: the task table and the tick bookkeeping.
struct Scheduler {
    tasks: Vec<Task>,
    /// Index of the thread that owns the CPU.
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
/// The sleep request `sleep_ticks` hands to the park trap, in ticks.
static PENDING_SLEEP: AtomicU64 = AtomicU64::new(0);
/// Set by `nivis_task_exit`: the park trap ends the thread instead of
/// just parking it.
static PENDING_EXIT: AtomicBool = AtomicBool::new(false);
/// Data segment the boot protocol entered with, captured at init.
static KERNEL_SS: AtomicU16 = AtomicU16::new(0);

// Parks one thread and resumes the next, in assembly terms.
//
// `saved_rsp` must point at a [`TrapFrame`] a stub parked - or that
// [`idt::initial_frame_words`] synthesized - on a stack that is mapped
// and owned by a Ready thread. The call never returns on this stack.
unsafe extern "C" {
    /// The one resume path: pop the parked frame, `iretq` into it.
    fn nivis_resume(saved_rsp: usize) -> !;
}

core::arch::global_asm!(
    ".globl nivis_resume",
    "nivis_resume:",
    // The frame is the context: everything the thread was lives in it.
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

// Where a fresh thread lands: clean frame pointer, then the entry.
core::arch::global_asm!(
    ".globl nivis_task_entry",
    "nivis_task_entry:",
    "xor ebp, ebp",
    "call nivis_task_run",
    // The entry function returned: the thread is done with its life.
    "call nivis_task_exit",
    "ud2",
);

unsafe extern "C" {
    fn nivis_task_entry();
}

/// Runs the thread's entry function. A separate symbol so the
/// trampoline's `call` enters with the standard ABI alignment.
#[unsafe(no_mangle)]
extern "C" fn nivis_task_run(entry: Entry, arg: u64) {
    // The entry is a plain kernel function the spawner trusted; the
    // unsafe is the FFI jump itself, not what it points at.
    unsafe { entry(arg) };
}

/// Ends the calling thread: flags the exit and parks forever.
///
/// The flag travels to the park trap; a tick landing in between picks up
/// the same intent and marks the thread Done just the same, so no
/// interrupt masking is needed around the store.
#[unsafe(no_mangle)]
extern "C" fn nivis_task_exit() -> ! {
    PENDING_EXIT.store(true, Ordering::Relaxed);
    // The trap parks this thread as Done and resumes someone else; a
    // Done thread never comes back, so the int never returns.
    unsafe {
        core::arch::asm!(
            "int {v}",
            v = const idt::SOFTWARE_YIELD_VECTOR,
        )
    }
    unreachable!("a Done thread must never be resumed");
}

/// The boot thread joins the table, on the boot stack it already runs on.
///
/// Called before the timer starts: no preemption exists yet, so the
/// journal line below cannot be interrupted mid-sentence.
pub fn init() {
    let ss: u16;
    // The iretq of a same-privilege return does not validate ss, but the
    // honest value costs one read and keeps the frame truthful.
    unsafe {
        core::arch::asm!("mov {:x}, ss", out(reg) ss, options(nomem, nostack, preserves_flags))
    }
    KERNEL_SS.store(ss, Ordering::Relaxed);

    let mut s = SCHED.lock_irq();
    // The task table is a fixed-size resident of the heap: reserved once
    // at boot, it never reallocates, so the ktest heap baseline taken
    // afterwards stays valid for the whole run.
    s.tasks.reserve(MAX_TASKS);
    s.tasks.push(Task {
        id: BOOT_TASK_ID,
        name: "boot",
        state: State::Running,
        stack: None,
        saved_rsp: None,
        quanta: 0,
    });
    s.current = 0;
    s.quantum_left = QUANTUM_TICKS;
    klog!(
        "sched: {} thread in the table, ss {:#x}",
        s.tasks[0].name,
        ss
    );
}

/// Arms the tick: handlers first, then the PIC remap, then the PIT, then
/// the unmask - a line never fires without its handler in place.
pub fn start_timer() {
    let tick_vector = idt::IRQ_VECTOR_BASE + pic::IRQ_TIMER;
    idt::set_irq(tick_vector, on_tick).expect("the timer vector must register");
    idt::set_irq(idt::SOFTWARE_YIELD_VECTOR, on_park_trap).expect("the yield vector must register");
    // The APIC would swallow the 8259's INTR behind its masked LINT0.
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
    /// Tick bookkeeping, under the scheduler lock: wake due sleepers,
    /// then rotate when the quantum has expired. Returns the frame to
    /// resume, if the running thread loses the CPU.
    fn tick(&mut self, frame_addr: usize) -> Option<usize> {
        self.ticks += 1;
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
        // Nobody else ready: the interrupted thread keeps the CPU.
        let next = self.pick_next()?;
        let current = &mut self.tasks[self.current];
        current.state = State::Ready;
        current.saved_rsp = Some(frame_addr);
        current.quanta += 1;
        self.switch_to(next)
    }

    /// Parks the running thread behind `frame_addr` and resumes the next.
    ///
    /// The park trap serves yield, sleep and exit alike; which one
    /// applies comes from the pending flags the caller set before
    /// raising the trap. Consuming them here keeps the decision atomic
    /// with the park: a tick that lands between flag and trap picks up
    /// the same intent and parks correctly on its own.
    fn park(&mut self, frame_addr: usize) -> Option<usize> {
        let next = match self.pick_next() {
            Some(next) => next,
            None => {
                if PENDING_EXIT.swap(false, Ordering::Relaxed) {
                    panic!("sched: the last thread exited with nothing left to run");
                }
                // A lone sleeper cannot park: no thread would remain to
                // run, and the sleep would deadlock the machine. Stay on
                // the CPU; the flag is consumed so it cannot poison a
                // later park.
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
        current.state = state;
        current.saved_rsp = Some(frame_addr);
        current.quanta += 1;
        self.switch_to(next)
    }

    /// Round-robin over the ready set, starting after the running thread.
    ///
    /// The running thread itself never appears: it is either still on
    /// the CPU (so picking it would be a no-op) or already parked in
    /// another state by the caller.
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

    /// Arms `next` and returns the stack pointer to resume it at.
    fn switch_to(&mut self, next: usize) -> Option<usize> {
        // A ready thread always carries a parked frame: spawn synthesized
        // one, and every park leaves one behind. Losing it is a bug.
        let rsp = self.tasks[next]
            .saved_rsp
            .take()
            .expect("a ready thread always has a parked frame");
        self.tasks[next].state = State::Running;
        self.current = next;
        self.switches += 1;
        Some(rsp)
    }

    /// Collects the stacks of finished threads for the caller to drop.
    ///
    /// The TCB stays in the table - ids must resolve for `join` - but
    /// the 16 KiB of stack goes back to the heap. Runs under the lock,
    /// yet touches no allocator: the drop happens in the caller.
    fn take_dead_stacks(&mut self) -> Vec<Vec<u64>> {
        let mut dead = Vec::new();
        for task in &mut self.tasks {
            if task.state == State::Done
                && let Some(stack) = task.stack.take()
            {
                dead.push(stack);
            }
        }
        dead
    }
}

/// The timer's IRQ handler: re-arm the PIC, then maybe preempt.
fn on_tick(frame: &TrapFrame, _cr2: u64) {
    pic::end_of_interrupt(pic::IRQ_TIMER);
    let frame_addr = core::ptr::from_ref(frame) as usize;
    // The lock must drop before the resume: the next thread runs with
    // interrupts restored by its own saved rflags, and inheriting a held
    // scheduler lock would wedge the machine on its first scheduler call.
    let next = SCHED.lock_irq().tick(frame_addr);
    if let Some(next) = next {
        // Preemption: the abandoned tail of this handler stays parked on
        // the preempted thread's stack until it runs again.
        unsafe { nivis_resume(next) };
    }
}

/// The park trap: the software interrupt behind yield, sleep and exit.
fn on_park_trap(frame: &TrapFrame, _cr2: u64) {
    let frame_addr = core::ptr::from_ref(frame) as usize;
    let next = SCHED.lock_irq().park(frame_addr);
    if let Some(next) = next {
        unsafe { nivis_resume(next) };
    }
}

/// Spawns a thread running `entry(arg)` on a fresh 16 KiB stack.
///
/// The stack comes from the heap while interrupts are on; the scheduler
/// lock only guards the table update. The synthetic frame at the stack
/// top makes the thread look exactly like one that was preempted
/// mid-flight, so the first resume needs no special case.
pub fn spawn(name: &'static str, entry: Entry, arg: u64) -> Result<u64, SchedError> {
    let mut stack = vec![0u64; STACK_WORDS];
    let base = stack.as_ptr() as usize;
    let top = base + STACK_WORDS * core::mem::size_of::<u64>();
    let (words, frame_addr) = idt::initial_frame_words(
        top,
        nivis_task_entry as unsafe extern "C" fn() as usize,
        entry as usize,
        arg,
        FRESH_RFLAGS,
        // The same code segment the stub gates run at - read, not
        // hardcoded: the boot protocol picks its own selector numbers.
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
        });
    }
    klog!("sched: spawn {} (id {})", name, id);
    Ok(id)
}

/// Blocks the caller until the thread `id` reports Done.
///
/// Spins between brief locked peeks: the target makes progress through
/// preemption, and every unlock is a chance for the tick to rotate.
/// On success, sweeps the stacks of everything already finished.
pub fn join(id: u64) -> Result<(), SchedError> {
    loop {
        {
            let mut s = SCHED.lock_irq();
            let Some(task) = s.tasks.iter_mut().find(|task| task.id == id) else {
                return Err(SchedError::NoSuchTask);
            };
            if task.state == State::Done {
                let dead = s.take_dead_stacks();
                drop(s);
                // Freeing goes through the heap, and the heap is a plain
                // preemptible lock: release the scheduler first.
                drop(dead);
                return Ok(());
            }
        }
        core::hint::spin_loop();
    }
}

/// Gives the CPU up; the caller comes back after everyone had a turn.
pub fn yield_now() {
    unsafe {
        core::arch::asm!(
            "int {v}",
            v = const idt::SOFTWARE_YIELD_VECTOR,
        )
    }
    sweep();
}

/// Parks the caller for `ticks` ticks; wakes inside the tick handler.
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

/// Frees the stacks of finished threads, from task context only.
///
/// The tick and the park trap never touch the heap: they move finished
/// stacks into the caller's hands and let whoever runs next in task
/// context return them to the allocator, where a preempted holder can
/// always make progress again.
fn sweep() {
    let dead = {
        let mut s = SCHED.lock_irq();
        s.take_dead_stacks()
    };
    drop(dead);
}

/// The tick counter: a wall the ktest checks can measure with.
pub fn ticks() -> u64 {
    SCHED.lock_irq().ticks
}

/// Idle forever: interrupts on, CPU asleep between ticks.
///
/// No ready thread means nothing to schedule; the tick handler returns
/// without switching and the CPU goes back to sleep.
pub fn run_idle() -> ! {
    enable_interrupts();
    loop {
        halt_until_interrupt();
    }
}
