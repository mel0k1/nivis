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
use nivis_core::frame::{
    cr3_write, disable_local_apic, enable_interrupts, halt_until_interrupt, pic, pit, syscall,
};
use nivis_core::mm::addr_of_frame;

use crate::vmem;

/// Timer rate: a hundred quanta a second, a 10 ms slice. Fast enough to
/// interleave the ktest threads, slow enough to stay cheap under TCG.
pub const TICK_HZ: u64 = 100;

/// Quanta a thread keeps the CPU before the tick rotates it out.
const QUANTUM_TICKS: u32 = 1;

/// Upper bound on threads in the table; reserved once at boot. Must
/// cover the ktest peak, lingering dead entries included, or the
/// table reallocates and the no-leak baseline reads drift.
const MAX_TASKS: usize = 128;

/// Kernel stack per thread: 16 KiB covers every ktest depth with room.
/// User tasks get the same budget - their syscall frames live here.
pub const KERNEL_STACK_WORDS: usize = 16 * 1024 / 8;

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
    /// User threads own one too: it hosts their syscall frames and the
    /// frames ticks relocate off the shared interrupt stack.
    stack: Option<Vec<u64>>,
    /// Where the parked frame sits on that stack, once the thread has
    /// been stopped at least once - or, for a fresh spawn, the synthetic
    /// frame it starts from. User threads park on a frame inside their
    /// own address space, so this address is only valid under that
    /// space's page tables.
    saved_rsp: Option<usize>,
    /// Quanta consumed, for the boot journal.
    quanta: u64,
    /// Page-table root the thread runs under: the kernel's for kernel
    /// threads, the process's own once ring 3 exists.
    address_space: u64,
    /// Top of the kernel stack, the landing spot for syscall entry and
    /// for interrupt frames relocated off the shared TSS stack.
    kernel_rsp: usize,
    /// What `exit` handed back, meaningful once the state is Done.
    exit_code: i32,
    /// The signal that killed the task, zero for a clean `exit` - the
    /// wait4 status word needs the difference, and an exit code of 15
    /// must never masquerade as a SIGTERM death.
    exit_sig: u8,
    /// The task that spawned this one; zero for boot and kernel threads.
    /// `wait4` walks this relation, so the registry keeps it primitive.
    parent: u64,
    /// Set by `wait4` when the parent collected the exit code: each
    /// result is reported once, the way POSIX reaping works.
    waited: bool,
    /// The FS base this task set through `arch_prctl` - a libc's thread
    /// pointer lives there, so every switch must put it back. Kernel
    /// threads never touch FS and carry zero.
    fs_base: u64,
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
/// Page-table root of the thread that currently owns the CPU.
static CURRENT_SPACE: AtomicU64 = AtomicU64::new(u64::MAX);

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

    // The boot thread runs on the stack it is standing on, under the
    // kernel's own tables - both become its landing zone when it first
    // gets preempted.
    let rsp: u64;
    unsafe { core::arch::asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack)) };
    let kernel_space = vmem::kernel_pml4().expect("the scheduler boots after its page tables");
    CURRENT_SPACE.store(kernel_space, Ordering::Relaxed);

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
    fn tick(&mut self, frame: &TrapFrame) -> Option<usize> {
        self.ticks += 1;
        // The vDSO clock pair rides the same counter: two stores
        // through the HHDM window, before any task moves.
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
        // Nobody else ready: the interrupted thread keeps the CPU.
        let next = self.pick_next()?;
        let current = &mut self.tasks[self.current];
        // A tick from ring 3 landed on the shared interrupt stack; the
        // frame moves to the thread's own stack before it can be parked.
        let frame_addr = idt::parked_frame_at(frame, current.kernel_rsp);
        // The interrupted thread parks as Ready - unless it already
        // died: the exit and fault tails mark the current task Done
        // and then wait on its own stack for exactly this tick to hand
        // the CPU over. Resurrecting a Done task here would spin the
        // machine forever - a dead thread back in rotation, a parent
        // that can never reap it.
        if current.state != State::Done {
            current.state = State::Ready;
        }
        current.saved_rsp = Some(frame_addr);
        current.quanta += 1;
        self.switch_to(next)
    }

    /// Parks the running thread behind `frame` and resumes the next.
    ///
    /// The park trap serves yield, sleep and exit alike; which one
    /// applies comes from the pending flags the caller set before
    /// raising the trap. Consuming them here keeps the decision atomic
    /// with the park: a tick that lands between flag and trap picks up
    /// the same intent and parks correctly on its own.
    fn park(&mut self, frame: &TrapFrame) -> Option<usize> {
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
        let frame_addr = idt::parked_frame_at(frame, current.kernel_rsp);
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
        let next_task = &mut self.tasks[next];
        next_task.state = State::Running;
        // Address space: switch only when it actually changes. Kernel
        // threads share one table, so kernel-to-kernel rotations cost no
        // TLB drop at all.
        let space = next_task.address_space;
        if CURRENT_SPACE.load(Ordering::Relaxed) != space {
            cr3_write(addr_of_frame(space).as_u64());
            CURRENT_SPACE.store(space, Ordering::Relaxed);
        }
        // The syscall entry stub reads this to land on the right stack.
        syscall::set_kernel_rsp(next_task.kernel_rsp);
        // The thread pointer: musl hangs its TLS off FS, set once per
        // process through arch_prctl - every switch must put it back.
        let fs_base = next_task.fs_base;
        if read_fs_base() != fs_base {
            write_fs_base(fs_base);
        }
        self.current = next;
        self.switches += 1;
        Some(rsp)
    }

    /// Collects the remains of finished threads for the caller to drop.
    ///
    /// The TCB stays in the table - ids must resolve for `join` and
    /// `wait4` - but the kernel stack and, for a dead user task, the
    /// whole address space go back to their allocators. Runs under the
    /// lock, yet touches no allocator: the drop happens in the caller.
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

/// The timer's IRQ handler: re-arm the PIC, then maybe preempt.
fn on_tick(frame: &TrapFrame, _cr2: u64) {
    pic::end_of_interrupt(pic::IRQ_TIMER);
    // The lock must drop before the resume: the next thread runs with
    // interrupts restored by its own saved rflags, and inheriting a held
    // scheduler lock would wedge the machine on its first scheduler call.
    let next = SCHED.lock_irq().tick(frame);
    if let Some(next) = next {
        // Preemption: the abandoned tail of this handler stays parked on
        // the preempted thread's stack until it runs again.
        unsafe { nivis_resume(next) };
    }
}

/// The park trap: the software interrupt behind yield, sleep and exit.
fn on_park_trap(frame: &TrapFrame, _cr2: u64) {
    let next = SCHED.lock_irq().park(frame);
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
    let mut stack = vec![0u64; KERNEL_STACK_WORDS];
    let base = stack.as_ptr() as usize;
    let top = base + KERNEL_STACK_WORDS * core::mem::size_of::<u64>();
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

/// Everything [`spawn_user`] needs to raise a ring-3 task.
///
/// The caller (`user`) has already built the address space, mapped the
/// program and synthesized its first frame inside the user stack; the
/// scheduler only supplies the kernel-side life: a kernel stack for the
/// syscall frames and a place in the rotation.
pub struct UserTask {
    pub name: &'static str,
    /// Page-table root the task runs under, in frames.
    pub address_space: u64,
    /// Address of the synthetic first frame, valid only under the task's
    /// own page tables - it lives on the user stack.
    pub saved_rsp: usize,
    /// The task's kernel stack, 16 KiB, handed over to the scheduler.
    pub kernel_stack: Vec<u64>,
}

/// Raises a task that runs in ring 3 under its own address space,
/// under an id the caller reserved: the process registry entry must
/// exist before the task can take its first tick, and both halves key
/// off the same id.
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

/// Registers a forked child whose context the syscall layer built,
/// under an id taken from [`reserve_task_id`] in advance.
///
/// The caller (the `fork` handler) cloned the address space, duplicated
/// the fd table, and parked a frame - a copy of the parent's syscall
/// frame with `rax = 0` - on the child's own kernel stack. This call
/// only joins the rotation.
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

/// Reserves the next task id without creating the task: the `fork`
/// handler builds the child's registry entry before the child can run.
pub fn reserve_task_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// Ends the task that issued an `exit` syscall: marks it Done with its
/// code, hands the CPU to the next thread and resumes it. Never returns
/// on the exiting task's stack - its stub, frame and all, is abandoned
/// until the sweep frees the stack it lives on.
pub fn exit_from_syscall(frame_addr: usize, code: i32) -> ! {
    finish_exit(frame_addr, code, 0)
}

/// Ends the task a delivered signal killed, with its own frame at
/// hand: the self-kill tail of `kill` and of an unmask that delivers a
/// parked terminate signal. The status travels as the signal number,
/// the exit code stays zero - `wait4` decodes the difference.
pub fn exit_from_signal(frame_addr: usize, sig: u8) -> ! {
    finish_exit(frame_addr, 0, sig)
}

/// The one exit tail both syscall flavors share: mark Done with the
/// status, hand the CPU to the next thread and resume it. Never
/// returns on the exiting task's stack - its stub, frame and all, is
/// abandoned until the sweep frees the stack it lives on.
///
/// When every other thread sleeps, there is nothing to resume: the
/// dying task stays Done and waits on its own stack with interrupts
/// on. The next tick wakes a sleeper, parks this abandoned frame and
/// hands the CPU over - the rotation skips Done tasks, and whoever
/// runs next sweeps this stack away. A task context never reaches the
/// drop of its own stack, which is exactly why the loop must not
/// sweep and must not stand on anything the allocator could take.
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
        // switch_to above guarantees a parked frame for the chosen
        // thread.
        unsafe { nivis_resume(rsp.expect("a chosen thread always has a parked frame")) }
    }
    // Everyone else sleeps. Wait for the tick that will wake one -
    // interrupts on, CPU halted between lines.
    enable_interrupts();
    loop {
        halt_until_interrupt();
    }
}

/// Ends the task that took a fatal fault: the signal-death twin of
/// [`exit_from_syscall`], with the status carried as a signal number.
///
/// The fault handler may have caught the task in ring 3, where its
/// frame sits on the shared interrupt stack - [`parked_frame_at`]
/// relocates it onto the task's own kernel stack first, exactly the
/// move a preempting tick makes. Never returns on the faulting task's
/// stack; the sweep frees what it left behind.
///
/// # Safety contract
///
/// `frame` must be the frame the fault stub pushed - the caller owns
/// the diagnosis and has decided the death; this only executes it.
pub fn exit_from_fault(frame: &TrapFrame, sig: u8) -> ! {
    let frame_addr = {
        let s = SCHED.lock_irq();
        let current = &s.tasks[s.current];
        idt::parked_frame_at(frame, current.kernel_rsp)
    };
    finish_exit(frame_addr, 0, sig)
}

/// Blocks the caller until the thread `id` reports Done.
///
/// Spins between brief locked peeks: the target makes progress through
/// preemption, and every unlock is a chance for the tick to rotate.
/// On success, returns the exit code and sweeps the remains of
/// everything already finished.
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
                // Freeing goes through the heap and the frame allocator,
                // both plain preemptible locks: release the scheduler
                // first, then hand everything back.
                release_dead(dead);
                return Ok(code);
            }
        }
        core::hint::spin_loop();
    }
}

/// The POSIX `wait4` tail: collect one child's exit status.
///
/// `pid` >= 0 names a child; -1 means any of them. The caller sleeps a
/// tick between peeks, so the shell's wait is a cooperative poll, not
/// a spin - every peek costs one quantum at most. Results are reported
/// once, tracked by the `waited` flag; children nobody waits for are
/// still swept by the next sweep from any task.
///
/// The status comes back as `(exit_code, exit_sig)`: a nonzero signal
/// means the child died by that signal, `exit_code` is its own `exit`
/// otherwise. `Err(NoSuchTask)` maps to ECHILD, the only error a shell
/// cares about.
pub fn wait4(pid: i64) -> Result<(u64, i32, u8), SchedError> {
    loop {
        let mut reaped = None;
        let mut alive = false;
        {
            let mut s = SCHED.lock_irq();
            let me = s.tasks[s.current].id;
            // One pass: reap a finished child, or learn there is none.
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
            // Sweep outside the lock: freeing rides the preemptible
            // allocator locks, like every other task-context drop.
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

/// Frees the remains of finished threads, from task context only.
///
/// The tick and the park trap never touch the heap: they move finished
/// stacks and address spaces into the caller's hands and let whoever
/// runs next in task context return them to their allocators, where a
/// preempted holder can always make progress again.
fn sweep() {
    let dead = {
        let mut s = SCHED.lock_irq();
        s.take_dead_remains()
    };
    release_dead(dead);
}

/// Hands dead remains back: kernel stacks to the heap, address spaces
/// that differ from the kernel's to the user ray, process state to the
/// registry.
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

/// The tick counter: a wall the ktest checks can measure with.
pub fn ticks() -> u64 {
    SCHED.lock_irq().ticks
}

/// The id of the thread that currently owns the CPU.
pub fn current_id() -> u64 {
    let s = SCHED.lock_irq();
    s.tasks[s.current].id
}

/// The id of the task that spawned the current one; zero for tasks the
/// kernel spawned itself.
pub fn current_parent() -> u64 {
    let s = SCHED.lock_irq();
    s.tasks[s.current].parent
}

/// The static journal label of the task that currently owns the CPU.
pub fn current_name() -> &'static str {
    let s = SCHED.lock_irq();
    s.tasks[s.current].name
}

/// Kills the task `id` with a signal: marks it Done with the signal
/// status so the rotation skips it and the next sweep frees its
/// remains - stacks, address space, process registry entry. The victim
/// keeps whatever exit code it had; the status travels in `exit_sig`.
///
/// The caller runs in another task's context and must never pass the
/// current id - the current task cannot mark itself Done and keep
/// running; the kill syscall routes self-terminations through
/// [`exit_from_syscall`] instead. Returns false when no such task.
pub fn terminate(id: u64, sig: u8) -> bool {
    let mut s = SCHED.lock_irq();
    // The current task cannot mark itself Done and keep running; the
    // kill paths route self-terminations through the exit tail instead.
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

/// What `/proc/<pid>/status` needs about a task: its state letter and
/// its parent. `None` when the id names nothing the scheduler knows.
pub struct TaskInfo {
    /// The Linux `/proc` state string: R running, S sleeping, Z zombie.
    pub state: &'static str,
    /// The spawning task's id, zero for kernel-spawned tasks.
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

/// MSR of the FS base, the x86-64 thread pointer register.
const MSR_FS_BASE: u32 = 0xc000_0100;

fn read_fs_base() -> u64 {
    nivis_core::frame::read_msr(MSR_FS_BASE)
}

fn write_fs_base(value: u64) {
    nivis_core::frame::write_msr(MSR_FS_BASE, value);
}

/// Records the thread pointer the calling task just set through
/// `arch_prctl`, so context switches can restore it.
pub fn set_current_fs_base(value: u64) {
    write_fs_base(value);
    let mut s = SCHED.lock_irq();
    let current = s.current;
    s.tasks[current].fs_base = value;
}

/// The thread pointer of the task that currently owns the CPU - the
/// fork child inherits it, TLS and all.
pub fn current_fs_base() -> u64 {
    let s = SCHED.lock_irq();
    s.tasks[s.current].fs_base
}

/// Swaps the current task's address space for `execve`, returning the
/// abandoned root for the caller to free.
///
/// The new first frame must already be built (the loader's synthetic
/// frame on the new user stack). The kernel stack stays: the syscall
/// frame below the top is abandoned, and the next entry or park starts
/// from the top again, so nothing stale is ever resumed.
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

/// Jumps straight into a parked frame - the tail of a successful
/// `execve`: the old image's syscall frame is abandoned on the kernel
/// stack, and the new image's first frame is resumed in its place.
///
/// # Safety
///
/// `saved_rsp` must point at a frame built by the loader on the new
/// address space's user stack, with that space already installed by
/// [`exec_replace`].
pub unsafe fn resume_now(saved_rsp: usize) -> ! {
    unsafe { nivis_resume(saved_rsp) }
}

/// Page-table root of the thread that currently owns the CPU, in frames.
///
/// The syscall dispatcher runs under the interrupted task's space, so
/// its checked reads into user memory must walk these tables.
pub fn current_space() -> u64 {
    CURRENT_SPACE.load(Ordering::Relaxed)
}

/// Idle forever: interrupts on, CPU asleep between ticks.
///
/// No ready thread means nothing to schedule; the tick handler returns
/// without switching and the CPU goes back to sleep. Every pass also
/// sweeps whatever finished while nobody was looking - an exited shell
/// hands back its stacks and address space from here.
pub fn run_idle() -> ! {
    enable_interrupts();
    loop {
        sweep();
        halt_until_interrupt();
    }
}
