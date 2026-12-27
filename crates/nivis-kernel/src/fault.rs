//! Fault handling: the machine stops with a diagnosis, not silence.
//!
//! The frame's IDT covers all 32 exceptions. This module installs them:
//! page faults get the full walkthrough - address, error code, the table
//! level the walk stopped at - every other exception names itself, its
//! rip and its code.
//!
//! The two halves diverge at the end. A kernel-mode fault is a kernel
//! bug: the panic handler journals the reason and halts. A user-mode
//! page fault is the program's own bad address - the process dies by
//! `SIGSEGV` through the sig ray's forced-delivery path, the parent's
//! `wait4` sees signal 11, and the kernel carries on. Other user-mode
//! exceptions still panic: a user task reaching them means the loader
//! or the descriptor tables lied, which is a kernel bug wearing a
//! user costume.
//!
//! The diagnosis never allocates: a fault may well be the heap failing,
//! and the journal must survive to tell about it.

use nivis_core::frame::VirtAddr;
use nivis_core::frame::idt::{self, TrapFrame};
use nivis_core::mm::paging::FaultCode;

use crate::sched;
use crate::sig;
use crate::vmem;

/// Installs the IDT: every exception vector covered, page faults with
/// the full diagnosis. Loaded once; later handlers may still be added,
/// the CPU re-reads the table on every exception.
pub fn install() {
    for vector in 0..idt::EXCEPTION_COUNT {
        let _ = idt::set_exception(vector, unexpected_exception);
    }
    let _ = idt::set_exception(14, on_page_fault);
    unsafe { idt::load() };
    klog!(
        "faults: idt loaded, {} exception vectors covered",
        idt::EXCEPTION_COUNT
    );
}

/// Any exception but a page fault: the vector, rip and code explain it.
/// The handlers diverge - a fault never returns through `iretq` - so the
/// bodies end in `panic!`, which the panic handler journals and halts.
fn unexpected_exception(frame: &TrapFrame, _cr2: u64) {
    panic!(
        "unexpected exception {} at rip {:#x} (code {:#x})",
        frame.vector, frame.rip, frame.error_code
    );
}

/// Page fault: journal the address, decode the error code, walk the same
/// tables the CPU walked and say where the walk stops. A user-mode fault
/// kills the process with a forced `SIGSEGV`; a kernel-mode one is a
/// kernel bug and stops the machine loudly.
fn on_page_fault(frame: &TrapFrame, cr2: u64) {
    let code = FaultCode::new(frame.error_code as u32);
    klog!(
        "page fault: addr {:#x}, rip {:#x}, code {:#x}",
        cr2,
        frame.rip,
        frame.error_code
    );
    klog!(
        "  cause: {} | access: {} | mode: {}",
        if code.protection_violation() {
            "protection violation"
        } else {
            "page not present"
        },
        if code.instruction_fetch() {
            "instruction fetch"
        } else if code.write_access() {
            "write"
        } else {
            "read"
        },
        if code.user_mode() {
            "user"
        } else {
            "supervisor"
        }
    );

    // The victim's own bad address: the CPU's user bit and the saved
    // segment both say ring 3. Synchronous signals pierce every mask -
    // a faulting process is beyond negotiation - so this death takes
    // no detours through the blocked set.
    if frame.cs & 3 == 3 {
        klog!(
            "  user-mode fault: SIGSEGV, pid {} ({}) dies",
            sched::current_id(),
            sched::current_name()
        );
        sig::die_on_fault(frame);
    }

    if code.reserved_bit_violation() {
        klog!("  a reserved bit was set in a table entry");
    }

    // The walk the CPU just did, replayed through the mapper: the answer
    // splits "never mapped" from "mapped but forbidden".
    let mut mapped_phys = None;
    let mut stopped_at = None;
    match vmem::with_mapper(|mapper| mapper.translate(VirtAddr::new(cr2))) {
        Some(Ok(phys)) => mapped_phys = Some(phys.as_u64()),
        Some(Err(stop)) => stopped_at = Some(stop),
        None => klog!("  walk: own tables not up yet, diagnosis stops here"),
    }
    match (mapped_phys, stopped_at) {
        (Some(phys), _) => klog!(
            "  walk: translation exists, phys {:#x} - a rights or reserved-bit problem",
            phys
        ),
        (None, Some(stop)) => {
            klog!(
                "  walk: stops at {} level - the page was never mapped",
                stop.level()
            );
        }
        (None, None) => {}
    }

    panic!(
        "page fault at {:#x}: {}",
        cr2,
        if code.protection_violation() {
            "protection violation"
        } else {
            "page not mapped"
        }
    );
}
