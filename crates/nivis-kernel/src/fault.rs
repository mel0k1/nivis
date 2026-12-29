use nivis_core::frame::VirtAddr;
use nivis_core::frame::idt::{self, TrapFrame};
use nivis_core::mm::paging::FaultCode;

use crate::sched;
use crate::sig;
use crate::vmem;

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

fn unexpected_exception(frame: &TrapFrame, _cr2: u64) {
    panic!(
        "unexpected exception {} at rip {:#x} (code {:#x})",
        frame.vector, frame.rip, frame.error_code
    );
}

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
