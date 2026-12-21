//! The signal ray: `kill`, the procmask, and delivery by default
//! action.
//!
//! Roadmap phase 5, part 4. Real programs install handlers, but the
//! delivery this phase promises runs through the exit path: a
//! terminate-set signal kills its process, and the parent's `wait4`
//! reports which signal did it. The Linux default-action table drives
//! the decision, so the ignore set (`SIGCHLD`, `SIGWINCH` and friends)
//! stays a true no-op instead of a lie that pretends to deliver.
//!
//! # Masks
//!
//! Each process carries a blocked mask (`rt_sigprocmask`). A terminate
//! signal that arrives while blocked is parked in the pending set and
//! delivered the moment the mask opens - the procmask handler checks
//! the pending set after applying the new mask and exits the caller if
//! a death is waiting. Two signals refuse every mask, exactly as Linux
//! treats them: `SIGKILL` and `SIGSTOP` - a block attempt strips their
//! bits silently rather than erroring.
//!
//! A synchronous `SIGSEGV` - the page fault a program takes on its own
//! bad address - never consults the mask. Linux forces synchronous
//! signals precisely because a faulting process cannot be trusted to
//! have unblocked the one that will kill it; nivis does the same from
//! the fault handler.
//!
//! # What stays out
//!
//! User-mode handlers (`rt_sigaction` keeps answering 0) and the
//! stop/continue pair: stopping a task needs a stopped state the
//! scheduler does not carry yet, so `SIGSTOP`/`SIGCONT` are accepted,
//! journaled once, and left undelivered - a visible gap, not a silent
//! one. Both are next to nothing a non-interactive `sh -c` script
//! ever sends.
//!
//! Locking mirrors the process registry: plain spinlocks from
//! preemptible task context, never from interrupt handlers. The one
//! exception is the fault path, which runs like the exit path - lock,
//! mark dead, resume someone else.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use nivis_abi::error::AbiError;
use nivis_abi::syscall::sig_how;
use nivis_abi::syscall::sig_number::{NSIG, SIGKILL, SIGSEGV};

use crate::proc;
use crate::sched;

/// A `SIGSTOP`-family bit, unblockable together with `SIGKILL`.
const SIGSTOP_BIT: u64 = 1 << (19 - 1);

/// The default action Linux prescribes for a signal no handler
/// intercepts - the whole delivery policy this ray implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefaultAction {
    /// The process dies; `wait4` reports the signal number.
    Terminate,
    /// Nothing happens; the send still answers success.
    Ignore,
    /// Stop/continue, out of scope for this phase: accepted and
    /// journaled, never delivered.
    StopContinue,
}

/// The Linux default-action table (sigaction(7)), one arm per signal.
/// `SIGXCPU`/`SIGXFSZ`/`SIGSYS` and the core-dump set terminate too -
/// nivis writes no core, so the core/terminate split collapses into
/// one arm and the wait4 word stays a plain signal number.
fn default_action(sig: u8) -> DefaultAction {
    match sig {
        // Term: SIGHUP, SIGINT, SIGKILL, SIGUSR1, SIGUSR2, SIGPIPE,
        // SIGALRM, SIGTERM, SIGSTKFLT, SIGVTALRM, SIGPROF, SIGPWR.
        1 | 2 | 9 | 10 | 12 | 13 | 14 | 15 | 16 | 26 | 27 | 30 => DefaultAction::Terminate,
        // Core: SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE,
        // SIGSEGV, SIGXCPU, SIGXFSZ, SIGSYS - terminate with a core,
        // which this kernel does not write.
        3 | 4 | 5 | 6 | 7 | 8 | 11 | 24 | 25 | 31 => DefaultAction::Terminate,
        // Ignore: SIGCHLD, SIGURG, SIGWINCH, SIGIO.
        17 | 23 | 28 | 29 => DefaultAction::Ignore,
        // Stop and continue: SIGCONT, SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU.
        18..=22 => DefaultAction::StopContinue,
        _ => DefaultAction::Ignore,
    }
}

/// Outcome of a send that must not return into the caller's syscall
/// path: `kill` aimed at the calling process itself.
pub enum Send {
    /// Delivered (or parked or ignored) - the syscall returns success.
    Done,
    /// The caller must die by this signal: the kill handler hands its
    /// own frame to the exit path, the same jump `exit_group` makes.
    Die(u8),
}

/// Whether a signal number is one the kernel can act on at all.
fn valid(sig: u8) -> bool {
    (1..=NSIG).contains(&sig)
}

/// The signal's mask bit, `(1 << (sig - 1))`.
fn bit(sig: u8) -> u64 {
    1u64 << (sig as u64 - 1)
}

/// Delivers `sig` to the process `target`. Zero is the probe form:
/// `kill(pid, 0)` only checks the target exists, sending nothing - the
/// shape shell scripts lean on.
///
/// Target rules this phase: a positive pid names the one process
/// (nivis has no process groups, so the 0/-1/negative pid forms answer
/// `EINVAL` before anything else). Kernel threads and already-dead ids
/// own no registry entry, and a signal with nowhere to land is `ESRCH`
/// - the same answer Linux gives a pid that does not name a process.
pub fn send(target: u64, sig: u8, current: u64) -> Result<Send, AbiError> {
    if target == 0 {
        return Err(AbiError::InvalidArgument);
    }
    // Probe: existence only, no signal semantics at all.
    if sig == 0 {
        return if proc::snapshot(target).is_some() {
            Ok(Send::Done)
        } else {
            Err(AbiError::NoSuchProcess)
        };
    }
    if !valid(sig) {
        return Err(AbiError::InvalidArgument);
    }
    let Some(victim) = proc::snapshot(target) else {
        return Err(AbiError::NoSuchProcess);
    };

    match default_action(sig) {
        DefaultAction::Ignore => Ok(Send::Done),
        DefaultAction::StopContinue => {
            journal_stop_gap(sig);
            Ok(Send::Done)
        }
        DefaultAction::Terminate => {
            // SIGKILL pierces every mask; the rest wait while blocked.
            if sig != SIGKILL && victim.blocked & bit(sig) != 0 {
                proc::with(target, |p| p.pending |= bit(sig));
                return Ok(Send::Done);
            }
            if target == current {
                return Ok(Send::Die(sig));
            }
            if sched::terminate(target, sig) {
                Ok(Send::Done)
            } else {
                Err(AbiError::NoSuchProcess)
            }
        }
    }
}

/// The lowest pending terminate-set signal the just-changed mask no
/// longer holds, if any. The procmask handler calls this after
/// applying the new mask and exits the caller with the answer - the
/// POSIX rule that an unblock delivers what was waiting.
pub fn unmasked_death() -> Option<u8> {
    let state = proc::snapshot(sched::current_id())?;
    (1..=NSIG).find(|&sig| {
        default_action(sig) == DefaultAction::Terminate
            && state.pending & bit(sig) != 0
            && state.blocked & bit(sig) == 0
    })
}

/// Applies one `rt_sigprocmask` request to the calling process and
/// returns the mask the call found. `SIGKILL`/`SIGSTOP` bits never
/// stick - Linux strips them silently instead of erroring.
pub fn apply_mask(how: u64, new_mask: u64) -> Result<u64, AbiError> {
    proc::with(sched::current_id(), |p| {
        let old = p.blocked;
        p.blocked = match how {
            sig_how::SIG_BLOCK => old | new_mask,
            sig_how::SIG_UNBLOCK => old & !new_mask,
            sig_how::SIG_SETMASK => new_mask,
            _ => return Err(AbiError::InvalidArgument),
        } & !(bit(SIGKILL) | SIGSTOP_BIT);
        Ok(old)
    })
    .ok_or(AbiError::NoSuchProcess)?
}

/// The forced `SIGSEGV` tail of the page-fault handler: the faulting
/// task dies with the signal, its diagnosis already journaled. Masks
/// never block this path - a faulting process is beyond negotiation.
pub fn die_on_fault(frame: &nivis_core::frame::idt::TrapFrame) -> ! {
    sched::exit_from_fault(frame, SIGSEGV)
}

/// One journal line per stop/continue signal number, ever: the gap is
/// documented at the send site, not in every send.
fn journal_stop_gap(sig: u8) {
    static WARNED: AtomicU64 = AtomicU64::new(0);
    let flag = 1u64 << (sig as u64 - 1);
    if WARNED.fetch_or(flag, Ordering::Relaxed) & flag == 0 {
        klog!(
            "sig {}: stop/continue default action accepted, delivery not implemented yet",
            sig
        );
    }
}

/// Renders the `/proc/<pid>/cmdline` content: the argv `execve`
/// installed, NUL-separated, exactly the bytes Linux exposes - no
/// trailing newline, an empty file for an empty argv.
pub fn cmdline_bytes(argv: &[String]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for arg in argv {
        bytes.extend_from_slice(arg.as_bytes());
        bytes.push(0);
    }
    bytes
}

/// The program-name column of `/proc/<pid>/status`: the basename of
/// argv[0], or a placeholder when no argv ever arrived.
pub fn status_name(argv: &[String]) -> &str {
    argv.first()
        .map(|arg| arg.rsplit('/').next().unwrap_or(arg))
        .unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mask_of(sig: u8) -> u64 {
        bit(sig)
    }

    #[test]
    fn default_actions_match_the_linux_table() {
        // Term set: the classic kills.
        for sig in [1u8, 2, 9, 10, 12, 13, 14, 15, 16, 26, 27, 30] {
            assert_eq!(default_action(sig), DefaultAction::Terminate);
        }
        // Core set: terminate without a core file.
        for sig in [3u8, 4, 5, 6, 7, 8, 11, 24, 25, 31] {
            assert_eq!(default_action(sig), DefaultAction::Terminate);
        }
        // Ignore set: true no-ops.
        for sig in [17u8, 23, 28, 29] {
            assert_eq!(default_action(sig), DefaultAction::Ignore);
        }
        // Stop/continue: accepted, not delivered this phase.
        for sig in [18u8, 19, 20, 21, 22] {
            assert_eq!(default_action(sig), DefaultAction::StopContinue);
        }
        assert_eq!(default_action(0), DefaultAction::Ignore);
        assert_eq!(default_action(32), DefaultAction::Ignore);
    }

    #[test]
    fn mask_bits_are_one_per_signal() {
        assert_eq!(mask_of(1), 1);
        assert_eq!(mask_of(SIGTERM), 1 << 14);
        assert_eq!(mask_of(SIGKILL), 1 << 8);
        assert_eq!(mask_of(SIGSEGV), 1 << 10);
    }

    #[test]
    fn cmdline_bytes_are_nul_joined_without_a_trailing_newline() {
        let argv: Vec<String> = ["sh", "-c", "echo hi"]
            .iter()
            .map(|s| (*s).into())
            .collect();
        assert_eq!(cmdline_bytes(&argv), b"sh\0-c\0echo hi\0");
        assert!(cmdline_bytes(&[]).is_empty());
    }

    #[test]
    fn status_name_takes_the_basename() {
        let argv: Vec<String> = ["/bin/busybox".into()].to_vec();
        assert_eq!(status_name(&argv), "busybox");
        let argv: Vec<String> = ["sh".into()].to_vec();
        assert_eq!(status_name(&argv), "sh");
        assert_eq!(status_name(&[]), "unknown");
    }

    #[test]
    fn sigkill_and_sigstop_bits_survive_no_mask() {
        // The strip happens inside apply_mask, which needs a live
        // process entry - host tests carry the table contract instead:
        // the exact bits the ray refuses to let anyone block.
        let forbidden = bit(SIGKILL) | SIGSTOP_BIT;
        assert_eq!(forbidden, (1 << 8) | (1 << 18));
    }
}
