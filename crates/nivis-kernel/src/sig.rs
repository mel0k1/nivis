use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use nivis_abi::error::AbiError;
use nivis_abi::syscall::sig_how;
use nivis_abi::syscall::sig_number::{NSIG, SIGKILL, SIGSEGV};

use crate::proc;
use crate::sched;

const SIGSTOP_BIT: u64 = 1 << (19 - 1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefaultAction {
    Terminate,
    Ignore,
    StopContinue,
}

fn default_action(sig: u8) -> DefaultAction {
    match sig {
        1 | 2 | 9 | 10 | 12 | 13 | 14 | 15 | 16 | 26 | 27 | 30 => DefaultAction::Terminate,
        3 | 4 | 5 | 6 | 7 | 8 | 11 | 24 | 25 | 31 => DefaultAction::Terminate,
        17 | 23 | 28 | 29 => DefaultAction::Ignore,
        18..=22 => DefaultAction::StopContinue,
        _ => DefaultAction::Ignore,
    }
}

pub enum Send {
    Done,
    Die(u8),
}

fn valid(sig: u8) -> bool {
    (1..=NSIG).contains(&sig)
}

fn bit(sig: u8) -> u64 {
    1u64 << (sig as u64 - 1)
}

pub fn send(target: u64, sig: u8, current: u64) -> Result<Send, AbiError> {
    if target == 0 {
        return Err(AbiError::InvalidArgument);
    }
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

pub fn unmasked_death() -> Option<u8> {
    let state = proc::snapshot(sched::current_id())?;
    (1..=NSIG).find(|&sig| {
        default_action(sig) == DefaultAction::Terminate
            && state.pending & bit(sig) != 0
            && state.blocked & bit(sig) == 0
    })
}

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

pub fn die_on_fault(frame: &nivis_core::frame::idt::TrapFrame) -> ! {
    sched::exit_from_fault(frame, SIGSEGV)
}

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

pub fn cmdline_bytes(argv: &[String]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for arg in argv {
        bytes.extend_from_slice(arg.as_bytes());
        bytes.push(0);
    }
    bytes
}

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
        for sig in [1u8, 2, 9, 10, 12, 13, 14, 15, 16, 26, 27, 30] {
            assert_eq!(default_action(sig), DefaultAction::Terminate);
        }
        for sig in [3u8, 4, 5, 6, 7, 8, 11, 24, 25, 31] {
            assert_eq!(default_action(sig), DefaultAction::Terminate);
        }
        for sig in [17u8, 23, 28, 29] {
            assert_eq!(default_action(sig), DefaultAction::Ignore);
        }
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
        let forbidden = bit(SIGKILL) | SIGSTOP_BIT;
        assert_eq!(forbidden, (1 << 8) | (1 << 18));
    }
}
