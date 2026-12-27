//! The epoll minimum: one instance object per `epoll_create1`, an
//! interest list per instance, and a level scan per wait - the shape
//! Linux spells `epoll_ctl`/`epoll_wait`, served by the same readiness
//! machine the `poll` handler rides. The edge-triggered and one-shot
//! bits are accepted and ride along: every wait here is a fresh level
//! scan, so there is no edge state to keep and nothing to rearm - the
//! stance `O_NONBLOCK` took across this table.

use alloc::vec::Vec;

use nivis_abi::error::AbiError;
use nivis_abi::syscall::epoll_;
use nivis_core::frame::sync::SpinLock;

/// One registered interest: the descriptor watched, the event bits it
/// asked for, and the caller's `epoll_data` cookie handed back
/// untouched on every wait that reports it.
struct Interest {
    fd: u64,
    events: u32,
    data: u64,
}

/// An epoll instance. The descriptor table holds one `Arc` per
/// `epoll_create1`; `dup` shares the instance, the last close frees
/// it - the same life a pipe half lives. No registry, no exit-path
/// sweep: the instance is heap state behind the descriptor, gone when
/// the descriptor is.
pub struct Instance {
    interests: SpinLock<Vec<Interest>>,
}

impl Instance {
    pub fn new() -> Self {
        Self {
            interests: SpinLock::new(Vec::new()),
        }
    }

    /// `EPOLL_CTL_ADD`: one interest per descriptor - a second add
    /// answers EEXIST, the way Linux refuses to silently merge two
    /// registrations of the same file.
    pub fn add(&self, fd: u64, events: u32, data: u64) -> Result<(), AbiError> {
        check_events(events)?;
        let mut interests = self.interests.lock();
        if interests.iter().any(|watch| watch.fd == fd) {
            return Err(AbiError::FileExists);
        }
        interests.push(Interest { fd, events, data });
        Ok(())
    }

    /// `EPOLL_CTL_MOD`: rewrite the event bits and the cookie; a
    /// descriptor never added is ENOENT, not a fresh registration.
    pub fn modify(&self, fd: u64, events: u32, data: u64) -> Result<(), AbiError> {
        check_events(events)?;
        let mut interests = self.interests.lock();
        let Some(watch) = interests.iter_mut().find(|watch| watch.fd == fd) else {
            return Err(AbiError::NoSuchEntry);
        };
        watch.events = events;
        watch.data = data;
        Ok(())
    }

    /// `EPOLL_CTL_DEL`: the interest leaves the list; the descriptor
    /// itself stays open, and a second delete is ENOENT.
    pub fn remove(&self, fd: u64) -> Result<(), AbiError> {
        let mut interests = self.interests.lock();
        let before = interests.len();
        interests.retain(|watch| watch.fd != fd);
        if interests.len() == before {
            return Err(AbiError::NoSuchEntry);
        }
        Ok(())
    }

    /// One level scan across the interest list. The caller supplies
    /// the readiness machine - the same word `poll` reports - and the
    /// records land kernel-side as `epoll_event` images of
    /// [`epoll_::EVENT_SIZE`] bytes. The return is the count written,
    /// zero among them: nothing ready is a plain empty answer, not a
    /// block - timeouts are another part of the ABI this kernel has
    /// not grown yet, the same shape `poll` answers.
    ///
    /// The readiness lock stays held across the scan; the caller's
    /// closure descends into the descriptor table, never back here,
    /// so the chain has one direction and no cycle.
    pub fn wait(&self, out: &mut [u8], max: usize, ready_of: impl Fn(u64) -> u32) -> usize {
        let mut written = 0usize;
        let interests = self.interests.lock();
        for watch in interests.iter() {
            if written == max {
                break;
            }
            // The caller's requested bits gate the report; ERR and HUP
            // pierce the mask, exactly like `poll`'s revents.
            let ready = ready_of(watch.fd);
            let reported = (ready & watch.events) | (ready & (epoll_::EPOLLERR | epoll_::EPOLLHUP));
            if reported == 0 {
                continue;
            }
            let at = written * epoll_::EVENT_SIZE;
            out[at..at + 4].copy_from_slice(&reported.to_le_bytes());
            out[at + epoll_::EVENT_DATA_AT..at + epoll_::EVENT_DATA_AT + 8]
                .copy_from_slice(&watch.data.to_le_bytes());
            written += 1;
        }
        written
    }
}

fn check_events(events: u32) -> Result<(), AbiError> {
    if events & !epoll_::KNOWN != 0 {
        return Err(AbiError::InvalidArgument);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stand-in readiness machine: fd 3 reads, fd 5 reads and
    /// writes, everything else says nothing.
    fn ready(fd: u64) -> u32 {
        match fd {
            3 => epoll_::EPOLLIN,
            5 => epoll_::EPOLLIN | epoll_::EPOLLOUT,
            _ => 0,
        }
    }

    #[test]
    fn add_wait_del_walks_the_interest_list() {
        let ep = Instance::new();
        let mut out = [0u8; 4 * epoll_::EVENT_SIZE];
        assert!(ep.add(3, epoll_::EPOLLIN, 0x1234).is_ok());
        assert!(ep.add(4, epoll_::EPOLLOUT, 0x77).is_ok());
        assert_eq!(ep.wait(&mut out, 4, ready), 1);
        assert_eq!(
            u32::from_le_bytes(out[0..4].try_into().unwrap()),
            epoll_::EPOLLIN
        );
        assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 0x1234);
        // fd 4 asked for OUT against a read-only readiness: absent.
        assert_eq!(u32::from_le_bytes(out[16..20].try_into().unwrap()), 0);
        assert!(ep.remove(3).is_ok());
        let mut again = [0u8; epoll_::EVENT_SIZE];
        assert_eq!(ep.wait(&mut again, 1, ready), 0);
    }

    #[test]
    fn ctl_errors_match_linux() {
        let ep = Instance::new();
        // Unknown event bits are EINVAL before anything is stored.
        assert_eq!(
            ep.add(3, epoll_::EPOLLIN | 0x40, 0),
            Err(AbiError::InvalidArgument)
        );
        assert!(ep.add(3, epoll_::EPOLLIN | epoll_::EPOLLET, 1).is_ok());
        // A second add of the same descriptor is EEXIST.
        assert_eq!(ep.add(3, epoll_::EPOLLOUT, 2), Err(AbiError::FileExists));
        // MOD and DEL of a descriptor never added are ENOENT.
        assert_eq!(ep.modify(9, epoll_::EPOLLIN, 0), Err(AbiError::NoSuchEntry));
        assert_eq!(ep.remove(9), Err(AbiError::NoSuchEntry));
        // MOD rewrites both the bits and the cookie.
        assert!(ep.modify(3, epoll_::EPOLLOUT, 0xbeef).is_ok());
        let mut out = [0u8; epoll_::EVENT_SIZE];
        assert_eq!(ep.wait(&mut out, 1, ready), 1);
        assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 0xbeef);
    }

    #[test]
    fn wait_respects_the_maxevents_cap() {
        let ep = Instance::new();
        assert!(ep.add(3, epoll_::EPOLLIN, 1).is_ok());
        assert!(ep.add(5, epoll_::EPOLLIN, 2).is_ok());
        let mut out = [0u8; epoll_::EVENT_SIZE];
        assert_eq!(ep.wait(&mut out, 1, ready), 1);
        assert_eq!(u64::from_le_bytes(out[8..16].try_into().unwrap()), 1);
        let mut both = [0u8; 2 * epoll_::EVENT_SIZE];
        assert_eq!(ep.wait(&mut both, 2, ready), 2);
    }
}
