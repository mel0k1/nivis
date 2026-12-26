//! The anonymous pipe: a 64 KiB ring two descriptors share, the shape
//! a shell's `cmd1 | cmd2` rides. Roadmap phase 11, part 1.
//!
//! The design follows the console's blocking shape: a caller that
//! cannot make progress sleeps a tick and retries - the reader waits
//! for bytes, the writer for room, the tick handler wakes everyone.
//! Two live-handle counters decide the edge semantics Linux carries:
//! an empty pipe with no writers reads EOF (a zero, not an errno),
//! a write onto a pipe with no readers is EPIPE plus the writer's own
//! SIGPIPE (the syscall layer delivers the signal). Handles count
//! themselves: `make` starts one of each, `Clone` bumps, `Drop` falls -
//! fork's descriptor copy and `dup`/`dup2`/`dup3` all ride `Clone`,
//! a closed descriptor's handle falls out of its table slot.

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use nivis_core::frame::sync::SpinLock;

use crate::sched;

/// The ring's capacity: 64 KiB, the Linux default pipe buffer.
const PIPE_CAP: usize = 65536;

/// Why a pipe call failed - the errno shapes the syscall layer maps.
pub enum PipeError {
    /// Every reader is gone: EPIPE, and SIGPIPE rides first.
    NoReaders,
}

/// What a read came back with: bytes, or the end of the stream.
pub enum PipeFlow {
    /// Bytes moved off the ring.
    Bytes(usize),
    /// The pipe is empty and no writer remains - read's zero.
    Eof,
}

struct Ring {
    /// Fixed-size ring: `buf` never reallocs, `head`/`len` chase.
    buf: Vec<u8>,
    /// Where the next read starts.
    head: usize,
    /// Bytes sitting in the ring.
    len: usize,
}

/// The shared state two (or more) handles look at.
struct Pipe {
    ring: SpinLock<Ring>,
    /// Live read handles; `make` starts it at one.
    readers: SpinLock<usize>,
    /// Live write handles; `make` starts it at one.
    writers: SpinLock<usize>,
}

impl Pipe {
    fn readable(&self) -> bool {
        let ring = self.ring.lock();
        ring.len > 0 || *self.writers.lock() == 0
    }

    fn writable(&self) -> bool {
        let ring = self.ring.lock();
        *self.readers.lock() > 0 && ring.len < PIPE_CAP
    }

    /// Blocks until bytes land, then moves as many as fit. Returns
    /// [`PipeFlow::Eof`] only on the true end: empty ring, no writers.
    fn read(&self, buf: &mut [u8]) -> PipeFlow {
        loop {
            {
                let mut ring = self.ring.lock();
                if ring.len > 0 {
                    let moved = ring.len.min(buf.len());
                    // One split at most: the ring is a slice with a
                    // wrap the head crosses, and `moved` never exceeds
                    // either side's reach.
                    let tail = PIPE_CAP - ring.head;
                    let first = moved.min(tail);
                    buf[..first].copy_from_slice(&ring.buf[ring.head..ring.head + first]);
                    let second = moved - first;
                    if second > 0 {
                        buf[first..moved].copy_from_slice(&ring.buf[..second]);
                    }
                    ring.head = (ring.head + moved) % PIPE_CAP;
                    ring.len -= moved;
                    return PipeFlow::Bytes(moved);
                }
            }
            if *self.writers.lock() == 0 {
                return PipeFlow::Eof;
            }
            sched::sleep_ticks(1);
        }
    }

    /// Blocks while the ring is full, then copies everything it can.
    /// The caller's chunk caps at [`TRANSFER_CAP`] upstream, so one
    /// pass through the ring always fits - but the loop keeps the
    /// shape honest for any caller.
    fn write(&self, bytes: &[u8]) -> Result<usize, PipeError> {
        let mut done = 0;
        loop {
            if *self.readers.lock() == 0 {
                return Err(PipeError::NoReaders);
            }
            let mut progress = 0;
            {
                let mut ring = self.ring.lock();
                let room = PIPE_CAP - ring.len;
                if room > 0 {
                    let moved = room.min(bytes.len() - done);
                    let at = (ring.head + ring.len) % PIPE_CAP;
                    let tail = PIPE_CAP - at;
                    let first = moved.min(tail);
                    ring.buf[at..at + first].copy_from_slice(&bytes[done..done + first]);
                    let second = moved - first;
                    if second > 0 {
                        ring.buf[..second].copy_from_slice(&bytes[done + first..done + moved]);
                    }
                    ring.len += moved;
                    progress = moved;
                }
            }
            done += progress;
            if done == bytes.len() {
                return Ok(done);
            }
            sched::sleep_ticks(1);
        }
    }
}

/// One end of a pipe, typed so `read` and `write` dispatch cannot mix
/// them. Cloning bumps the end's live counter, dropping falls it - the
/// fork copy and every dup ride the same two lines.
pub struct PipeReader {
    shared: Arc<Pipe>,
}

impl Clone for PipeReader {
    fn clone(&self) -> Self {
        *self.shared.readers.lock() += 1;
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl Drop for PipeReader {
    fn drop(&mut self) {
        *self.shared.readers.lock() -= 1;
    }
}

impl PipeReader {
    /// The read half's blocking read; EOF once every writer is gone.
    pub fn read(&self, buf: &mut [u8]) -> PipeFlow {
        self.shared.read(buf)
    }

    /// POLLIN's answer: bytes now, or the end of the stream.
    pub fn readable(&self) -> bool {
        self.shared.readable()
    }
}

pub struct PipeWriter {
    shared: Arc<Pipe>,
}

impl Clone for PipeWriter {
    fn clone(&self) -> Self {
        *self.shared.writers.lock() += 1;
        Self {
            shared: self.shared.clone(),
        }
    }
}

impl Drop for PipeWriter {
    fn drop(&mut self) {
        *self.shared.writers.lock() -= 1;
    }
}

impl PipeWriter {
    /// The write half's blocking write; [`PipeError::NoReaders`] once
    /// every reader is gone - the EPIPE shape.
    pub fn write(&self, bytes: &[u8]) -> Result<usize, PipeError> {
        self.shared.write(bytes)
    }

    /// POLLOUT's answer: room and someone to read it.
    pub fn writable(&self) -> bool {
        self.shared.writable()
    }
}

/// Makes a fresh pipe pair: one reader, one writer, an empty ring.
/// The allocation is the ring itself - 64 KiB off the heap, freed when
/// the last end drops.
pub fn make() -> (PipeReader, PipeWriter) {
    let shared = Arc::new(Pipe {
        ring: SpinLock::new(Ring {
            buf: vec![0u8; PIPE_CAP],
            head: 0,
            len: 0,
        }),
        readers: SpinLock::new(1),
        writers: SpinLock::new(1),
    });
    (
        PipeReader {
            shared: shared.clone(),
        },
        PipeWriter { shared },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The roundtrip the ktest checks live-side: write, read back,
    /// close the writer, read the EOF zero.
    #[test]
    fn roundtrip_then_eof() {
        let (reader, writer) = make();
        assert_eq!(writer.write(b"hello pipe"), Ok(10));
        let mut out = [0u8; 16];
        assert_eq!(reader.read(&mut out), PipeFlow::Bytes(10));
        assert_eq!(&out[..10], b"hello pipe");
        drop(writer);
        assert_eq!(reader.read(&mut out), PipeFlow::Eof);
    }

    /// Cloned handles keep the pipe alive; the last drop of each kind
    /// opens the edge semantics.
    #[test]
    fn cloned_handles_count_the_edges() {
        let (reader, writer) = make();
        let writer2 = writer.clone();
        drop(writer);
        // A writer remains, so an empty read blocks forever - checked
        // here by the counter, not by blocking.
        assert!(*reader.shared.writers.lock() > 0);
        drop(writer2);
        let mut out = [0u8; 4];
        assert_eq!(reader.read(&mut out), PipeFlow::Eof);
        drop(reader);
    }
}
