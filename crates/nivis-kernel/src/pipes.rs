use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use nivis_core::frame::sync::SpinLock;

use crate::sched;

const PIPE_CAP: usize = 65536;

pub enum PipeError {
    NoReaders,
}

pub enum PipeFlow {
    Bytes(usize),
    Eof,
}

struct Ring {
    buf: Vec<u8>,
    head: usize,
    len: usize,
}

struct Pipe {
    ring: SpinLock<Ring>,
    readers: SpinLock<usize>,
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

    fn read(&self, buf: &mut [u8]) -> PipeFlow {
        loop {
            {
                let mut ring = self.ring.lock();
                if ring.len > 0 {
                    let moved = ring.len.min(buf.len());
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
    pub fn read(&self, buf: &mut [u8]) -> PipeFlow {
        self.shared.read(buf)
    }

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
    pub fn write(&self, bytes: &[u8]) -> Result<usize, PipeError> {
        self.shared.write(bytes)
    }

    pub fn writable(&self) -> bool {
        self.shared.writable()
    }
}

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

    #[test]
    fn cloned_handles_count_the_edges() {
        let (reader, writer) = make();
        let writer2 = writer.clone();
        drop(writer);
        assert!(*reader.shared.writers.lock() > 0);
        drop(writer2);
        let mut out = [0u8; 4];
        assert_eq!(reader.read(&mut out), PipeFlow::Eof);
        drop(reader);
    }
}
