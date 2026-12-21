//! How much memory the file servers of a VM may use for what the guest knows.
//!
//! The guest decides when it forgets a file, and the server has to remember it as long. A
//! guest's kernel needs about 1.1 KiB for a file it knows, the server about 0.8 KiB with a
//! short name, more with long names and hard links. So a guest that knows very many files
//! usually runs out of memory before the server does; a share with many long names can
//! reach the limit first. It has one budget for all shares, as a process has one VM.

use std::io;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// Also for a VM with less memory than that.
const AT_LEAST: usize = 512 << 20;

// What an inode, one of its names and an open file cost beside their own data: in maps and
// for the allocator. Measured with 10,000 files.
pub(super) const INODE: usize = 236;
const NAME: usize = 290;
pub(super) const HANDLE: usize = 232;

/// What a name costs, here and in `Told`.
pub(super) fn name(len: usize) -> usize {
    NAME + 2 * len
}

#[derive(Debug)]
pub(super) struct Budget {
    used: AtomicUsize,
    limit: AtomicUsize,
    said: AtomicBool,
}

pub(super) static VM: Budget = Budget::new();

impl Budget {
    pub(super) const fn new() -> Self {
        Budget {
            used: AtomicUsize::new(0),
            limit: AtomicUsize::new(AT_LEAST),
            said: AtomicBool::new(false),
        }
    }

    /// The VM has this much memory.
    pub(super) fn for_memory(&self, bytes: u64) {
        let limit = usize::try_from(bytes).unwrap_or(usize::MAX);
        self.limit.store(limit.max(AT_LEAST), Ordering::Relaxed);
    }

    /// Room for something that takes `bytes`, for as long as the result lives.
    pub(super) fn take(&'static self, bytes: usize) -> io::Result<Charge> {
        self.check(bytes)?;
        Ok(self.count(bytes))
    }

    /// Whether `take` would find room.
    pub(super) fn check(&self, bytes: usize) -> io::Result<()> {
        let limit = self.limit.load(Ordering::Relaxed);
        if self.used.load(Ordering::Relaxed).saturating_add(bytes) > limit {
            if !self.said.swap(true, Ordering::Relaxed) {
                warn!("Fs: the guest keeps more files than fit in {limit} bytes; no more for now");
            }
            return Err(io::Error::from_raw_os_error(libc::ENOMEM));
        }
        Ok(())
    }

    /// For what takes the place of something that has its room.
    pub(super) fn count(&'static self, bytes: usize) -> Charge {
        self.used.fetch_add(bytes, Ordering::Relaxed);
        Charge {
            bytes,
            budget: self,
        }
    }
}

/// Gives the room back when it is dropped.
#[derive(Debug)]
pub(super) struct Charge {
    bytes: usize,
    budget: &'static Budget,
}

impl Drop for Charge {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

#[cfg(test)]
impl Budget {
    pub(super) fn with_limit(limit: usize) -> &'static Self {
        let budget = Budget::new();
        budget.limit.store(limit, Ordering::Relaxed);
        Box::leak(Box::new(budget))
    }

    pub(super) fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_dropped_makes_room() {
        let b = Budget::with_limit(100);
        let first = b.take(60).unwrap();
        assert_eq!(b.take(41).unwrap_err().raw_os_error(), Some(libc::ENOMEM));
        let second = b.take(40).unwrap();
        assert_eq!(b.used(), 100);
        drop(first);
        let third = b.count(200);
        assert!(b.take(1).is_err() && b.take(usize::MAX).is_err());
        drop((second, third));
        assert_eq!(b.used(), 0);
        assert!(b.take(100).is_ok());
    }

    #[test]
    fn it_is_the_memory_of_the_vm() {
        let b = Budget::with_limit(0);
        let limit = |bytes| {
            b.for_memory(bytes);
            b.limit.load(Ordering::Relaxed)
        };
        assert_eq!(limit(256 << 20), 512 << 20);
        assert_eq!(limit(4 << 30), 4 << 30);
    }
}
