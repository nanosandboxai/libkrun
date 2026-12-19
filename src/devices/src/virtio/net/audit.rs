//! Copies the start of every Ethernet frame to a datagram socket so the host can
//! record network metadata. It can never delay or change guest traffic: sends are
//! non-blocking, and records that do not fit are dropped and counted.
//!
//! Datagram: `b"KNA1"`, dropped records since start (u64 LE), then records of
//! `direction (0 = from guest, 1 = to guest), 0, kept length (u16 LE), frame
//! length (u32 LE), kept bytes`.
//!
//! Whole frames are kept for anything but TCP and UDP bulk data: DNS, and the
//! first bytes a guest sends on a TCP connection (TLS ClientHello, HTTP request
//! line). Everything else is cut to its headers.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

const MAGIC: &[u8; 4] = b"KNA1";
const PREFIX: usize = 12;
/// One datagram. Also the largest kept frame, with room for the headers.
const CAPACITY: usize = 16 * 1024;
const HEADERS: usize = 96;
const MAX_KEPT: usize = 2048;
/// Payload bytes kept whole at the start of each guest TCP stream.
const STREAM_START: u16 = 4096;
const SLOTS: usize = 1024;
pub(super) const FLUSH_AFTER: Duration = Duration::from_millis(5);

static AUDIT_FD: AtomicI32 = AtomicI32::new(-1);

/// Hands the socket to the next network device that starts. Takes ownership.
pub fn set_fd(fd: RawFd) {
    let old = AUDIT_FD.swap(fd, Ordering::SeqCst);
    if old >= 0 {
        // SAFETY: ownership of `old` was given to us and nobody took it.
        drop(unsafe { OwnedFd::from_raw_fd(old) });
    }
}

pub(super) struct NetAudit {
    fd: OwnedFd,
    buf: Vec<u8>,
    records: u64,
    dropped: u64,
    first: Option<Instant>,
    /// Remaining stream-start budget by guest port; collisions only change how
    /// much is kept.
    budget: Box<[u16; SLOTS]>,
}

impl NetAudit {
    pub(super) fn take() -> Option<Self> {
        let fd = AUDIT_FD.swap(-1, Ordering::SeqCst);
        // SAFETY: `set_fd` received ownership and the swap hands it to us once.
        (fd >= 0).then(|| Self::new(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    fn new(fd: OwnedFd) -> Self {
        // A full socket must never stall the guest's network. The reader has to
        // raise SO_RCVBUF: the macOS default (4 KiB) is smaller than a datagram.
        // SAFETY: plain fcntl calls on an owned fd.
        unsafe {
            let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
            libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            let size = CAPACITY as libc::c_int * 2;
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of_val(&size) as libc::socklen_t,
            );
        }
        let mut a = Self {
            fd,
            buf: Vec::with_capacity(CAPACITY),
            records: 0,
            dropped: 0,
            first: None,
            budget: Box::new([0; SLOTS]),
        };
        a.reset();
        a
    }

    fn reset(&mut self) {
        self.buf.clear();
        self.buf.extend_from_slice(MAGIC);
        self.buf.extend_from_slice(&self.dropped.to_le_bytes());
        self.records = 0;
        self.first = None;
    }

    pub(super) fn frame(&mut self, to_guest: bool, frame: &[u8]) {
        let keep = self.keep(to_guest, frame).min(MAX_KEPT);
        if self.buf.len() + 8 + keep > CAPACITY {
            self.flush();
        }
        self.buf.extend_from_slice(&[to_guest as u8, 0]);
        self.buf.extend_from_slice(&(keep as u16).to_le_bytes());
        self.buf
            .extend_from_slice(&(frame.len() as u32).to_le_bytes());
        self.buf.extend_from_slice(&frame[..keep]);
        self.records += 1;
        if self.first.is_none() {
            self.first = Some(Instant::now());
        }
    }

    pub(super) fn pending(&self) -> bool {
        self.first.is_some()
    }

    pub(super) fn flush_if_due(&mut self) {
        if self.first.is_some_and(|t| t.elapsed() >= FLUSH_AFTER) {
            self.flush();
        }
    }

    pub(super) fn flush(&mut self) {
        if self.records == 0 {
            return;
        }
        // SAFETY: the buffer is valid for its length; the fd is owned.
        let sent = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                self.buf.as_ptr().cast(),
                self.buf.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if sent < 0 {
            self.dropped += self.records;
        }
        self.reset();
    }

    /// How many bytes of the frame to keep.
    fn keep(&mut self, to_guest: bool, f: &[u8]) -> usize {
        let cut = f.len().min(HEADERS);
        // Not IPv4 (ARP, IPv6): rare on this network, and the host wants to see it.
        if f.len() < 34 || f[12..14] != [0x08, 0x00] {
            return f.len().min(256);
        }
        let l4 = 14 + (f[14] & 0x0f) as usize * 4;
        let port = |at: usize| f.get(at..at + 2).map(|p| u16::from_be_bytes([p[0], p[1]]));
        match f[23] {
            17 if port(l4) == Some(53) || port(l4 + 2) == Some(53) => f.len(),
            6 if !to_guest => {
                let (Some(src), Some(&off), Some(&flags)) =
                    (port(l4), f.get(l4 + 12), f.get(l4 + 13))
                else {
                    return f.len();
                };
                let left = &mut self.budget[src as usize % SLOTS];
                if flags & 0x02 != 0 {
                    *left = STREAM_START;
                }
                let payload = f.len().saturating_sub(l4 + (off >> 4) as usize * 4);
                if payload == 0 || *left == 0 {
                    return cut;
                }
                *left = left.saturating_sub(payload.min(u16::MAX as usize) as u16);
                f.len()
            }
            _ => cut,
        }
    }
}

impl Drop for NetAudit {
    fn drop(&mut self) {
        self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;

    fn tcp(flags: u8, payload: usize) -> Vec<u8> {
        let mut f = vec![0u8; 54 + payload];
        f[12] = 0x08;
        f[14] = 0x45;
        f[23] = 6;
        f[34..36].copy_from_slice(&40000u16.to_be_bytes());
        f[46] = 0x50;
        f[47] = flags;
        f
    }

    #[test]
    fn keeps_stream_starts_and_cuts_bulk() {
        let (a, _b) = UnixDatagram::pair().unwrap();
        let mut n = NetAudit::new(a.into());
        assert_eq!(n.keep(false, &tcp(2, 0)), 54);
        assert_eq!(n.keep(false, &tcp(0x10, 1400)), 1454);
        assert_eq!(n.keep(false, &tcp(0x10, 1400)), 1454);
        assert_eq!(n.keep(false, &tcp(0x10, 1400)), 1454);
        assert_eq!(n.keep(false, &tcp(0x10, 1400)), HEADERS);
        assert_eq!(n.keep(true, &tcp(0x10, 1400)), HEADERS);
        for len in 0..60 {
            n.keep(false, &tcp(0x10, 0)[..len.min(54)]); // never panics
        }
    }

    #[test]
    fn a_stalled_reader_only_costs_records() {
        let (a, b) = UnixDatagram::pair().unwrap();
        let size: libc::c_int = 256 * 1024;
        // SAFETY: valid option pointer and length.
        unsafe {
            libc::setsockopt(
                b.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&size as *const libc::c_int).cast(),
                4,
            );
        }
        b.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut n = NetAudit::new(a.into());
        for _ in 0..100_000 {
            n.frame(true, &tcp(0x10, 1400));
        }
        n.flush();
        assert!(n.dropped > 0);
        let mut buf = vec![0; 65536];
        let len = b.recv(&mut buf).unwrap();
        assert!(buf.starts_with(MAGIC) && len > PREFIX && len <= CAPACITY);
    }

    #[test]
    fn a_vanished_reader_is_harmless() {
        let (a, b) = UnixDatagram::pair().unwrap();
        drop(b);
        let mut n = NetAudit::new(a.into());
        n.frame(false, &tcp(2, 0));
        n.flush();
        assert_eq!(n.dropped, 1);
    }
}
