//! File activity records for nanosandbox's activity monitoring (design §6.5).
//!
//! When a socket was handed over with `krun_set_fs_audit_fd`, every virtiofs
//! share sends one datagram per `open`, `create`, `mkdir`, `mknod`, `unlink`,
//! `rmdir`, `rename`, `symlink`, `link`, `setattr` and `release`, attributed
//! with the ids from the FUSE request header. Sends are non-blocking: a record
//! that does not fit is counted and the count travels in the next one, so the
//! guest is never stalled. One record per datagram, so concurrent workers
//! cannot interleave partial records.
//!
//! Datagram (all integers little-endian):
//! `b"KFA1"`, op u8, result i32 (0 or a positive errno), tid u32 (the FUSE
//! header's id: the calling thread, 0 for kernel writeback), uid u32,
//! gid u32, flags u32, lost u64 (records dropped since the last one sent),
//! bytes u64 (written through the handle, `release` only), tag (u8 length +
//! bytes), path (u16 length + bytes), path2 (u16 length + bytes: the rename
//! target, link name or symlink target).
//!
//! Paths are relative to the share root ("/x/y"). They are rebuilt from the
//! names the guest looked up; an inode never seen in a lookup is reported as
//! "?/<inode>".

use std::collections::HashMap;
use std::ffi::CStr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::Mutex;

use super::filesystem::Context;
use super::fuse::ROOT_ID;

const MAGIC: &[u8; 4] = b"KFA1";
const MAX_NODES: usize = 1 << 20;
const MAX_DEPTH: usize = 256;
const MAX_PATH: usize = 4096;

static AUDIT_FD: AtomicI32 = AtomicI32::new(-1);

/// Hands the socket to every virtiofs share that starts afterwards (each
/// takes a duplicate). Takes ownership.
pub fn set_fd(fd: RawFd) {
    let old = AUDIT_FD.swap(fd, Ordering::SeqCst);
    if old >= 0 {
        // SAFETY: ownership of `old` was given to us and nobody took it.
        drop(unsafe { OwnedFd::from_raw_fd(old) });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Op {
    Open = 1,
    Create = 2,
    Mkdir = 3,
    Unlink = 4,
    Rmdir = 5,
    Rename = 6,
    Symlink = 7,
    Link = 8,
    Setattr = 9,
    Release = 10,
    Mknod = 11,
}

#[derive(Default)]
struct PathMap {
    node: HashMap<u64, (u64, Vec<u8>)>,
    name: HashMap<(u64, Vec<u8>), u64>,
}

impl PathMap {
    fn learn(&mut self, parent: u64, name: &[u8], child: u64) {
        if child == ROOT_ID || (self.node.len() >= MAX_NODES && !self.node.contains_key(&child)) {
            return;
        }
        if let Some(old) = self.node.insert(child, (parent, name.to_vec())) {
            self.name.remove(&old);
        }
        self.name.insert((parent, name.to_vec()), child);
    }

    fn unlearn(&mut self, parent: u64, name: &[u8]) {
        if let Some(child) = self.name.remove(&(parent, name.to_vec())) {
            self.node.remove(&child);
        }
    }

    fn rename(&mut self, from: (u64, &[u8]), to: (u64, &[u8])) {
        self.unlearn(to.0, to.1);
        if let Some(child) = self.name.remove(&(from.0, from.1.to_vec())) {
            self.learn(to.0, to.1, child);
        }
    }

    fn path(&self, inode: u64) -> Vec<u8> {
        let mut parts: Vec<&[u8]> = Vec::new();
        let mut cur = inode;
        let mut root = cur == ROOT_ID;
        for _ in 0..MAX_DEPTH {
            if cur == ROOT_ID {
                root = true;
                break;
            }
            match self.node.get(&cur) {
                Some((p, n)) => {
                    parts.push(n);
                    cur = *p;
                }
                None => break,
            }
        }
        let mut out = if root {
            Vec::new()
        } else {
            format!("?/{cur}").into_bytes()
        };
        for p in parts.iter().rev() {
            out.push(b'/');
            out.extend_from_slice(p);
        }
        if out.is_empty() {
            out.push(b'/');
        }
        out.truncate(MAX_PATH);
        out
    }
}

/// One share's audit state.
pub struct FsAudit {
    fd: OwnedFd,
    tag: Vec<u8>,
    paths: Mutex<PathMap>,
    written: Mutex<HashMap<u64, u64>>,
    lost: AtomicU64,
}

impl FsAudit {
    /// A copy of the socket given to `set_fd`, for the share `tag`.
    pub fn for_share(tag: &str) -> Option<Self> {
        let fd = AUDIT_FD.load(Ordering::SeqCst);
        if fd < 0 {
            return None;
        }
        // SAFETY: plain fcntl/setsockopt calls; the duplicate is owned below.
        let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup < 0 {
            return None;
        }
        unsafe {
            let flags = libc::fcntl(dup, libc::F_GETFL);
            libc::fcntl(dup, libc::F_SETFL, flags | libc::O_NONBLOCK);
            let size: libc::c_int = 1 << 20;
            libc::setsockopt(
                dup,
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&size as *const libc::c_int).cast(),
                std::mem::size_of_val(&size) as libc::socklen_t,
            );
        }
        Some(Self {
            // SAFETY: `dup` is a fresh descriptor nobody else owns.
            fd: unsafe { OwnedFd::from_raw_fd(dup) },
            tag: tag.as_bytes().iter().copied().take(255).collect(),
            paths: Mutex::new(PathMap::default()),
            written: Mutex::new(HashMap::new()),
            lost: AtomicU64::new(0),
        })
    }

    pub fn learn(&self, parent: u64, name: &[u8], child: u64) {
        self.paths.lock().unwrap().learn(parent, name, child);
    }

    pub fn path(&self, inode: u64) -> Vec<u8> {
        self.paths.lock().unwrap().path(inode)
    }

    pub fn child_path(&self, parent: u64, name: &CStr) -> Vec<u8> {
        let mut p = self.path(parent);
        if p != b"/" {
            p.push(b'/');
        }
        p.extend_from_slice(name.to_bytes());
        p.truncate(MAX_PATH);
        p
    }

    pub fn removed(&self, parent: u64, name: &CStr) {
        self.paths.lock().unwrap().unlearn(parent, name.to_bytes());
    }

    pub fn renamed(&self, olddir: u64, oldname: &CStr, newdir: u64, newname: &CStr) {
        self.paths
            .lock()
            .unwrap()
            .rename((olddir, oldname.to_bytes()), (newdir, newname.to_bytes()));
    }

    pub fn wrote(&self, handle: u64, bytes: usize) {
        *self.written.lock().unwrap().entry(handle).or_default() += bytes as u64;
    }

    pub fn take_written(&self, handle: u64) -> u64 {
        self.written.lock().unwrap().remove(&handle).unwrap_or(0)
    }

    /// Send one record; never blocks.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        op: Op,
        ctx: &Context,
        path: &[u8],
        path2: &[u8],
        flags: u32,
        result: &std::io::Result<()>,
        bytes: u64,
    ) {
        let errno = match result {
            Ok(()) => 0,
            Err(e) => e.raw_os_error().unwrap_or(libc::EIO),
        };
        let lost = self.lost.swap(0, Ordering::Relaxed);
        let rec = encode(op, errno, ctx, flags, lost, bytes, &self.tag, path, path2);
        // SAFETY: send on an owned socket with a valid buffer.
        let n = unsafe {
            libc::send(
                self.fd.as_raw_fd(),
                rec.as_ptr().cast(),
                rec.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n < 0 {
            self.lost.fetch_add(lost + 1, Ordering::Relaxed);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn encode(
    op: Op,
    errno: i32,
    ctx: &Context,
    flags: u32,
    lost: u64,
    bytes: u64,
    tag: &[u8],
    path: &[u8],
    path2: &[u8],
) -> Vec<u8> {
    let path = &path[..path.len().min(MAX_PATH)];
    let path2 = &path2[..path2.len().min(MAX_PATH)];
    let mut r = Vec::with_capacity(48 + tag.len() + path.len() + path2.len());
    r.extend_from_slice(MAGIC);
    r.push(op as u8);
    r.extend_from_slice(&errno.to_le_bytes());
    r.extend_from_slice(&(ctx.pid as u32).to_le_bytes());
    r.extend_from_slice(&(ctx.uid as u32).to_le_bytes());
    r.extend_from_slice(&(ctx.gid as u32).to_le_bytes());
    r.extend_from_slice(&flags.to_le_bytes());
    r.extend_from_slice(&lost.to_le_bytes());
    r.extend_from_slice(&bytes.to_le_bytes());
    r.push(tag.len() as u8);
    r.extend_from_slice(tag);
    r.extend_from_slice(&(path.len() as u16).to_le_bytes());
    r.extend_from_slice(path);
    r.extend_from_slice(&(path2.len() as u16).to_le_bytes());
    r.extend_from_slice(path2);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_follow_lookups_renames_and_removals() {
        let mut m = PathMap::default();
        m.learn(ROOT_ID, b"work", 10);
        m.learn(10, b"a.txt", 11);
        assert_eq!(m.path(11), b"/work/a.txt");
        assert_eq!(m.path(ROOT_ID), b"/");
        m.rename((10, b"a.txt"), (ROOT_ID, b"b.txt"));
        assert_eq!(m.path(11), b"/b.txt");
        m.unlearn(ROOT_ID, b"b.txt");
        assert_eq!(m.path(11), b"?/11");
        // A cycle from a confused guest terminates.
        m.learn(20, b"x", 21);
        m.learn(21, b"y", 20);
        assert!(m.path(20).len() < 4 * MAX_DEPTH);
    }

    #[test]
    fn record_layout() {
        let ctx = Context {
            uid: 1000,
            gid: 1000,
            pid: 42,
        };
        let r = encode(Op::Rename, 0, &ctx, 0, 3, 0, b"rootfs", b"/a", b"/b");
        assert_eq!(&r[..4], MAGIC);
        assert_eq!(r[4], Op::Rename as u8);
        assert_eq!(u32::from_le_bytes(r[9..13].try_into().unwrap()), 42);
        assert_eq!(u64::from_le_bytes(r[25..33].try_into().unwrap()), 3);
        assert_eq!(r[41], 6);
        assert_eq!(&r[42..48], b"rootfs");
        assert_eq!(u16::from_le_bytes([r[48], r[49]]), 2);
        assert_eq!(&r[50..52], b"/a");
        assert_eq!(&r[54..56], b"/b");
    }
}
