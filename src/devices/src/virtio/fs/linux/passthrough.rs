// Copyright 2019 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::collections::btree_map;
use std::collections::BTreeMap;
use std::convert::TryInto;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io;
use std::mem::{self, size_of, MaybeUninit};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use caps::{has_cap, CapSet, Capability};
use nix::request_code_read;

use vm_memory::ByteValued;

use super::super::budget::{self, Budget, Charge};
use super::super::filesystem::{
    Context, DirEntry, Entry, ExportTable, Extensions, FileSystem, FsOptions, GetxattrReply,
    ListxattrReply, OpenOptions, SetattrValid, ZeroCopyReader, ZeroCopyWriter,
};
use super::super::fuse;
use super::super::inode_alloc::InodeAllocator;
use super::super::multikey::MultikeyBTreeMap;
use super::super::place::{is_below, ANY_AGE, STEPS};
use super::super::stale::{Answer, Kind, Names, Request, SentBack, Size, Told, Version};
use super::super::window;

const CURRENT_DIR_CSTR: &[u8] = b".\0";
const PARENT_DIR_CSTR: &[u8] = b"..\0";
const EMPTY_CSTR: &[u8] = b"\0";
const PROC_CSTR: &[u8] = b"/proc/self/fd\0";

type Inode = u64;
type Handle = u64;

#[derive(Clone, Copy, PartialOrd, Ord, PartialEq, Eq)]
struct InodeAltKey {
    ino: libc::ino64_t,
    dev: libc::dev_t,
    mnt_id: u64,
}

struct InodeData {
    inode: Inode,
    // Most of these aren't actually files but ¯\_(ツ)_/¯.
    file: File,
    // The file type (`S_IFMT`) on the host. An inode keeps it.
    kind: libc::mode_t,
    dev: u64,
    mnt_id: u64,
    refcount: AtomicU64,
    told: Told,
    /// How many handles the guest has open.
    open: AtomicU64,
    _room: Charge,
}

struct HandleData {
    inode: Inode,
    file: RwLock<File>,
    append_only: bool,
    exported: AtomicBool,
    _room: Charge,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Default)]
struct LinuxDirent64 {
    d_ino: libc::ino64_t,
    d_off: libc::off64_t,
    d_reclen: libc::c_ushort,
    d_ty: libc::c_uchar,
}
unsafe impl ByteValued for LinuxDirent64 {}

macro_rules! scoped_cred {
    ($name:ident, $ty:ty, $syscall_nr:expr_2021, $get_current:expr_2021) => {
        #[derive(Debug)]
        struct $name {
            old: $ty,
        }

        impl $name {
            // Changes the effective uid/gid of the current thread to `val`.  Changes
            // the thread's credentials back to the previous value when the returned
            // struct is dropped.
            fn new(val: $ty) -> io::Result<Option<$name>> {
                // We want credential changes to be per-thread because otherwise
                // we might interfere with operations being carried out on other
                // threads with different uids/gids.  However, posix requires that
                // all threads in a process share the same credentials.  To do this
                // libc uses signals to ensure that when one thread changes its
                // credentials the other threads do the same thing.
                //
                // So instead we invoke the syscall directly in order to get around
                // this limitation.  Another option is to use the setfsuid and
                // setfsgid systems calls.   However since those calls have no way to
                // return an error, it's preferable to do this instead.

                // Remember the current effective id so Drop can restore it.
                // Restoring a hardcoded 0 instead is wrong when the server
                // runs as an unprivileged user granted CAP_SETUID/CAP_SETGID:
                // the first Drop parks the thread at euid 0, the next switch
                // to a non-zero uid then clears the thread's effective
                // capability set (see capabilities(7), "Effect of user ID
                // changes on capabilities"), and the restore after that fails
                // with EPERM -- leaving the worker thread stuck with the guest
                // uid's credentials for every subsequent request.
                let old = unsafe { $get_current() } as $ty;

                // This call is safe because it doesn't modify any memory and we
                // check the return value.
                let res = unsafe { libc::syscall($syscall_nr, -1, val, -1) };
                if res == 0 {
                    Ok(Some($name { old }))
                } else {
                    Err(io::Error::last_os_error())
                }
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                let res = unsafe { libc::syscall($syscall_nr, -1, self.old, -1) };
                if res < 0 {
                    error!(
                        "failed to restore credentials: {}",
                        io::Error::last_os_error(),
                    );
                }
            }
        }
    };
}
scoped_cred!(ScopedUid, libc::uid_t, libc::SYS_setresuid, libc::geteuid);
scoped_cred!(ScopedGid, libc::gid_t, libc::SYS_setresgid, libc::getegid);

#[must_use]
pub struct ScopedCaps {
    cap: Capability,
}

impl ScopedCaps {
    fn new(cap: Capability) -> io::Result<Option<Self>> {
        if has_cap(None, CapSet::Effective, cap).map_err(|e| {
            error!("couldn't check {cap:?} capability: {e}");
            einval()
        })? {
            caps::drop(None, CapSet::Effective, cap).map_err(|e| {
                error!("couldn't drop {cap:?} capability: {e}");
                einval()
            })?;
            Ok(Some(Self { cap }))
        } else {
            Ok(None)
        }
    }
}

impl Drop for ScopedCaps {
    fn drop(&mut self) {
        caps::raise(None, CapSet::Effective, self.cap)
            .unwrap_or_else(|e| panic!("couldn't restore {:?} capability: {e}", self.cap));
    }
}

pub fn drop_effective_cap(cap: Capability) -> io::Result<Option<ScopedCaps>> {
    ScopedCaps::new(cap)
}

fn ebadf() -> io::Error {
    io::Error::from_raw_os_error(libc::EBADF)
}

fn einval() -> io::Error {
    io::Error::from_raw_os_error(libc::EINVAL)
}

/// For a name in a listing of which nothing more is said.
fn no_entry() -> Entry {
    Entry {
        inode: 0,
        generation: 0,
        // Safe because zeroed is a value of it, and the guest ignores it.
        attr: unsafe { std::mem::zeroed() },
        attr_flags: 0,
        attr_timeout: Duration::ZERO,
        entry_timeout: Duration::ZERO,
    }
}

fn version(st: &libc::stat64) -> Version {
    Version {
        size: st.st_size,
        mtime: st.st_mtime,
        mtime_nsec: st.st_mtime_nsec,
    }
}

/// The last eighth of the descriptors this process may have, at most 1024.
fn first_for_handles() -> RawFd {
    let mut limit = MaybeUninit::<libc::rlimit>::zeroed();
    // Safe because the kernel only writes to `limit`, and zeroed is a value of it.
    let limit = unsafe {
        libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr());
        limit.assume_init().rlim_cur
    };
    RawFd::try_from(limit - (limit / 8).min(1024)).unwrap_or(RawFd::MAX)
}

fn stat(f: &File) -> io::Result<libc::stat64> {
    stat_with(f, 0)
}

/// What the kernel knows, without asking a server: on a network file system it would have
/// to write back everything first. The time may then be another later,
/// which costs an ESTALE.
fn stat_cached(f: &File) -> io::Result<libc::stat64> {
    const AT_STATX_DONT_SYNC: libc::c_int = 0x4000;
    stat_with(f, AT_STATX_DONT_SYNC)
}

fn stat_with(f: &File, flags: libc::c_int) -> io::Result<libc::stat64> {
    let mut st = MaybeUninit::<libc::stat64>::zeroed();

    // Safe because this is a constant value and a valid C string.
    let pathname = unsafe { CStr::from_bytes_with_nul_unchecked(EMPTY_CSTR) };

    // Safe because the kernel will only write data in `st` and we check the return
    // value.
    let res = unsafe {
        libc::fstatat64(
            f.as_raw_fd(),
            pathname.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW | flags,
        )
    };
    if res >= 0 {
        // Safe because the kernel guarantees that the struct is now fully initialized.
        Ok(unsafe { st.assume_init() })
    } else {
        Err(io::Error::last_os_error())
    }
}

fn statx(f: &File) -> io::Result<(libc::stat64, u64)> {
    let mut stx = MaybeUninit::<libc::statx>::zeroed();

    // Safe because this is a constant value and a valid C string.
    let pathname = unsafe { CStr::from_bytes_with_nul_unchecked(EMPTY_CSTR) };

    // Safe because the kernel will only write data in `st` and we check the return
    // value.
    let res = unsafe {
        libc::statx(
            f.as_raw_fd(),
            pathname.as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_BASIC_STATS | libc::STATX_MNT_ID,
            stx.as_mut_ptr(),
        )
    };
    if res >= 0 {
        // Safe because the kernel guarantees that the struct is now fully initialized.
        let stx = unsafe { stx.assume_init() };

        // Unfortunately, we cannot use an initializer to create the stat64 object,
        // because it may contain padding and reserved fields (depending on the
        // architecture), and it does not implement the Default trait.
        // So we take a zeroed struct and set what we can. (Zero in all fields is
        // wrong, but safe.)
        let mut st = unsafe { MaybeUninit::<libc::stat64>::zeroed().assume_init() };

        st.st_dev = libc::makedev(stx.stx_dev_major, stx.stx_dev_minor);
        st.st_ino = stx.stx_ino;
        st.st_mode = stx.stx_mode as _;
        st.st_nlink = stx.stx_nlink as _;
        st.st_uid = stx.stx_uid;
        st.st_gid = stx.stx_gid;
        st.st_rdev = libc::makedev(stx.stx_rdev_major, stx.stx_rdev_minor);
        st.st_size = stx.stx_size as _;
        st.st_blksize = stx.stx_blksize as _;
        st.st_blocks = stx.stx_blocks as _;
        st.st_atime = stx.stx_atime.tv_sec;
        st.st_atime_nsec = stx.stx_atime.tv_nsec as _;
        st.st_mtime = stx.stx_mtime.tv_sec;
        st.st_mtime_nsec = stx.stx_mtime.tv_nsec as _;
        st.st_ctime = stx.stx_ctime.tv_sec;
        st.st_ctime_nsec = stx.stx_ctime.tv_nsec as _;
        Ok((st, stx.stx_mnt_id))
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Ownership kept for the guest by a file server that cannot change the owner of a host file
/// (no `CAP_CHOWN`, the server runs as an unprivileged host user): the guest's owner, group and
/// mode of a regular file or folder, as `uid:gid:mode` (decimal, decimal, octal; `x` = not kept),
/// in the same extended attribute and format the macOS server uses, and that the runtime writes
/// for the files of an image. Not for symlinks: Linux keeps no `user.*` attributes on them.
const OVERRIDE_KEY: &[u8] = b"user.containers.override_stat\0";

/// The guest's owner, group and mode as an override keeps them; `None`: not kept.
type Override = (Option<u32>, Option<u32>, Option<u32>);

/// The parts of an override value, `None` for a part that is `x` or missing. A value that is
/// no override at all (a part that is neither `x` nor a number, more than three parts) is
/// `None`: the server does not guess what such a value says about the owner.
fn parse_override(buf: &[u8]) -> Option<Override> {
    let buf = buf.strip_suffix(b"\0").unwrap_or(buf);
    let mut items = buf.split(|c| *c == b':');
    let mut part = |radix| -> Option<Option<u32>> {
        match items.next() {
            None | Some(b"x") => Some(None),
            Some(v) => std::str::from_utf8(v)
                .ok()
                .and_then(|v| u32::from_str_radix(v, radix).ok())
                .map(Some),
        }
    };
    let o = (part(10)?, part(10)?, part(8)?);
    items.next().is_none().then_some(o)
}

/// An override value of `parse_override`'s form.
fn format_override(uid: Option<u32>, gid: Option<u32>, mode: Option<u32>) -> String {
    let dec = |v: Option<u32>| v.map_or("x".to_string(), |v| v.to_string());
    let oct = mode.map_or("x".to_string(), |m| format!("0{m:o}"));
    format!("{}:{}:{oct}", dec(uid), dec(gid))
}

/// `st` as the guest sees it under an override: the owner and group it names, and its mode
/// (permission bits, or the whole mode when it carries a file type).
fn apply_override(st: &mut libc::stat64, o: Override) {
    if let Some(uid) = o.0 {
        st.st_uid = uid;
    }
    if let Some(gid) = o.1 {
        st.st_gid = gid;
    }
    if let Some(mode) = o.2 {
        st.st_mode = if mode & libc::S_IFMT == 0 {
            (st.st_mode & libc::S_IFMT) | (mode & !libc::S_IFMT)
        } else {
            mode
        };
    }
}

/// The override of the file or folder open as `f` (not `O_PATH`): `None` when it has none.
/// Only "no such attribute" means none (and "no `user.*` attributes here", for a file system
/// mounted below the share that keeps none); any other failure, and a value that is no
/// override, is an error, so that the guest is never shown the host's owner by mistake.
fn read_override(f: &File) -> io::Result<Option<Override>> {
    let mut buf = [0u8; 64];
    // Safe because this only writes into `buf`, at most its length.
    let n = unsafe {
        libc::fgetxattr(
            f.as_raw_fd(),
            OVERRIDE_KEY.as_ptr() as *const libc::c_char,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
        )
    };
    if n >= 0 {
        return parse_override(&buf[..n as usize])
            .map(Some)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EIO));
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::ENODATA) | Some(libc::ENOTSUP) => Ok(None),
        // Longer than any override.
        Some(libc::ERANGE) => Err(io::Error::from_raw_os_error(libc::EIO)),
        _ => Err(e),
    }
}

/// Write the override of the file or folder open as `f` (not `O_PATH`).
fn write_override(f: &File, value: &str) -> io::Result<()> {
    // Safe because this only reads `value` and we check the return value.
    let res = unsafe {
        libc::fsetxattr(
            f.as_raw_fd(),
            OVERRIDE_KEY.as_ptr() as *const libc::c_char,
            value.as_ptr() as *const libc::c_void,
            value.len(),
            0,
        )
    };
    if res == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Remove the override of the file or folder open as `f` (not `O_PATH`), if it has one.
fn remove_override(f: &File) -> io::Result<()> {
    // Safe because this doesn't modify any memory and we check the return value.
    let res =
        unsafe { libc::fremovexattr(f.as_raw_fd(), OVERRIDE_KEY.as_ptr() as *const libc::c_char) };
    if res == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::ENODATA) => Ok(()),
        _ => Err(e),
    }
}

/// The host mode of a regular file or folder whose guest mode is `mode` (permission bits)
/// when the guest's mode is kept in its override: the server's own access as the owner (read
/// and write, and search for a folder), as the macOS server keeps them. The guest's kernel
/// checks the guest's mode (virtiofs mounts with `default_permissions`); the host's bits only
/// have to let the server do what the guest was allowed (overlayfs makes its work folder with
/// mode 0, for one). setuid, setgid and sticky bits never reach the host: a setuid binary of
/// the guest's root is no setuid binary of the host user. On a share that is the guest's root
/// file system (`strict`) that is all the host gets; any other share (a project folder the
/// host user works in too) also gets the guest's read, write and search bits.
fn host_bits(mode: u32, dir: bool, strict: bool) -> u32 {
    let owner = if dir { 0o700 } else { 0o600 };
    if strict {
        owner
    } else {
        (mode & 0o777) | owner
    }
}

/// Whether a stat of this type can carry an override.
fn can_override(mode: u32) -> bool {
    matches!(mode & libc::S_IFMT, libc::S_IFREG | libc::S_IFDIR)
}

/// The mode a write, a truncation or a chown by someone without `CAP_FSETID` leaves: no setuid
/// bit, and no setgid bit where the group may execute (as Linux's `should_remove_suid`).
fn killed_suidgid(mode: u32) -> u32 {
    let mut mode = mode & !libc::S_ISUID;
    if mode & (libc::S_ISGID | libc::S_IXGRP) == libc::S_ISGID | libc::S_IXGRP {
        mode &= !libc::S_ISGID;
    }
    mode
}

/// When the file open as `O_PATH` descriptor `f` was made, where the host file system says:
/// with the inode number, it tells a file from a later one that reuses the number.
fn birth(f: &File) -> Option<(i64, u32)> {
    let mut stx = MaybeUninit::<libc::statx>::zeroed();
    // Safe because this is a constant value and a valid C string.
    let pathname = unsafe { CStr::from_bytes_with_nul_unchecked(EMPTY_CSTR) };
    // Safe because the kernel will only write data in `stx` and we check the return value.
    let res = unsafe {
        libc::statx(
            f.as_raw_fd(),
            pathname.as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            libc::STATX_BTIME,
            stx.as_mut_ptr(),
        )
    };
    if res < 0 {
        return None;
    }
    // Safe because the kernel guarantees that the struct is now fully initialized.
    let stx = unsafe { stx.assume_init() };
    (stx.stx_mask & libc::STATX_BTIME != 0).then_some((stx.stx_btime.tv_sec, stx.stx_btime.tv_nsec))
}

/// The stat of `name` in `parent`, not following a symlink.
fn lstat_at(parent: &InodeData, name: &CStr) -> Option<libc::stat64> {
    let mut st = MaybeUninit::<libc::stat64>::zeroed();
    // Safe because the kernel only writes to `st`, and we check the return value.
    let res = unsafe {
        libc::fstatat64(
            parent.file.as_raw_fd(),
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    // Safe because the kernel guarantees that the struct is now fully initialized.
    (res == 0).then(|| unsafe { st.assume_init() })
}

/// The guest's owner of a symlink, fifo, socket or device node, which keeps no override
/// (see `PassthroughFs::link_owners`).
struct LinkOwner {
    uid: u32,
    gid: u32,
    /// `birth` of the file the record is for.
    born: Option<(i64, u32)>,
    _room: Charge,
}

/// What a record in `link_owners` takes, for the budget: the record and its key, and the
/// share of a tree node.
const LINK_OWNER: usize = size_of::<LinkOwner>() + 16 + 32;

/// Where a server that cannot set `trusted.*` attributes (an unprivileged host user) keeps
/// the guest's: under `user.virtiofs.`, as virtiofsd's `--xattrmap` does. overlayfs, Docker's
/// storage driver among others, needs them on its upper and work directories.
const MAPPED_PREFIX: &[u8] = b"user.virtiofs.";

/// The host name of a guest attribute name when attributes are mapped: `trusted.*` under
/// [`MAPPED_PREFIX`]; `None` for a name the guest may not use (the override, or a name that
/// is already a mapped one, which would alias a mapped attribute).
fn host_xattr_name(name: &[u8]) -> Option<Vec<u8>> {
    if name.starts_with(MAPPED_PREFIX) || name == &OVERRIDE_KEY[..OVERRIDE_KEY.len() - 1] {
        return None;
    }
    let mut out = Vec::with_capacity(name.len() + MAPPED_PREFIX.len());
    if name.starts_with(b"trusted.") {
        out.extend_from_slice(MAPPED_PREFIX);
    }
    out.extend_from_slice(name);
    Some(out)
}

/// A host `listxattr` list (NUL-terminated names) as the guest sees it: mapped names back
/// under their own, the override and any other `user.virtiofs.` name left out. `trusted`:
/// whether the caller may see `trusted.*` names, as a local file system lists them only to
/// a caller with `CAP_SYS_ADMIN` (the guest's FUSE client passes the list on unfiltered).
fn guest_xattr_list(list: &[u8], trusted: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(list.len());
    for n in list.split_inclusive(|c| *c == 0) {
        if n == OVERRIDE_KEY {
            continue;
        }
        if let Some(rest) = n.strip_prefix(MAPPED_PREFIX) {
            if trusted && rest.starts_with(b"trusted.") {
                out.extend_from_slice(rest);
            }
            continue;
        }
        if !trusted && n.starts_with(b"trusted.") {
            continue;
        }
        out.extend_from_slice(n);
    }
    out
}

/// The caching policy that the file system should report to the FUSE client. By default the FUSE
/// protocol uses close-to-open consistency. This means that any cached contents of the file are
/// invalidated the next time that file is opened.
#[derive(Default, Debug, Clone)]
pub enum CachePolicy {
    /// The client should never cache file data and all I/O should be directly forwarded to the
    /// server. This policy must be selected when file contents may change without the knowledge of
    /// the FUSE client (i.e., the file system does not have exclusive access to the directory).
    Never,

    /// The client is free to choose when and how to cache file data. This is the default policy and
    /// uses close-to-open consistency as described in the enum documentation.
    #[default]
    Auto,

    /// The client should always cache file data. This means that the FUSE client will not
    /// invalidate any cached data that was returned by the file system the last time the file was
    /// opened. This policy should only be selected when the file system has exclusive access to the
    /// directory.
    Always,
}

impl FromStr for CachePolicy {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "never" | "Never" | "NEVER" => Ok(CachePolicy::Never),
            "auto" | "Auto" | "AUTO" => Ok(CachePolicy::Auto),
            "always" | "Always" | "ALWAYS" => Ok(CachePolicy::Always),
            _ => Err("invalid cache policy"),
        }
    }
}

/// The permission semantics to be emulated by this file system personality.
#[derive(Debug, Default, Clone, Copy)]
pub enum PermissionSemantics {
    /// Be as close as possible to the common semantics of Linux file systems.
    #[default]
    LinuxComplete,

    /// As `LinuxComplete`, with the following simplifications:
    ///  - Extended attributes are not supported.
    ///  - Idmaps are not supported.
    ///  - Ownership bits are ignored, always returning the uid/gid from the process
    ///    requesting the operation within the guest (obtained from `Context`).
    ///  - Permissions bits are stored in the host, not as extended attributes.
    LinuxSimplified,
}

impl TryFrom<u32> for PermissionSemantics {
    type Error = ();

    fn try_from(semantics: u32) -> Result<Self, Self::Error> {
        match semantics {
            0 => Ok(PermissionSemantics::LinuxComplete),
            1 => Ok(PermissionSemantics::LinuxSimplified),
            _ => Err(()),
        }
    }
}

fn open_file(
    dir: RawFd,
    path: &CStr,
    mut flags: i32,
    mode: libc::mode_t,
) -> io::Result<(File, bool)> {
    if flags & libc::O_ACCMODE == libc::O_RDONLY {
        flags &= !libc::O_APPEND;
    }

    // SAFETY: `path` is NUL-terminated, and we take ownership only on success.
    let fd = unsafe { libc::openat(dir, path.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    if flags & libc::O_APPEND == 0 {
        return Ok((file, false));
    }

    // A writable open on an append-only inode needs O_APPEND. Clear it after
    // opening ordinary files so positioned writes can honor their offsets.
    // SAFETY: These fcntl commands do not access memory through their arguments.
    let status = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, status & !libc::O_APPEND) } == 0 {
        return Ok((file, false));
    }

    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EPERM) {
        Ok((file, true))
    } else {
        Err(err)
    }
}

/// Options that configure the behavior of the file system.
#[derive(Debug, Clone)]
pub struct Config {
    /// How long the FUSE client should consider directory entries to be valid. If the contents of a
    /// directory can only be modified by the FUSE client (i.e., the file system has exclusive
    /// access), then this should be a large value.
    ///
    /// The default value for this option is 5 seconds.
    pub entry_timeout: Duration,

    /// How long the FUSE client should consider file and directory attributes to be valid. If the
    /// attributes of a file or directory can only be modified by the FUSE client (i.e., the file
    /// system has exclusive access), then this should be set to a large value.
    ///
    /// The default value for this option is 5 seconds.
    pub attr_timeout: Duration,

    /// The caching policy the file system should use. See the documentation of `CachePolicy` for
    /// more details.
    pub cache_policy: CachePolicy,

    /// Whether the file system should enabled writeback caching. This can improve performance as it
    /// allows the FUSE client to cache and coalesce multiple writes before sending them to the file
    /// system. However, enabling this option can increase the risk of data corruption if the file
    /// contents can change without the knowledge of the FUSE client (i.e., the server does **NOT**
    /// have exclusive access). Additionally, the file system should have read access to all files
    /// in the directory it is serving as the FUSE client may send read requests even for files
    /// opened with `O_WRONLY`.
    ///
    /// Therefore callers should only enable this option when they can guarantee that: 1) the file
    /// system has exclusive access to the directory and 2) the file system has read permissions for
    /// all files in that directory.
    ///
    /// The default value for this option is `false`.
    pub writeback: bool,

    /// The path of the root directory.
    ///
    /// The default is `/`.
    pub root_dir: String,

    /// Whether the file system should support Extended Attributes (xattr). Enabling this feature may
    /// have a significant impact on performance, especially on write parallelism. This is the result
    /// of FUSE attempting to remove the special file privileges after each write request.
    ///
    /// The default value for this options is `false`.
    pub xattr: bool,

    /// Optional file descriptor for /proc/self/fd. Callers can obtain a file descriptor and pass it
    /// here, so there's no need to open it in PassthroughFs::new(). This is specially useful for
    /// sandboxing.
    ///
    /// The default is `None`.
    pub proc_sfd_rawfd: Option<RawFd>,

    /// ID of this filesystem to uniquely identify exports.
    pub export_fsid: u64,

    /// Table of exported FDs to share with other subsystems.
    pub export_table: Option<ExportTable>,

    /// The permission semantics to be emulated. See the documentation for `PermissionSemantics` for
    /// more details.
    pub semantics: PermissionSemantics,

    /// Whether the share is the guest's root file system. It matters only to a server that
    /// cannot chown (an unprivileged host user, see `PassthroughFs::virtual_owner`): an entry
    /// the server keeps no guest owner for (no override, or one that keeps no owner) is
    /// reported as root's (0:0) and not as the host user's, which can be the uid of the
    /// guest's workload; host modes give the server owner access only (see `host_bits`); and
    /// a host file system without `user.*` attributes is refused rather than served with the
    /// host's owners. On any other share such an entry keeps the host's owner.
    ///
    /// The default is `false`.
    pub root_owned: bool,

    /// Whether the share is served read-only (`PassthroughFsRo` sets it). A read-only root
    /// share (`root_owned`) is served from a host file system without `user.*` attributes too:
    /// it records no owners, and every entry is root's.
    ///
    /// The default is `false`.
    pub read_only: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            entry_timeout: Duration::from_secs(5),
            attr_timeout: Duration::from_secs(5),
            cache_policy: Default::default(),
            writeback: false,
            root_dir: String::from("/"),
            xattr: true,
            proc_sfd_rawfd: None,
            export_fsid: 0,
            export_table: None,
            semantics: PermissionSemantics::LinuxComplete,
            root_owned: false,
            read_only: false,
        }
    }
}

/// A file system that simply "passes through" all requests it receives to the underlying file
/// system. To keep the implementation simple it servers the contents of its root directory. Users
/// that wish to serve only a specific directory should set up the environment so that that
/// directory ends up as the root of the file system process. One way to accomplish this is via a
/// combination of mount namespaces and the pivot_root system call.
pub struct PassthroughFs {
    // File descriptors for various points in the file system tree. These fds are always opened with
    // the `O_PATH` option so they cannot be used for reading or writing any data. See the
    // documentation of the `O_PATH` flag in `open(2)` for more details on what one can and cannot
    // do with an fd opened with this flag.
    inodes: RwLock<MultikeyBTreeMap<Inode, InodeAltKey, Arc<InodeData>>>,
    inode_alloc: Arc<InodeAllocator>,

    // File descriptors for open files and directories. Unlike the fds in `inodes`, these _can_ be
    // used for reading and writing data.
    handles: RwLock<BTreeMap<Handle, Arc<HandleData>>>,
    next_handle: AtomicU64,

    // File descriptor pointing to the `/proc/self/fd` directory. This is used to convert an fd from
    // `inodes` into one that can go into `handles`. This is accomplished by reading the
    // `/proc/self/fd/{}` symlink. We keep an open fd here in case the file system tree that we are
    // meant to be serving doesn't have access to `/proc/self/fd`.
    proc_self_fd: File,

    // Whether writeback caching is enabled for this directory. This will only be true when
    // `cfg.writeback` is true and `init` was called with `FsOptions::WRITEBACK_CACHE`.
    writeback: AtomicBool,

    /// Who got an ESTALE and is about to come back.
    sent_back: SentBack,
    /// Where the names led that the guest looked up.
    names: Names,
    budget: &'static Budget,
    /// Descriptors from here on are for files that the guest opens. The others are one for
    /// each file it knows.
    first_for_handles: RawFd,
    /// Where the share is now.
    root: RwLock<Vec<u8>>,
    announce_submounts: AtomicBool,
    my_uid: Option<libc::uid_t>,
    my_gid: Option<libc::gid_t>,
    cap_fowner: bool,

    /// Whether the guest's ownership is kept in overrides (see `virtual_owner`); set by
    /// `init`.
    virtual_owner: AtomicBool,

    /// The guest's owner and group of symlinks, fifos, sockets and device nodes, by (device,
    /// inode), when the server cannot chown (`virtual_owner`): Linux keeps no `user.*` xattr
    /// on them, so these live only as long as the server; then such a file shows the share's
    /// fallback owner (see `Config::root_owned`). A record goes with the file's last name,
    /// and one for an earlier file of the same inode number is not used (`LinkOwner::born`).
    link_owners: RwLock<BTreeMap<(u64, u64), LinkOwner>>,

    cfg: Config,
}

/// Some operations can only be performed on opened FDs without O_PATH, or on symlink paths.
/// This enum encodes a fallback to handle those symlinks separately.
enum FileOrLink {
    File(File),
    Link(CString),
}

impl PassthroughFs {
    pub fn new(cfg: Config, inode_alloc: Arc<InodeAllocator>) -> io::Result<PassthroughFs> {
        let fd = if let Some(fd) = cfg.proc_sfd_rawfd {
            fd
        } else {
            // Safe because this is a constant value and a valid C string.
            let proc_cstr = unsafe { CStr::from_bytes_with_nul_unchecked(PROC_CSTR) };

            // Safe because this doesn't modify any memory and we check the return value.
            let fd = unsafe {
                libc::openat(
                    libc::AT_FDCWD,
                    proc_cstr.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }

            fd
        };

        let my_uid = if has_cap(None, CapSet::Effective, Capability::CAP_SETUID).unwrap_or_default()
        {
            None
        } else {
            // SAFETY: This syscall is always safe to call and always succeeds.
            Some(unsafe { libc::getuid() })
        };

        let my_gid = if has_cap(None, CapSet::Effective, Capability::CAP_SETGID).unwrap_or_default()
        {
            None
        } else {
            // SAFETY: This syscall is always safe to call and always succeeds.
            Some(unsafe { libc::getgid() })
        };

        let cap_fowner =
            has_cap(None, CapSet::Effective, Capability::CAP_FOWNER).unwrap_or_default();

        // Safe because we just opened this fd or it was provided by our caller.
        let proc_self_fd = unsafe { File::from_raw_fd(fd) };

        Ok(PassthroughFs {
            inodes: RwLock::new(MultikeyBTreeMap::new()),
            inode_alloc,

            handles: RwLock::new(BTreeMap::new()),
            next_handle: AtomicU64::new(1),

            proc_self_fd,

            writeback: AtomicBool::new(false),
            sent_back: SentBack::default(),
            names: Names::new(&budget::VM),
            budget: &budget::VM,
            first_for_handles: first_for_handles(),
            root: RwLock::default(),
            announce_submounts: AtomicBool::new(false),
            my_uid,
            my_gid,
            cap_fowner,
            virtual_owner: AtomicBool::new(false),
            link_owners: RwLock::new(BTreeMap::new()),
            cfg,
        })
    }

    /// Whether the file or folder is still in the share. What the host has moved elsewhere
    /// is gone for the guest. The path of what is removed is the one it had last.
    fn in_share(&self, data: &InodeData) -> bool {
        self.in_share_within(data, &mut STEPS.clone())
    }

    /// `steps`: how many names to follow in all, where the system does not say.
    fn in_share_within(&self, data: &InodeData, steps: &mut usize) -> bool {
        if data.inode == fuse::ROOT_ID {
            return true;
        }
        if let Some(path) = self.full_path(&data.file) {
            let here = self.is_below_root(&path);
            // A folder has one place only.
            if data.kind == libc::S_IFDIR {
                return here;
            }
            // The name here may be gone, and the file still have others elsewhere.
            let removed = path.ends_with(b" (deleted)");
            if here && (!removed || stat(&data.file).is_ok_and(|st| st.st_nlink == 0)) {
                return true;
            }
        }
        // It has other names, of which the system says one; or the path is too long to say.
        data.told.names(ANY_AGE).iter().any(|(parent, name)| {
            let Some(left) = steps.checked_sub(1) else {
                return false;
            };
            *steps = left;
            let parent = self.inodes.read().unwrap().get(parent).cloned();
            parent.is_some_and(|p| {
                self.leads_to_same(&p, name, data) == Some(true) && self.in_share_within(&p, steps)
            })
        })
    }

    fn is_below_root(&self, path: &[u8]) -> bool {
        if is_below(path, &self.root.read().unwrap()) {
            return true;
        }
        // The share itself may have moved.
        let root = self.inodes.read().unwrap().get(&fuse::ROOT_ID).cloned();
        let Some(root) = root.and_then(|root| self.full_path(&root.file)) else {
            return false;
        };
        let below = is_below(path, &root);
        *self.root.write().unwrap() = root;
        below
    }

    /// Where a file or folder is on the host. It follows a rename, by whatever name the
    /// descriptor was opened.
    fn full_path(&self, file: &File) -> Option<Vec<u8>> {
        let name = CString::new(file.as_raw_fd().to_string()).ok()?;
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // Safe because the kernel writes at most the length of `buf`, and we check the value.
        let len = unsafe {
            libc::readlinkat(
                self.proc_self_fd.as_raw_fd(),
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
            )
        };
        // Cut short if it fills the buffer.
        let len = usize::try_from(len).ok().filter(|len| *len < buf.len())?;
        buf.truncate(len);
        Some(buf)
    }

    /// An inode for a request that may come from a program that has it open: the guest's
    /// kernel does not say so. Such a program goes on wherever the file is.
    fn inode_or_open(&self, inode: Inode) -> io::Result<Arc<InodeData>> {
        let data = self.inodes.read().unwrap().get(&inode).cloned();
        let data = data.ok_or_else(ebadf)?;
        if data.open.load(Ordering::Relaxed) == 0 && !self.in_share(&data) {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }
        Ok(data)
    }

    /// An inode to work in, or on by name.
    fn shared_inode(&self, inode: Inode) -> io::Result<Arc<InodeData>> {
        let data = self.inodes.read().unwrap().get(&inode).cloned();
        let data = data.ok_or_else(ebadf)?;
        if !self.in_share(&data) {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }
        Ok(data)
    }

    fn open_inode(&self, inode: Inode, mut flags: i32) -> io::Result<(File, bool)> {
        let data = self.inode_or_open(inode)?;

        // The guest's kernel handles FIFOs, sockets and devices itself. Opening a FIFO here
        // would hold up the whole share. A symlink fails with ELOOP by itself, which callers
        // count on.
        if !matches!(data.kind, libc::S_IFREG | libc::S_IFDIR | libc::S_IFLNK) {
            return Err(io::Error::from_raw_os_error(libc::ENXIO));
        }

        let pathname = CString::new(format!("{}", data.file.as_raw_fd()))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        // When writeback caching is enabled, the kernel may send read requests even if the
        // userspace program opened the file write-only. So we need to ensure that we have opened
        // the file for reading as well as writing.
        let writeback = self.writeback.load(Ordering::Relaxed);
        if writeback && flags & libc::O_ACCMODE == libc::O_WRONLY {
            flags &= !libc::O_ACCMODE;
            flags |= libc::O_RDWR;
        }

        // Follow the `/proc/self/fd` symlink to the inode.
        open_file(
            self.proc_self_fd.as_raw_fd(),
            &pathname,
            (flags | libc::O_CLOEXEC) & !libc::O_NOFOLLOW,
            0,
        )
    }

    fn open_inode_or_path(&self, inode: Inode, flags: i32) -> io::Result<FileOrLink> {
        match self.open_inode(inode, flags) {
            Ok((file, _)) => Ok(FileOrLink::File(file)),
            Err(e) => {
                if e.raw_os_error() == Some(libc::ELOOP) {
                    let data = self
                        .inodes
                        .read()
                        .unwrap()
                        .get(&inode)
                        .cloned()
                        .ok_or_else(ebadf)?;

                    let pathname = CString::new(format!("/proc/self/fd/{}", data.file.as_raw_fd()))
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    Ok(FileOrLink::Link(pathname))
                } else {
                    Err(e)
                }
            }
        }
    }

    fn do_readdir<F>(
        &self,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        mut add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry) -> io::Result<usize>,
    {
        if size == 0 {
            return Ok(());
        }

        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let mut buf = vec![0; size as usize];

        {
            // Since we are going to work with the kernel offset, we have to acquire the file lock
            // for both the `lseek64` and `getdents64` syscalls to ensure that no other thread
            // changes the kernel offset while we are using it.
            let dir = data.file.write().unwrap();

            // Safe because this doesn't modify any memory and we check the return value.
            let res =
                unsafe { libc::lseek64(dir.as_raw_fd(), offset as libc::off64_t, libc::SEEK_SET) };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }

            // Safe because the kernel guarantees that it will only write to `buf` and we check the
            // return value.
            let res = unsafe {
                libc::syscall(
                    libc::SYS_getdents64,
                    dir.as_raw_fd(),
                    buf.as_mut_ptr() as *mut LinuxDirent64,
                    size as libc::c_int,
                )
            };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }
            buf.resize(res as usize, 0);

            // Explicitly drop the lock so that it's not held while we fill in the fuse buffer.
            mem::drop(dir);
        }

        let mut rem = &buf[..];
        while !rem.is_empty() {
            // We only use debug asserts here because these values are coming from the kernel and we
            // trust them implicitly.
            debug_assert!(
                rem.len() >= size_of::<LinuxDirent64>(),
                "not enough space left in `rem`"
            );

            let (front, back) = rem.split_at(size_of::<LinuxDirent64>());

            let dirent64 =
                LinuxDirent64::from_slice(front).expect("unable to get LinuxDirent64 from slice");

            let namelen = dirent64.d_reclen as usize - size_of::<LinuxDirent64>();
            debug_assert!(namelen <= back.len(), "back is smaller than `namelen`");

            let name = &back[..namelen];
            let term = name
                .iter()
                .position(|&a| a == 0)
                .expect("LinuxDirent64 name not NUL-terminated");
            let name = &name[..term];
            let res = if name.starts_with(CURRENT_DIR_CSTR) || name.starts_with(PARENT_DIR_CSTR) {
                // We don't want to report the "." and ".." entries. However, returning `Ok(0)` will
                // break the loop so return `Ok` with a non-zero value instead.
                Ok(1)
            } else {
                add_entry(DirEntry {
                    ino: dirent64.d_ino,
                    offset: dirent64.d_off as u64,
                    type_: u32::from(dirent64.d_ty),
                    name,
                })
            };

            debug_assert!(
                rem.len() >= dirent64.d_reclen as usize,
                "rem is smaller than `d_reclen`"
            );

            match res {
                Ok(0) => break,
                Ok(_) => rem = &rem[dirent64.d_reclen as usize..],
                Err(e) => return Err(e),
            }
        }

        Ok(())
    }

    /// See `Told::wrote()`.
    fn guest_wrote(&self, inode: Inode, file: &File, end: u64) {
        let data = self.inodes.read().unwrap().get(&inode).cloned();
        if let (Some(data), Ok(st)) = (data, stat_cached(file)) {
            data.told.wrote(end, version(&st));
        }
    }

    /// Look a name up and count the reference, without the guest being told the attributes.
    fn find(&self, _ctx: Context, parent: Inode, name: &CStr) -> io::Result<Entry> {
        let p = self.shared_inode(parent)?;

        // Safe because this doesn't modify any memory and we check the return value.
        let fd = unsafe {
            libc::openat(
                p.file.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // Safe because we just opened this fd.
        let f = unsafe { File::from_raw_fd(fd) };

        let (mut st, mnt_id) = statx(&f)?;
        self.guest_stat(&f, &mut st)?;

        let mut attr_flags: u32 = 0;

        if st.st_mode & libc::S_IFMT == libc::S_IFDIR
            && self.announce_submounts.load(Ordering::Relaxed)
            && (st.st_dev != p.dev || mnt_id != p.mnt_id)
        {
            attr_flags |= fuse::ATTR_SUBMOUNT;
        }

        let altkey = InodeAltKey {
            ino: st.st_ino,
            dev: st.st_dev,
            mnt_id,
        };
        let data = self.inodes.read().unwrap().get_alt(&altkey).cloned();
        let known = data.as_ref().map(|d| d.inode);
        let name_room = self.names.room(parent, name, known)?;

        let inode = if let Some(data) = data {
            // Matches with the release store in `forget`.
            data.refcount.fetch_add(1, Ordering::Acquire);
            data.inode
        } else {
            // There is a possible race here where 2 threads end up adding the same file
            // into the inode list.  However, since each of those will get a unique Inode
            // value and unique file descriptors this shouldn't be that much of a problem.
            // Its descriptor stays. The system gives the lowest number that is free.
            if f.as_raw_fd() >= self.first_for_handles {
                return Err(io::Error::from_raw_os_error(libc::ENFILE));
            }
            let room = self.budget.take(size_of::<InodeData>() + budget::INODE)?;
            let inode = self.inode_alloc.next();
            self.inodes.write().unwrap().insert(
                inode,
                InodeAltKey {
                    ino: st.st_ino,
                    dev: st.st_dev,
                    mnt_id,
                },
                Arc::new(InodeData {
                    inode,
                    file: f,
                    kind: st.st_mode & libc::S_IFMT,
                    dev: st.st_dev,
                    mnt_id,
                    refcount: AtomicU64::new(1),
                    told: Told::default(),
                    open: AtomicU64::new(0),
                    _room: room,
                }),
            );

            inode
        };

        if let Some(data) = self.inodes.read().unwrap().get(&inode) {
            // Not the way back up, or a folder would be known by each one in it.
            if !matches!(name.to_bytes(), b"." | b"..") {
                self.names.found(parent, name, inode, &data.told, name_room);
            }
        }

        debug!("lookup: {}, inode: {:?}", name.to_string_lossy(), inode);

        Ok(Entry {
            inode,
            generation: 0,
            attr: st,
            attr_flags,
            attr_timeout: self.cfg.attr_timeout,
            entry_timeout: self.cfg.entry_timeout,
        })
    }

    /// The entry of a name, for the reply to a request that is not a lookup.
    fn entry(&self, ctx: Context, parent: Inode, name: &CStr) -> io::Result<Entry> {
        let entry = self.find(ctx, parent, name)?;
        if let Some(data) = self.inodes.read().unwrap().get(&entry.inode) {
            self.told(&ctx, data, version(&entry.attr));
        }
        Ok(entry)
    }

    /// The guest renamed a file or folder: it is where the guest's kernel has it.
    fn renamed(&self, ctx: Context, old: (Inode, &CStr), new: (Inode, &CStr)) -> io::Result<()> {
        let entry = self.find(ctx, new.0, new.1)?;
        if let Some(data) = self.inodes.read().unwrap().get(&entry.inode) {
            self.names.forget(old.0, old.1, entry.inode, &data.told);
        }
        self.forget(ctx, entry.inode, 1);
        Ok(())
    }

    /// Whether the guest was led somewhere by this name before; then forget it.
    fn forget_name(&self, parent: Inode, name: &CStr) -> bool {
        let Some(inode) = self.names.get(parent, name) else {
            return false;
        };
        let Some(data) = self.inodes.read().unwrap().get(&inode).cloned() else {
            return false;
        };
        self.names.forget(parent, name, inode, &data.told);
        true
    }

    /// Give back references of the guest to an inode.
    fn forget_refs(
        &self,
        inodes: &mut MultikeyBTreeMap<Inode, InodeAltKey, Arc<InodeData>>,
        inode: Inode,
        count: u64,
    ) {
        // The share is there as long as the server.
        if inode == fuse::ROOT_ID {
            return;
        }
        let data = inodes.get(&inode).cloned();
        forget_one(inodes, inode, count);
        if let Some(data) = data.filter(|_| inodes.get(&inode).is_none()) {
            self.names.forget_inode(inode, &data.told);
        }
    }

    /// The guest gets these attributes in the reply.
    fn told(&self, ctx: &Context, data: &InodeData, version: Version) {
        let cached = matches!(self.cfg.cache_policy, CachePolicy::Always);
        data.told.attributes(version, ctx.pid as u32, cached);
    }

    /// How to answer a request for `inode` when what the guest knows is `stale`.
    fn answer(&self, ctx: &Context, inode: Inode, stale: bool, kind: Kind) -> Answer {
        let data = self.inodes.read().unwrap().get(&inode).cloned();
        let request = Request {
            pid: ctx.pid as u32,
            inode,
            looked_up: data.and_then(|d| d.told.looked_up()),
            kind,
        };
        let path = || {
            let mut path = Vec::new();
            self.up_from(inode, |inode, _| {
                path.push(inode);
                false
            });
            path
        };
        self.sent_back.answer(request, stale, path)
    }

    /// Before a request that changes a file by its inode, or gives it another name: does
    /// the guest's name still lead there? The inode can also be a backup by now, or have
    /// another name in the share, and the change would be made to that. `by_name` is said
    /// where only a path can have led here; the guest's kernel repeats those calls, but not
    /// one of a program that has the file open. `more`: see `Kind::Change`.
    fn check_change(
        &self,
        ctx: &Context,
        inode: Inode,
        by_name: bool,
        more: bool,
    ) -> io::Result<()> {
        let data = self.inodes.read().unwrap().get(&inode).cloned();
        let data = data.ok_or_else(ebadf)?;
        let open = data.open.load(Ordering::Relaxed) > 0;
        // A FIFO, a socket or a device that is open is not known here.
        let known = matches!(data.kind, libc::S_IFREG | libc::S_IFDIR | libc::S_IFLNK);
        let stale = (by_name || known && !open) && self.moved(inode);
        match self.answer(ctx, inode, stale, Kind::Change { more }) {
            Answer::SendBack => Err(io::Error::from_raw_os_error(libc::ESTALE)),
            Answer::Serve | Answer::ServeRetry => Ok(()),
        }
    }

    /// The same before a path goes on through a symlink.
    fn check_link(&self, ctx: &Context, inode: Inode) -> io::Result<()> {
        let stale = self.moved(inode);
        if stale && self.answer(ctx, inode, true, Kind::Other) == Answer::SendBack {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        Ok(())
    }

    /// Whether the host moved the inode, or a folder above it, away from a name that the
    /// guest's kernel may still follow to it: an editor renamed the file to its backup and
    /// wrote a new one, a build replaced a folder. The guest would work on the wrong file
    /// until the name times out.
    fn moved(&self, inode: Inode) -> bool {
        self.up_from(inode, |_, data| {
            let names = data.told.names(self.cfg.entry_timeout);
            let mut names = names.iter();
            names.any(|(parent, name)| !self.leads_to(*parent, name, data))
        })
    }

    /// Visit the inode and the folders above it, by the names the guest's kernel may still
    /// follow, until `found` says so.
    fn up_from(&self, inode: Inode, mut found: impl FnMut(Inode, &InodeData) -> bool) -> bool {
        let mut todo = vec![inode];
        // At most 256 steps; what is further up than that is not visited. Folders do not
        // nest in themselves, except in what the guest was told at different times.
        for _ in 0..256 {
            let Some(inode) = todo.pop() else {
                return false;
            };
            let Some(data) = self.inodes.read().unwrap().get(&inode).cloned() else {
                continue;
            };
            if found(inode, &data) {
                return true;
            }
            let names = data.told.names(self.cfg.entry_timeout);
            todo.extend(names.into_iter().map(|(parent, _)| parent));
        }
        false
    }

    /// Not following a link. A name that cannot be examined counts as good.
    fn leads_to(&self, parent: Inode, name: &CStr, data: &InodeData) -> bool {
        let parent = self.inodes.read().unwrap().get(&parent).cloned();
        parent.is_none_or(|p| self.leads_to_same(&p, name, data).unwrap_or(true))
    }

    /// Whether the name is there and is that file. `None`: that cannot be said.
    fn leads_to_same(&self, parent: &InodeData, name: &CStr, data: &InodeData) -> Option<bool> {
        let mut st = MaybeUninit::<libc::stat64>::zeroed();
        // Safe because the kernel only writes to `st`, and we check the return value.
        let res = unsafe {
            libc::fstatat64(
                parent.file.as_raw_fd(),
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if res < 0 {
            let gone = io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT);
            return gone.then_some(false);
        }
        let st = unsafe { st.assume_init() };
        let now = stat(&data.file).ok()?;
        Some((now.st_ino, now.st_dev) == (st.st_ino, st.st_dev))
    }

    /// Before an open, which must not truncate the wrong file: is what the guest knows
    /// still so? The descriptor of an inode still opens a file that the host removed or
    /// renamed another one over: the guest would read the old content, and lose what it
    /// writes. See also `moved()` and `Told::changed()`; the size does not matter to an
    /// open that truncates, nor to a folder.
    /// Returns whether the guest's size of the file can be wrong, for an
    /// open that is served all the same: its kernel had no name to look up, or may have
    /// dropped the new size.
    fn check_stale(&self, ctx: Context, inode: Inode, sized: bool) -> io::Result<bool> {
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&inode)
            .cloned()
            .ok_or_else(ebadf)?;
        let st = stat(&data.file)?;
        let file = st.st_mode & libc::S_IFMT == libc::S_IFREG;
        // Not `st_nlink == 0` for a file that is gone: some file systems report that for
        // every file, and `moved()` sees it by its names.
        let size = match file && sized {
            true => data.told.size(version(&st), ctx.pid as u32),
            false => Size::Known,
        };
        let stale = size == Size::Old || self.moved(inode);
        if self.answer(&ctx, inode, stale, Kind::Open) == Answer::SendBack {
            return Err(io::Error::from_raw_os_error(libc::ESTALE));
        }
        Ok(size != Size::Known)
    }

    /// Before something is made that the guest then knows: is there room for it?
    fn room_to_make(&self, name: &CStr) -> io::Result<()> {
        let bytes = size_of::<InodeData>() + budget::INODE + budget::name(name.to_bytes().len());
        self.budget.check(bytes)?;
        // And a descriptor? The system gives the lowest number that is free.
        // Safe because it only makes a descriptor, which is closed again.
        let fd = unsafe { libc::fcntl(self.proc_self_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        unsafe { libc::close(fd) };
        match fd >= self.first_for_handles {
            true => Err(io::Error::from_raw_os_error(libc::ENFILE)),
            false => Ok(()),
        }
    }

    fn handle_room(&self) -> io::Result<Charge> {
        let room = self.budget.take(size_of::<HandleData>() + budget::HANDLE);
        room
    }

    fn do_open(
        &self,
        ctx: Context,
        inode: Inode,
        kill_priv: bool,
        mut flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        let room = self.handle_room()?;
        debug!("do_open: {inode:?}");
        // `create` makes files, this does not.
        flags &= !(libc::O_CREAT | libc::O_EXCL) as u32;
        if !self.cap_fowner {
            // O_NOATIME can only be used with CAP_FOWNER or if we are the file
            // owner. Not worth checking the latter, just drop it if we don't
            // have the cap. This makes overlayfs mounts with virtiofs lower dirs
            // work.
            flags &= !(libc::O_NOATIME as u32);
        }

        let changed = self.check_stale(ctx, inode, flags as i32 & libc::O_TRUNC == 0)?;

        if kill_priv && flags as i32 & libc::O_TRUNC != 0 && self.virtual_owner() {
            let data = self.inode_or_open(inode)?;
            self.kill_suidgid(&data.file)?;
        }
        let (file, append_only) = {
            let _killpriv_guard = if kill_priv {
                drop_effective_cap(Capability::CAP_FSETID)?
            } else {
                None
            };
            self.open_inode(inode, flags as i32)?
        };
        if flags as i32 & libc::O_TRUNC != 0 {
            let st = stat_cached(&file)?;
            if let Some(data) = self.inodes.read().unwrap().get(&inode) {
                data.told.emptied(version(&st));
            }
        }

        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let data = HandleData {
            inode,
            file: RwLock::new(file),
            append_only,
            exported: Default::default(),
            _room: room,
        };

        self.insert_handle(handle, data);

        let mut opts = OpenOptions::empty();
        match self.cfg.cache_policy {
            // Writeback requests cannot distinguish an append from a positioned write.
            _ if append_only => opts |= OpenOptions::DIRECT_IO,
            // The size and the pages the guest has are old.
            _ if changed => opts |= OpenOptions::DIRECT_IO,
            // We only set the direct I/O option on files.
            CachePolicy::Never => opts.set(
                OpenOptions::DIRECT_IO,
                flags & (libc::O_DIRECTORY as u32) == 0,
            ),
            CachePolicy::Always => {
                if flags & (libc::O_DIRECTORY as u32) == 0 {
                    opts |= OpenOptions::KEEP_CACHE;
                } else {
                    opts |= OpenOptions::CACHE_DIR;
                }
            }
            _ => {}
        };

        Ok((Some(handle), opts))
    }

    fn insert_handle(&self, handle: Handle, data: HandleData) {
        if let Some(inode) = self.inodes.read().unwrap().get(&data.inode) {
            inode.open.fetch_add(1, Ordering::Relaxed);
        }
        self.handles.write().unwrap().insert(handle, Arc::new(data));
    }

    fn do_release(&self, inode: Inode, handle: Handle) -> io::Result<()> {
        let mut handles = self.handles.write().unwrap();

        if let btree_map::Entry::Occupied(e) = handles.entry(handle) {
            if e.get().inode == inode {
                if e.get().exported.load(Ordering::Relaxed) {
                    self.cfg
                        .export_table
                        .as_ref()
                        .unwrap()
                        .lock()
                        .unwrap()
                        .remove(&(self.cfg.export_fsid, handle));
                }

                // We don't need to close the file here because that will happen automatically when
                // the last `Arc` is dropped.
                e.remove();
                if let Some(inode) = self.inodes.read().unwrap().get(&inode) {
                    inode.open.fetch_sub(1, Ordering::Relaxed);
                }
                return Ok(());
            }
        }

        Err(ebadf())
    }

    /// `by_name`: the request may be for whatever has the file's name now, see `replaced_by`.
    fn do_getattr(
        &self,
        ctx: Context,
        inode: Inode,
        by_name: bool,
    ) -> io::Result<(libc::stat64, Duration)> {
        let data = self.inode_or_open(inode)?;

        let mut st = stat(&data.file)?;
        let new = if by_name {
            self.replaced_by(&data, &st)?
        } else {
            None
        };
        match new {
            Some(new) => st = new,
            None => self.guest_stat(&data.file, &mut st)?,
        }
        data.told.back(ctx.pid as u32);
        // Also those of a new file: the guest's kernel takes their size for this inode, and
        // an open that comes to the old file after all must find that it is another.
        self.told(&ctx, &data, version(&st));

        Ok((st, self.cfg.attr_timeout))
    }

    /// The attributes, as the guest sees them, of the regular file that the host put in the
    /// place of `data`, whose host stat is `old`: the guest's kernel follows a name to the old
    /// file without asking, and `stat` would say the old size until that times out. ESTALE
    /// would have it look the name up, but fstat, which it does not tell from stat, would
    /// fail. `None`: the request is for the old file, or that cannot be said.
    /// The guest can still mean the old file: by an `O_PATH` descriptor, or a bind mount of it
    /// in the guest. That gets the new one's attributes while the names count, and the guest
    /// keeps them for `attr_timeout` more: about 11 s in all.
    /// Of a file with more than `MAX_NAMES` names, only those that are kept are compared.
    fn replaced_by(
        &self,
        data: &InodeData,
        old: &libc::stat64,
    ) -> io::Result<Option<libc::stat64>> {
        // An open FIFO, socket or device is not known here, nor is a working directory.
        if data.kind != libc::S_IFREG || data.open.load(Ordering::Relaxed) > 0 {
            return Ok(None);
        }
        let mut names = data.told.names(self.cfg.entry_timeout);
        // The guest may know by now that a name leads to another file.
        names.retain(|(parent, name)| self.names.get(*parent, name) == Some(data.inode));
        let still = names.iter().any(|(parent, name)| {
            let parent = self.inodes.read().unwrap().get(parent).cloned();
            let st = parent.and_then(|p| lstat_at(&p, name));
            st.is_some_and(|st| (st.st_dev, st.st_ino) == (old.st_dev, old.st_ino))
        });
        if still {
            return Ok(None);
        }
        let Some(((parent, name), others)) = names.split_first() else {
            return Ok(None);
        };
        let Ok(parent) = self.shared_inode(*parent) else {
            return Ok(None);
        };

        // Safe because this doesn't modify any memory and we check the return value.
        let fd = unsafe {
            libc::openat(
                parent.file.as_raw_fd(),
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            // The name is gone, or cannot be examined.
            return Ok(None);
        }
        // Safe because we just opened this fd.
        let f = unsafe { File::from_raw_fd(fd) };
        let (mut st, mnt_id) = statx(&f)?;
        if (st.st_dev, mnt_id) != (data.dev, data.mnt_id) {
            return Ok(None);
        }
        // Which of its names the guest means is not known, so all have to lead there.
        let same = others.iter().all(|(parent, name)| {
            let parent = self.shared_inode(*parent).ok();
            let other = parent.and_then(|p| lstat_at(&p, name));
            other.is_some_and(|o| (o.st_dev, o.st_ino) == (st.st_dev, st.st_ino))
        });
        if !same {
            return Ok(None);
        }
        self.guest_stat(&f, &mut st)?;
        // The guest's kernel gives an inode up that changes its type.
        Ok((st.st_mode & libc::S_IFMT == data.kind).then_some(st))
    }

    fn do_unlink(&self, parent: Inode, name: &CStr, flags: libc::c_int) -> io::Result<()> {
        let data = self.shared_inode(parent)?;
        let last = self.last_link(&data, name);

        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe { libc::unlinkat(data.file.as_raw_fd(), name.as_ptr(), flags) };
        if res == 0 {
            self.drop_link_owner(last);
            self.forget_name(parent, name);
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Whether the guest's ownership is kept in overrides: the server cannot change a host
    /// file's owner (no `CAP_SETUID`, so no `CAP_CHOWN` either in practice), and the share
    /// keeps `user.*` attributes (see `init`).
    fn virtual_owner(&self) -> bool {
        self.virtual_owner.load(Ordering::Relaxed)
    }

    /// The host name of guest attribute `name` (mapped only when `virtual_owner`); `refuse`
    /// is the error for a name the guest may not use.
    fn host_xattr(&self, name: &CStr, refuse: i32) -> io::Result<CString> {
        if !self.virtual_owner() {
            return Ok(name.to_owned());
        }
        let host = host_xattr_name(name.to_bytes()).ok_or(io::Error::from_raw_os_error(refuse))?;
        CString::new(host).map_err(|_| einval())
    }

    /// A descriptor of the regular file or folder open as `O_PATH` descriptor `file` that the
    /// extended attribute calls take (they refuse `O_PATH` ones): opened again, read-only,
    /// through `proc_self_fd`, which the server holds even where it has no `/proc`.
    fn xattr_fd(&self, file: &File) -> io::Result<File> {
        let name = CString::new(file.as_raw_fd().to_string()).map_err(|_| einval())?;
        // Safe because this doesn't modify any memory and we check the return value.
        let fd = unsafe {
            libc::openat(
                self.proc_self_fd.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // Safe because we just opened this fd.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    /// Whether the share keeps `user.*` attributes: asked of its root folder `root`. Only "not
    /// supported" says no; the server that cannot read its root's attributes finds out at the
    /// first entry.
    fn keeps_user_xattrs(&self, root: &File) -> bool {
        let Ok(f) = self.xattr_fd(root) else {
            return true;
        };
        // Safe because this writes no memory (size 0) and we check the return value.
        let res = unsafe {
            libc::fgetxattr(
                f.as_raw_fd(),
                OVERRIDE_KEY.as_ptr() as *const libc::c_char,
                std::ptr::null_mut(),
                0,
            )
        };
        res >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ENOTSUP)
    }

    /// The share's owner of an entry it keeps no guest owner for (see `Config::root_owned`).
    fn fallback_owner(&self, st: &mut libc::stat64) {
        if self.cfg.root_owned {
            st.st_uid = 0;
            st.st_gid = 0;
        }
    }

    /// `st` of `file` as the guest sees it. What the server keeps no guest owner for has the
    /// share's fallback owner; an override that cannot be read is an error, not the host's
    /// owner.
    fn guest_stat(&self, file: &File, st: &mut libc::stat64) -> io::Result<()> {
        if !self.virtual_owner() {
            return Ok(());
        }
        if !can_override(st.st_mode) {
            let key = (st.st_dev, st.st_ino);
            let record = self
                .link_owners
                .read()
                .unwrap()
                .get(&key)
                .map(|r| (r.uid, r.gid, r.born));
            match record {
                Some((uid, gid, born)) if born == birth(file) => {
                    st.st_uid = uid;
                    st.st_gid = gid;
                }
                // An earlier file's, which the host removed: it is nobody's now.
                Some((_, _, born)) => {
                    let mut m = self.link_owners.write().unwrap();
                    if m.get(&key).is_some_and(|r| r.born == born) {
                        m.remove(&key);
                    }
                    self.fallback_owner(st);
                }
                None => self.fallback_owner(st),
            }
            return Ok(());
        }
        let o = match self.xattr_fd(file) {
            Ok(f) => read_override(&f)?,
            // The server may not read the file (a host file of another user, or one without
            // its owner's read bit), nor so its override: the share's fallback owner.
            Err(e) if e.raw_os_error() == Some(libc::EACCES) => None,
            Err(e) => return Err(e),
        };
        self.fallback_owner(st);
        if let Some(o) = o {
            apply_override(st, o);
        }
        Ok(())
    }

    /// `file`'s stat as the guest sees it now.
    fn guest_now(&self, file: &File) -> io::Result<libc::stat64> {
        let mut st = stat(file)?;
        self.guest_stat(file, &mut st)?;
        Ok(st)
    }

    /// Keep `uid`, `gid` and `mode` (its permission bits) as the guest's in the override of
    /// the regular file or folder open as `f` (not `O_PATH`), whose host stat is `host`: the
    /// owner and group always, the mode where it is not the host's.
    fn write_guest(
        &self,
        f: &File,
        host: &libc::stat64,
        uid: u32,
        gid: u32,
        mode: u32,
    ) -> io::Result<()> {
        let mode = mode & 0o7777;
        let keep = (mode != host.st_mode & 0o7777).then_some(mode);
        write_override(f, &format_override(Some(uid), Some(gid), keep))
    }

    /// Note the guest's owner of a file that keeps no override (see `link_owners`); `u32::MAX`
    /// keeps the owner or group the guest sees now.
    fn own_link(&self, file: &File, st: &libc::stat64, uid: u32, gid: u32) -> io::Result<()> {
        let mut now = *st;
        self.guest_stat(file, &mut now)?;
        let uid = if uid == u32::MAX { now.st_uid } else { uid };
        let gid = if gid == u32::MAX { now.st_gid } else { gid };
        let born = birth(file);
        let mut m = self.link_owners.write().unwrap();
        match m.entry((st.st_dev, st.st_ino)) {
            btree_map::Entry::Occupied(mut r) => {
                let r = r.get_mut();
                (r.uid, r.gid, r.born) = (uid, gid, born);
            }
            btree_map::Entry::Vacant(v) => {
                let room = self.budget.take(LINK_OWNER)?;
                v.insert(LinkOwner {
                    uid,
                    gid,
                    born,
                    _room: room,
                });
            }
        }
        Ok(())
    }

    /// Before `name` in `parent` goes (unlink, rmdir, or a rename onto it): the key of the
    /// record of a file that keeps no override and has no other name, to drop once the name
    /// is gone.
    fn last_link(&self, parent: &InodeData, name: &CStr) -> Option<(u64, u64)> {
        if !self.virtual_owner() {
            return None;
        }
        let st = lstat_at(parent, name)?;
        (!can_override(st.st_mode) && st.st_nlink <= 1).then_some((st.st_dev, st.st_ino))
    }

    /// The name of `last_link` is gone: so is its record.
    fn drop_link_owner(&self, key: Option<(u64, u64)>) {
        if let Some(key) = key {
            self.link_owners.write().unwrap().remove(&key);
        }
    }

    /// Record a new entry's guest owner and mode (`mode`: its type and the guest's permission
    /// bits): the guest's caller, with the group of a folder whose guest mode has the setgid
    /// bit, which a new folder also gets (as Linux does). `file`: the new file itself, open
    /// (create); else the entry is opened by its name. When this fails, the entry is removed
    /// again, and the guest gets the error.
    fn own_new(
        &self,
        ctx: &Context,
        parent: &InodeData,
        name: &CStr,
        mode: u32,
        file: Option<&File>,
    ) -> io::Result<()> {
        if !self.virtual_owner() {
            return Ok(());
        }
        let opened;
        let f = match file {
            Some(f) => f,
            None => {
                // Safe because this doesn't modify any memory and we check the return value.
                let fd = unsafe {
                    libc::openat(
                        parent.file.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(io::Error::last_os_error());
                }
                // Safe because we just opened this fd.
                opened = unsafe { File::from_raw_fd(fd) };
                &opened
            }
        };
        let st = stat(f)?;
        // What has the name is what was just made: of its type, and the server's.
        if st.st_mode & libc::S_IFMT != mode & libc::S_IFMT || Some(st.st_uid) != self.my_uid {
            return Err(io::Error::from_raw_os_error(libc::EIO));
        }
        let done = self.guest_now(&parent.file).and_then(|up| {
            let (gid, mode) = if up.st_mode & libc::S_ISGID != 0 {
                let dir = mode & libc::S_IFMT == libc::S_IFDIR;
                (up.st_gid, if dir { mode | libc::S_ISGID } else { mode })
            } else {
                (ctx.gid, mode)
            };
            if !can_override(st.st_mode) {
                self.own_link(f, &st, ctx.uid, gid)
            } else if file.is_some() {
                self.write_guest(f, &st, ctx.uid, gid, mode)
            } else {
                self.write_guest(&self.xattr_fd(f)?, &st, ctx.uid, gid, mode)
            }
        });
        if done.is_err() {
            self.undo_new(parent, name, &st);
        }
        done
    }

    /// Remove `name` in `parent` again, if it is still the entry `made` that was just made
    /// there: without its guest owner it would be the host user's.
    fn undo_new(&self, parent: &InodeData, name: &CStr, made: &libc::stat64) {
        let Some(st) = lstat_at(parent, name) else {
            return;
        };
        if (st.st_dev, st.st_ino) != (made.st_dev, made.st_ino) {
            return;
        }
        let flags = if made.st_mode & libc::S_IFMT == libc::S_IFDIR {
            libc::AT_REMOVEDIR
        } else {
            0
        };
        // Safe because this doesn't modify any memory. Nothing more to do if it fails.
        unsafe { libc::unlinkat(parent.file.as_raw_fd(), name.as_ptr(), flags) };
        self.drop_link_owner(Some((st.st_dev, st.st_ino)));
    }

    /// chown for the guest when the server cannot: the override's owner and group, or the
    /// record of a file that keeps no override. `u32::MAX` keeps the one it has.
    fn chown_virtual(&self, file: &File, uid: u32, gid: u32) -> io::Result<()> {
        let st = stat(file)?;
        if !can_override(st.st_mode) {
            return self.own_link(file, &st, uid, gid);
        }
        let mut now = st;
        self.guest_stat(file, &mut now)?;
        let uid = if uid == u32::MAX { now.st_uid } else { uid };
        let gid = if gid == u32::MAX { now.st_gid } else { gid };
        self.write_guest(&self.xattr_fd(file)?, &st, uid, gid, now.st_mode)
    }

    /// chmod for the guest of a regular file or folder: the override gets the mode, the host
    /// `host_bits` of it. The override is written first, as it is what the guest sees, and put
    /// back as it was when the host's chmod fails.
    fn chmod_virtual(&self, file: &File, mode: u32) -> io::Result<()> {
        let st = stat(file)?;
        let mut now = st;
        self.guest_stat(file, &mut now)?;
        let dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        let host = host_bits(mode, dir, self.cfg.root_owned);
        let f = self.xattr_fd(file)?;
        let before = read_override(&f)?;
        let mut after = st;
        after.st_mode = (st.st_mode & libc::S_IFMT) | host;
        self.write_guest(&f, &after, now.st_uid, now.st_gid, mode)?;
        // Safe because this doesn't modify any memory and we check the return value.
        if st.st_mode & 0o7777 != host && unsafe { libc::fchmod(f.as_raw_fd(), host) } < 0 {
            let e = io::Error::last_os_error();
            let _ = match before {
                Some(o) => write_override(&f, &format_override(o.0, o.1, o.2)),
                None => remove_override(&f),
            };
            return Err(e);
        }
        Ok(())
    }

    /// A write, a truncation or a chown by a caller without `CAP_FSETID` (the guest's kernel
    /// says so) takes the setuid and setgid bits off a regular file. The host's kernel does
    /// that for the host's mode; the guest's is in the override.
    fn kill_suidgid(&self, file: &File) -> io::Result<()> {
        if !self.virtual_owner() {
            return Ok(());
        }
        let st = stat(file)?;
        if st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Ok(());
        }
        let mut now = st;
        self.guest_stat(file, &mut now)?;
        let mode = killed_suidgid(now.st_mode & 0o7777);
        if mode == now.st_mode & 0o7777 {
            return Ok(());
        }
        self.write_guest(&self.xattr_fd(file)?, &st, now.st_uid, now.st_gid, mode)
    }

    /// `create`'s open when the server keeps the guest's owners (`flags`: the guest's, `mode`:
    /// the new file's guest permission bits). A new file gets the caller as its owner. The
    /// guest's kernel sends a create only for a name it takes for free, and checks no
    /// permission on the file it gets back (it is new). A file that has the name already (made
    /// on the host, or through another share, after the guest's kernel last looked) is
    /// therefore not opened here: ESTALE has the guest's kernel look the name up again and open
    /// the file as any other, with its check of the caller against the guest's owner and mode.
    /// With `O_EXCL` it is EEXIST, as asked.
    fn create_virtual(
        &self,
        ctx: &Context,
        parent: &InodeData,
        name: &CStr,
        flags: i32,
        mode: u32,
    ) -> io::Result<(File, bool)> {
        let excl = flags & libc::O_EXCL != 0;
        let flags = flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_CREAT | libc::O_EXCL;
        let host = host_bits(mode, false, self.cfg.root_owned);
        match open_file(parent.file.as_raw_fd(), name, flags, host) {
            Ok((file, append_only)) => {
                self.own_new(ctx, parent, name, libc::S_IFREG | mode, Some(&file))?;
                Ok((file, append_only))
            }
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) && !excl => {
                Err(io::Error::from_raw_os_error(libc::ESTALE))
            }
            Err(e) => Err(e),
        }
    }

    fn set_creds(
        &self,
        uid: libc::uid_t,
        gid: libc::gid_t,
    ) -> io::Result<(Option<ScopedUid>, Option<ScopedGid>)> {
        // The server makes the entry as itself for any guest caller, and `own_new` records the
        // caller as its owner. The guest's kernel has checked the caller's permission (virtiofs
        // mounts with `default_permissions`); the server switches to no other host uid either way.
        if self.virtual_owner() {
            return Ok((None, None));
        }
        // Change the gid first, since once we change the uid we lose the capability to change the gid.
        let scoped_gid = if gid == 0 || self.my_gid == Some(gid) {
            // Always allow "root" accesses even if we don't have root powers.
            // This means guest processes running as root can use /tmp (though
            // the files will not be actually owned by root), which is desirable.
            None
        } else if self.my_gid.is_some() {
            // Reject writes as any other gid if we do not have setgid
            // privileges.
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        } else {
            ScopedGid::new(gid)?
        };

        // Same logic as above, for uid.
        let scoped_uid = if uid == 0 || self.my_uid == Some(uid) {
            None
        } else if self.my_uid.is_some() {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        } else {
            ScopedUid::new(uid)?
        };

        Ok((scoped_uid, scoped_gid))
    }
}

fn forget_one(
    inodes: &mut MultikeyBTreeMap<Inode, InodeAltKey, Arc<InodeData>>,
    inode: Inode,
    count: u64,
) {
    if let Some(data) = inodes.get(&inode) {
        // Acquiring the write lock on the inode map prevents new lookups from incrementing the
        // refcount but there is the possibility that a previous lookup already acquired a
        // reference to the inode data and is in the process of updating the refcount so we need
        // to loop here until we can decrement successfully.
        loop {
            let refcount = data.refcount.load(Ordering::Relaxed);

            // Saturating sub because it doesn't make sense for a refcount to go below zero and
            // we don't want misbehaving clients to cause integer overflow.
            let new_count = refcount.saturating_sub(count);

            // Synchronizes with the acquire load in `lookup`.
            if data
                .refcount
                .compare_exchange(refcount, new_count, Ordering::Release, Ordering::Relaxed)
                .unwrap()
                == refcount
            {
                if new_count == 0 {
                    // We just removed the last refcount for this inode. There's no need for an
                    // acquire fence here because we hold a write lock on the inode map and any
                    // thread that is waiting to do a forget on the same inode will have to wait
                    // until we release the lock. So there's is no other release store for us to
                    // synchronize with before deleting the entry.
                    inodes.remove(&inode);
                }
                break;
            }
        }
    }
}

impl FileSystem for PassthroughFs {
    type Inode = Inode;
    type Handle = Handle;

    /// "No such file" means that the host moved the file out of the share since the guest
    /// looked it up. ESTALE says so: the guest's kernel looks the name up again and repeats
    /// the system call, instead of failing until its entry times out.
    fn inode_error(&self, ctx: Context, inode: Inode, e: io::Error) -> io::Error {
        let gone = e.raw_os_error() == Some(libc::ENOENT);
        match gone && self.answer(&ctx, inode, true, Kind::Other) == Answer::SendBack {
            true => io::Error::from_raw_os_error(libc::ESTALE),
            false => e,
        }
    }

    fn init(&self, capable: FsOptions) -> io::Result<FsOptions> {
        let root = CString::new(self.cfg.root_dir.as_str()).expect("CString::new failed");

        // Safe because this doesn't modify any memory and we check the return value.
        // We use `O_PATH` because we just want this for traversing the directory tree
        // and not for actually reading the contents.
        let fd = unsafe {
            libc::openat(
                libc::AT_FDCWD,
                root.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // Safe because we just opened this fd above.
        let f = unsafe { File::from_raw_fd(fd) };

        let (st, mnt_id) = statx(&f)?;

        // A server that cannot chown keeps the guest's owners in `user.*` attributes, if the
        // host file system has them. The guest's writable root file system is not served without: its
        // files would be the host user's, which can be the uid of the guest's workload. Any
        // other share is served as before, with the host's owners.
        if self.my_uid.is_some() {
            if self.keeps_user_xattrs(&f) {
                self.virtual_owner.store(true, Ordering::Relaxed);
            } else if self.cfg.root_owned && self.cfg.read_only {
                // Nothing is written there, so no owner needs keeping: every entry is root's.
                self.virtual_owner.store(true, Ordering::Relaxed);
            } else if self.cfg.root_owned {
                error!(
                    "virtio-fs: {} keeps no user.* extended attributes, where a server that \
                     cannot chown keeps the guest's owners: not served",
                    self.cfg.root_dir
                );
                return Err(io::Error::from_raw_os_error(libc::ENOTSUP));
            } else {
                warn!(
                    "virtio-fs: {} keeps no user.* extended attributes: served with the \
                     host's owners",
                    self.cfg.root_dir
                );
            }
        }

        // Safe because this doesn't modify any memory and there is no need to check the return
        // value because this system call always succeeds. We need to clear the umask here because
        // we want the client to be able to set all the bits in the mode.
        unsafe { libc::umask(0o000) };

        let mut inodes = self.inodes.write().unwrap();

        // Not sure why the root inode gets a refcount of 2 but that's what libfuse does.
        let room = self.budget.count(size_of::<InodeData>() + budget::INODE);
        inodes.insert(
            fuse::ROOT_ID,
            InodeAltKey {
                ino: st.st_ino,
                dev: st.st_dev,
                mnt_id,
            },
            Arc::new(InodeData {
                inode: fuse::ROOT_ID,
                file: f,
                kind: st.st_mode & libc::S_IFMT,
                dev: st.st_dev,
                mnt_id,
                refcount: AtomicU64::new(2),
                told: Told::default(),
                open: AtomicU64::new(0),
                _room: room,
            }),
        );

        let mut opts = FsOptions::DO_READDIRPLUS | FsOptions::READDIRPLUS_AUTO;
        if self.cfg.writeback && capable.contains(FsOptions::WRITEBACK_CACHE) {
            opts |= FsOptions::WRITEBACK_CACHE;
            self.writeback.store(true, Ordering::Relaxed);
        }

        if capable.contains(FsOptions::SUBMOUNTS) {
            opts |= FsOptions::SUBMOUNTS;
            self.announce_submounts.store(true, Ordering::Relaxed);
        }

        Ok(opts)
    }

    fn destroy(&self) {
        self.handles.write().unwrap().clear();
        self.inodes.write().unwrap().clear();
        self.names.clear();
    }

    fn statfs(&self, _ctx: Context, inode: Inode) -> io::Result<libc::statvfs64> {
        let data = self
            .inodes
            .read()
            .unwrap()
            .get(&inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let mut out = MaybeUninit::<libc::statvfs64>::zeroed();

        // Safe because this will only modify `out` and we check the return value.
        let res = unsafe { libc::fstatvfs64(data.file.as_raw_fd(), out.as_mut_ptr()) };
        if res == 0 {
            // Safe because the kernel guarantees that `out` has been initialized.
            Ok(unsafe { out.assume_init() })
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn lookup(&self, ctx: Context, parent: Inode, name: &CStr) -> io::Result<Entry> {
        let entry = match self.find(ctx, parent, name) {
            // Not in the folder that the guest knows, which is no longer the one of that
            // name. The guest's kernel asks twice within one try for a name it has had: to
            // check it, and, as that fails, to find it anew. The first gets the plain
            // answer, or the ESTALE would be lost on the check, and the second be taken for
            // the retry.
            Err(e)
                if e.raw_os_error() == Some(libc::ENOENT)
                    && self.moved(parent)
                    && !self.forget_name(parent, name)
                    && self.answer(&ctx, parent, true, Kind::Lookup) == Answer::SendBack =>
            {
                return Err(io::Error::from_raw_os_error(libc::ESTALE));
            }
            r => r?,
        };
        if let Some(data) = self.inodes.read().unwrap().get(&entry.inode) {
            data.told.back(ctx.pid as u32);
            self.told(&ctx, data, version(&entry.attr));
            data.told.found();
        }
        Ok(entry)
    }

    fn forget(&self, _ctx: Context, inode: Inode, count: u64) {
        let mut inodes = self.inodes.write().unwrap();

        self.forget_refs(&mut inodes, inode, count)
    }

    fn batch_forget(&self, _ctx: Context, requests: Vec<(Inode, u64)>) {
        let mut inodes = self.inodes.write().unwrap();

        for (inode, count) in requests {
            self.forget_refs(&mut inodes, inode, count)
        }
    }

    fn opendir(
        &self,
        ctx: Context,
        inode: Inode,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        self.do_open(ctx, inode, false, flags | (libc::O_DIRECTORY as u32))
    }

    fn releasedir(
        &self,
        _ctx: Context,
        inode: Inode,
        _flags: u32,
        handle: Handle,
    ) -> io::Result<()> {
        self.do_release(inode, handle)
    }

    fn mkdir(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        self.room_to_make(name)?;
        if extensions.secctx.is_some() {
            unimplemented!("SECURITY_CTX is not supported and should not be used by the guest");
        }

        let (_uid, _gid) = self.set_creds(ctx.uid, ctx.gid)?;
        let data = self.shared_inode(parent)?;

        let guest_mode = mode & !umask;
        let host_mode = if self.virtual_owner() {
            host_bits(guest_mode, true, self.cfg.root_owned)
        } else {
            guest_mode
        };
        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe { libc::mkdirat(data.file.as_raw_fd(), name.as_ptr(), host_mode) };
        if res == 0 {
            self.own_new(&ctx, &data, name, libc::S_IFDIR | guest_mode, None)?;
            self.entry(ctx, parent, name)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn rmdir(&self, _ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        self.do_unlink(parent, name, libc::AT_REMOVEDIR)
    }

    fn readdir<F>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry) -> io::Result<usize>,
    {
        self.do_readdir(inode, handle, size, offset, add_entry)
    }

    fn readdirplus<F>(
        &self,
        ctx: Context,
        inode: Inode,
        handle: Handle,
        size: u32,
        offset: u64,
        mut add_entry: F,
    ) -> io::Result<()>
    where
        F: FnMut(DirEntry, Entry) -> io::Result<usize>,
    {
        self.do_readdir(inode, handle, size, offset, |dir_entry| {
            // The name comes without a '\0' at its end.
            let name = CString::new(dir_entry.name).map_err(|_| einval())?;
            // The guest's kernel knows these, and does not take them in.
            let entry = match dir_entry.name {
                b"." | b".." => no_entry(),
                // Without room for it, or if it has just gone, the name alone: the guest
                // looks it up if it needs it.
                _ => self.entry(ctx, inode, &name).unwrap_or_else(|_| no_entry()),
            };

            let inode = entry.inode;
            let added = add_entry(dir_entry, entry);
            // The guest does not get this one, and so will not forget it.
            if inode != 0 && !matches!(added, Ok(n) if n > 0) {
                self.forget(ctx, inode, 1);
            }
            added
        })
    }

    fn open(
        &self,
        ctx: Context,
        inode: Inode,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<(Option<Handle>, OpenOptions)> {
        self.do_open(ctx, inode, kill_priv, flags)
    }

    fn release(
        &self,
        _ctx: Context,
        inode: Inode,
        _flags: u32,
        handle: Handle,
        _flush: bool,
        _flock_release: bool,
        _lock_owner: Option<u64>,
    ) -> io::Result<()> {
        self.do_release(inode, handle)
    }

    fn create(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        kill_priv: bool,
        flags: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<(Entry, Option<Handle>, OpenOptions)> {
        self.room_to_make(name)?;
        let room = self.handle_room()?;
        if extensions.secctx.is_some() {
            unimplemented!("SECURITY_CTX is not supported and should not be used by the guest");
        }

        let (_uid, _gid) = self.set_creds(ctx.uid, ctx.gid)?;
        let _killpriv_guard = if kill_priv {
            drop_effective_cap(Capability::CAP_FSETID)?
        } else {
            None
        };

        let data = self.shared_inode(parent)?;

        let guest_mode = mode & !(umask & 0o777);
        let (file, append_only) = if self.virtual_owner() {
            self.create_virtual(&ctx, &data, name, flags as i32, guest_mode)?
        } else {
            open_file(
                data.file.as_raw_fd(),
                name,
                flags as i32 | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                guest_mode,
            )?
        };

        let entry = self.entry(ctx, parent, name)?;

        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        let data = HandleData {
            inode: entry.inode,
            file: RwLock::new(file),
            append_only,
            exported: Default::default(),
            _room: room,
        };

        self.insert_handle(handle, data);

        let mut opts = OpenOptions::empty();
        match self.cfg.cache_policy {
            _ if append_only => opts |= OpenOptions::DIRECT_IO,
            CachePolicy::Never => opts |= OpenOptions::DIRECT_IO,
            CachePolicy::Always => opts |= OpenOptions::KEEP_CACHE,
            _ => {}
        };

        Ok((entry, Some(handle), opts))
    }

    fn unlink(&self, _ctx: Context, parent: Inode, name: &CStr) -> io::Result<()> {
        self.do_unlink(parent, name, 0)
    }

    fn read<W: io::Write + ZeroCopyWriter>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        mut w: W,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        _flags: u32,
    ) -> io::Result<usize> {
        debug!("read: {inode:?}");
        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        // This is safe because write_from uses preadv64, so the underlying file descriptor
        // offset is not affected by this operation.
        let f = data.file.read().unwrap();
        w.write_from(&f, size as usize, offset)
    }

    fn write<R: io::Read + ZeroCopyReader>(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        mut r: R,
        size: u32,
        offset: u64,
        _lock_owner: Option<u64>,
        delayed_write: bool,
        kill_priv: bool,
        flags: u32,
    ) -> io::Result<usize> {
        let _killpriv_guard = if kill_priv {
            // We need to drop FSETID during a write so that the kernel will remove setuid
            // or setgid bits from the file if it was written to by someone other than the
            // owner.
            drop_effective_cap(Capability::CAP_FSETID)?
        } else {
            None
        };

        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        if kill_priv && self.virtual_owner() {
            let file = self.inodes.read().unwrap().get(&inode).cloned();
            self.kill_suidgid(&file.ok_or_else(ebadf)?.file)?;
        }

        let append = flags & libc::O_APPEND as u32 != 0 && !delayed_write;
        // The guest can map such a file shared and writable. What it changed there comes as
        // a delayed write: it is refused, and msync or fsync says so.
        if data.append_only && !append {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }

        let f = data.file.read().unwrap();
        // Append-only handles still have O_APPEND, which Linux honors even for pwritev.
        let n = if append && !data.append_only && !self.writeback.load(Ordering::Relaxed) {
            r.append_to(&f, size as usize)
        } else {
            r.read_to(&f, size as usize, offset)
        }?;
        self.guest_wrote(inode, &f, offset.saturating_add(n as u64));
        Ok(n)
    }

    fn getattr(
        &self,
        ctx: Context,
        inode: Inode,
        _handle: Option<Handle>,
    ) -> io::Result<(libc::stat64, Duration)> {
        self.do_getattr(ctx, inode, true)
    }

    fn setattr(
        &self,
        ctx: Context,
        inode: Inode,
        attr: libc::stat64,
        handle: Option<Handle>,
        valid: SetattrValid,
    ) -> io::Result<(libc::stat64, Duration)> {
        // ftruncate says its handle, so without one it is truncate, by a path.
        if handle.is_none() {
            self.check_change(&ctx, inode, valid.contains(SetattrValid::SIZE), false)?;
        }
        let inode_data = self.inode_or_open(inode)?;

        enum Data {
            Handle(RawFd),
            ProcPath(CString),
        }

        // If we have a handle then use it otherwise get a new fd from the inode.
        let data = if let Some(handle) = handle {
            let hd = self
                .handles
                .read()
                .unwrap()
                .get(&handle)
                .filter(|hd| hd.inode == inode)
                .cloned()
                .ok_or_else(ebadf)?;

            let fd = hd.file.write().unwrap().as_raw_fd();
            Data::Handle(fd)
        } else {
            let pathname = CString::new(format!("{}", inode_data.file.as_raw_fd()))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            Data::ProcPath(pathname)
        };

        // A fifo, socket or device node keeps its mode on the host, where the server, its
        // owner, can change it.
        if valid.contains(SetattrValid::MODE)
            && self.virtual_owner()
            && can_override(inode_data.kind)
        {
            self.chmod_virtual(&inode_data.file, attr.st_mode)?;
        } else if valid.contains(SetattrValid::MODE) {
            // Safe because this doesn't modify any memory and we check the return value.
            let res = unsafe {
                match data {
                    Data::Handle(fd) => libc::fchmod(fd, attr.st_mode),
                    Data::ProcPath(ref p) => {
                        libc::fchmodat(self.proc_self_fd.as_raw_fd(), p.as_ptr(), attr.st_mode, 0)
                    }
                }
            };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        if valid.intersects(SetattrValid::UID | SetattrValid::GID) && self.virtual_owner() {
            let uid = if valid.contains(SetattrValid::UID) {
                attr.st_uid
            } else {
                u32::MAX
            };
            let gid = if valid.contains(SetattrValid::GID) {
                attr.st_gid
            } else {
                u32::MAX
            };
            self.chown_virtual(&inode_data.file, uid, gid)?;
        } else if valid.intersects(SetattrValid::UID | SetattrValid::GID) {
            let uid = if valid.contains(SetattrValid::UID) {
                attr.st_uid
            } else {
                // Cannot use -1 here because these are unsigned values.
                u32::MAX
            };
            let gid = if valid.contains(SetattrValid::GID) {
                attr.st_gid
            } else {
                // Cannot use -1 here because these are unsigned values.
                u32::MAX
            };

            // Safe because this is a constant value and a valid C string.
            let empty = unsafe { CStr::from_bytes_with_nul_unchecked(EMPTY_CSTR) };

            // Safe because this doesn't modify any memory and we check the return value.
            let res = unsafe {
                libc::fchownat(
                    inode_data.file.as_raw_fd(),
                    empty.as_ptr(),
                    uid,
                    gid,
                    libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        if valid.contains(SetattrValid::SIZE) {
            // Safe because this doesn't modify any memory and we check the return value.
            let res = match data {
                Data::Handle(fd) => unsafe { libc::ftruncate(fd, attr.st_size) },
                _ => {
                    // There is no `ftruncateat` so we need to get a new fd and truncate it.
                    let (f, _) = self.open_inode(inode, libc::O_NONBLOCK | libc::O_RDWR)?;
                    unsafe { libc::ftruncate(f.as_raw_fd(), attr.st_size) }
                }
            };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }
            inode_data.told.truncated(attr.st_size);
        }

        // The guest's kernel asks for it with a truncation or a chown by a caller without
        // `CAP_FSETID`; the host's kernel does it only for the host's mode.
        if valid.contains(SetattrValid::KILL_SUIDGID) {
            self.kill_suidgid(&inode_data.file)?;
        }

        if valid.intersects(SetattrValid::ATIME | SetattrValid::MTIME) {
            let mut tvs = [
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                },
            ];

            if valid.contains(SetattrValid::ATIME_NOW) {
                tvs[0].tv_nsec = libc::UTIME_NOW;
            } else if valid.contains(SetattrValid::ATIME) {
                tvs[0].tv_sec = attr.st_atime;
                tvs[0].tv_nsec = attr.st_atime_nsec;
            }

            if valid.contains(SetattrValid::MTIME_NOW) {
                tvs[1].tv_nsec = libc::UTIME_NOW;
            } else if valid.contains(SetattrValid::MTIME) {
                tvs[1].tv_sec = attr.st_mtime;
                tvs[1].tv_nsec = attr.st_mtime_nsec;
            }

            // Safe because this doesn't modify any memory and we check the return value.
            let res = match data {
                Data::Handle(fd) => unsafe { libc::futimens(fd, tvs.as_ptr()) },
                Data::ProcPath(ref p) => unsafe {
                    libc::utimensat(self.proc_self_fd.as_raw_fd(), p.as_ptr(), tvs.as_ptr(), 0)
                },
            };
            if res < 0 {
                return Err(io::Error::last_os_error());
            }
        }

        self.do_getattr(ctx, inode, false)
    }

    fn rename(
        &self,
        ctx: Context,
        olddir: Inode,
        oldname: &CStr,
        newdir: Inode,
        newname: &CStr,
        flags: u32,
    ) -> io::Result<()> {
        let old_inode = self.shared_inode(olddir)?;
        let new_inode = self.shared_inode(newdir)?;
        // What has the new name goes, unless the two swap, or both names are the file's.
        let last = if flags & libc::RENAME_EXCHANGE == 0 {
            let old = lstat_at(&old_inode, oldname).map(|st| (st.st_dev, st.st_ino));
            self.last_link(&new_inode, newname)
                .filter(|k| Some(*k) != old)
        } else {
            None
        };

        // Safe because this doesn't modify any memory and we check the return value.
        // TODO: Switch to libc::renameat2 once https://github.com/rust-lang/libc/pull/1508 lands
        // and we have glibc 2.28.
        let res = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                old_inode.file.as_raw_fd(),
                oldname.as_ptr(),
                new_inode.file.as_raw_fd(),
                newname.as_ptr(),
                flags,
            )
        };
        if res == 0 {
            // It happened; what follows is only what we know of the names.
            self.drop_link_owner(last);
            self.forget_name(newdir, newname);
            let _ = self.renamed(ctx, (olddir, oldname), (newdir, newname));
            if flags & libc::RENAME_EXCHANGE != 0 {
                let _ = self.renamed(ctx, (newdir, newname), (olddir, oldname));
            }
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn mknod(
        &self,
        ctx: Context,
        parent: Inode,
        name: &CStr,
        mode: u32,
        rdev: u32,
        umask: u32,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        self.room_to_make(name)?;
        if extensions.secctx.is_some() {
            unimplemented!("SECURITY_CTX is not supported and should not be used by the guest");
        }

        // The guest makes no device nodes on the host. The one numbered 0 is none; overlayfs
        // marks removed files with it.
        let kind = mode & libc::S_IFMT as u32;
        if (kind == libc::S_IFBLK as u32 || kind == libc::S_IFCHR as u32) && rdev != 0 {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }

        let (_uid, _gid) = self.set_creds(ctx.uid, ctx.gid)?;
        let data = self.shared_inode(parent)?;

        // A regular file gets the host mode of one that `create` makes.
        let guest_mode = if kind == 0 {
            libc::S_IFREG | (mode & !umask)
        } else {
            mode & !umask
        };
        let host_mode = if self.virtual_owner() && guest_mode & libc::S_IFMT == libc::S_IFREG {
            libc::S_IFREG | host_bits(guest_mode, false, self.cfg.root_owned)
        } else {
            guest_mode
        };
        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe {
            libc::mknodat(
                data.file.as_raw_fd(),
                name.as_ptr(),
                host_mode as libc::mode_t,
                u64::from(rdev),
            )
        };

        if res < 0 {
            Err(io::Error::last_os_error())
        } else {
            self.own_new(&ctx, &data, name, guest_mode, None)?;
            self.entry(ctx, parent, name)
        }
    }

    fn link(
        &self,
        ctx: Context,
        inode: Inode,
        newparent: Inode,
        newname: &CStr,
    ) -> io::Result<Entry> {
        self.room_to_make(newname)?;
        self.check_change(&ctx, inode, true, true)?;
        let data = self.shared_inode(inode)?;
        let new_inode = self.shared_inode(newparent)?;

        let procname = CString::new(format!("{}", data.file.as_raw_fd()))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe {
            libc::linkat(
                self.proc_self_fd.as_raw_fd(),
                procname.as_ptr(),
                new_inode.file.as_raw_fd(),
                newname.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if res == 0 {
            self.sent_back.done(ctx.pid as u32);
            self.entry(ctx, newparent, newname)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn symlink(
        &self,
        ctx: Context,
        linkname: &CStr,
        parent: Inode,
        name: &CStr,
        extensions: Extensions,
    ) -> io::Result<Entry> {
        self.room_to_make(name)?;
        // Set security context on symlink.
        if extensions.secctx.is_some() {
            unimplemented!("SECURITY_CTX is not supported and should not be used by the guest");
        }

        let (_uid, _gid) = self.set_creds(ctx.uid, ctx.gid)?;
        let data = self.shared_inode(parent)?;

        // Safe because this doesn't modify any memory and we check the return value.
        let res =
            unsafe { libc::symlinkat(linkname.as_ptr(), data.file.as_raw_fd(), name.as_ptr()) };
        if res == 0 {
            self.own_new(&ctx, &data, name, libc::S_IFLNK | 0o777, None)?;
            self.entry(ctx, parent, name)
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn readlink(&self, ctx: Context, inode: Inode) -> io::Result<Vec<u8>> {
        self.check_link(&ctx, inode)?;
        let data = self.inode_or_open(inode)?;

        let mut buf = vec![0; libc::PATH_MAX as usize];

        // Safe because this is a constant value and a valid C string.
        let empty = unsafe { CStr::from_bytes_with_nul_unchecked(EMPTY_CSTR) };

        // Safe because this will only modify the contents of `buf` and we check the return value.
        let res = unsafe {
            libc::readlinkat(
                data.file.as_raw_fd(),
                empty.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
            )
        };
        if res < 0 {
            return Err(io::Error::last_os_error());
        }

        buf.resize(res as usize, 0);
        Ok(buf)
    }

    fn flush(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        _lock_owner: u64,
    ) -> io::Result<()> {
        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        // Since this method is called whenever an fd is closed in the client, we can emulate that
        // behavior by doing the same thing (dup-ing the fd and then immediately closing it). Safe
        // because this doesn't modify any memory and we check the return values.
        unsafe {
            let newfd = libc::dup(data.file.write().unwrap().as_raw_fd());
            if newfd < 0 {
                return Err(io::Error::last_os_error());
            }

            if libc::close(newfd) < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }
    }

    fn fsync(&self, _ctx: Context, inode: Inode, datasync: bool, handle: Handle) -> io::Result<()> {
        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let fd = data.file.write().unwrap().as_raw_fd();

        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe {
            if datasync {
                libc::fdatasync(fd)
            } else {
                libc::fsync(fd)
            }
        };

        if res == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn fsyncdir(
        &self,
        ctx: Context,
        inode: Inode,
        datasync: bool,
        handle: Handle,
    ) -> io::Result<()> {
        self.fsync(ctx, inode, datasync, handle)
    }

    fn access(&self, ctx: Context, inode: Inode, mask: u32) -> io::Result<()> {
        let data = self.inode_or_open(inode)?;

        let mut st = stat(&data.file)?;
        self.guest_stat(&data.file, &mut st)?;
        let mode = mask as i32 & (libc::R_OK | libc::W_OK | libc::X_OK);

        if mode == libc::F_OK {
            // The file exists since we were able to call `stat(2)` on it.
            return Ok(());
        }

        // We use ctx.uid/ctx.gid for these checks, but when idmapped mounts
        // support is enabled on the guest side, it means that "default_permissions"
        // flag is set on virtiofs mount and FUSE_ACCESS request should never be
        // sent to the userspace. Please, refer to the kernel commit
        // ("fs/fuse: warn if fuse_access is called when idmapped mounts are allowed").
        // In case when idmapped mounts are not enabled we are good to rely on ctx.uid/ctx.gid values.

        if (mode & libc::R_OK) != 0
            && ctx.uid != 0
            && (st.st_uid != ctx.uid || st.st_mode & 0o400 == 0)
            && (st.st_gid != ctx.gid || st.st_mode & 0o040 == 0)
            && st.st_mode & 0o004 == 0
        {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }

        if (mode & libc::W_OK) != 0
            && ctx.uid != 0
            && (st.st_uid != ctx.uid || st.st_mode & 0o200 == 0)
            && (st.st_gid != ctx.gid || st.st_mode & 0o020 == 0)
            && st.st_mode & 0o002 == 0
        {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }

        // root can only execute something if it is executable by one of the owner, the group, or
        // everyone.
        if (mode & libc::X_OK) != 0
            && (ctx.uid != 0 || st.st_mode & 0o111 == 0)
            && (st.st_uid != ctx.uid || st.st_mode & 0o100 == 0)
            && (st.st_gid != ctx.gid || st.st_mode & 0o010 == 0)
            && st.st_mode & 0o001 == 0
        {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }

        Ok(())
    }

    fn setxattr(
        &self,
        ctx: Context,
        inode: Inode,
        name: &CStr,
        value: &[u8],
        flags: u32,
    ) -> io::Result<()> {
        if !self.cfg.xattr {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }
        // The server's own record of the guest's ownership is not the guest's to change, and
        // trusted.* is kept under user.virtiofs. when the server cannot set it.
        let mapped = self.virtual_owner() && name.to_bytes().starts_with(b"trusted.");
        let name = self.host_xattr(name, libc::EPERM)?;
        let name = name.as_c_str();
        // A mapped name is a `user.*` one on the host, which Linux keeps on regular files and
        // folders only. "Not supported" is what overlayfs takes in its stride (it then works
        // without), where the host's EPERM would fail its copy-up.
        if mapped {
            let kind = self.inodes.read().unwrap().get(&inode).map(|d| d.kind);
            if !kind.is_some_and(can_override) {
                return Err(io::Error::from_raw_os_error(libc::EOPNOTSUPP));
            }
        }

        self.check_change(&ctx, inode, false, false)?;

        // The f{set,get,remove,list}xattr functions don't work on an fd opened with `O_PATH` so we
        // need to get a new fd. This doesn't work for symlinks, so we use the l* family of
        // functions in that case.
        let res = match self.open_inode_or_path(inode, libc::O_RDONLY | libc::O_NONBLOCK)? {
            FileOrLink::File(file) => {
                // Safe because this doesn't modify any memory and we check the return value.
                unsafe {
                    libc::fsetxattr(
                        file.as_raw_fd(),
                        name.as_ptr(),
                        value.as_ptr() as *const libc::c_void,
                        value.len(),
                        flags as libc::c_int,
                    )
                }
            }
            FileOrLink::Link(link) => {
                // Safe because this doesn't modify any memory and we check the return value.
                unsafe {
                    libc::lsetxattr(
                        link.as_ptr(),
                        name.as_ptr(),
                        value.as_ptr() as *const libc::c_void,
                        value.len(),
                        flags as libc::c_int,
                    )
                }
            }
        };

        if res == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn getxattr(
        &self,
        _ctx: Context,
        inode: Inode,
        name: &CStr,
        size: u32,
    ) -> io::Result<GetxattrReply> {
        if !self.cfg.xattr {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }

        let name = self.host_xattr(name, libc::ENODATA)?;
        let name = name.as_c_str();

        let mut buf = vec![0; size as usize];

        // The f{set,get,remove,list}xattr functions don't work on an fd opened with `O_PATH` so we
        // need to get a new fd. This doesn't work for symlinks, so we use the l* family of
        // functions in that case.
        let res = match self.open_inode_or_path(inode, libc::O_RDONLY | libc::O_NONBLOCK)? {
            FileOrLink::File(file) => {
                // Safe because this will only modify the contents of `buf`.
                unsafe {
                    libc::fgetxattr(
                        file.as_raw_fd(),
                        name.as_ptr(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        size as libc::size_t,
                    )
                }
            }
            FileOrLink::Link(link) => {
                // Safe because this will only modify the contents of `buf`.
                unsafe {
                    libc::lgetxattr(
                        link.as_ptr(),
                        name.as_ptr(),
                        buf.as_mut_ptr() as *mut libc::c_void,
                        size as libc::size_t,
                    )
                }
            }
        };

        if res < 0 {
            return Err(io::Error::last_os_error());
        }

        if size == 0 {
            Ok(GetxattrReply::Count(res as u32))
        } else {
            buf.resize(res as usize, 0);
            Ok(GetxattrReply::Value(buf))
        }
    }

    fn listxattr(&self, ctx: Context, inode: Inode, size: u32) -> io::Result<ListxattrReply> {
        if !self.cfg.xattr {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }
        // The whole list as the guest sees it (see `guest_xattr_list`), in a buffer as long as
        // the longest list Linux has (`XATTR_LIST_MAX`).
        const XATTR_LIST_MAX: u32 = 65536;
        let hide = self.virtual_owner();
        let want = size;
        let size = if hide { XATTR_LIST_MAX } else { size };

        let mut buf = vec![0; size as usize];

        // The f{set,get,remove,list}xattr functions don't work on an fd opened with `O_PATH` so we
        // need to get a new fd. This doesn't work for symlinks, so we use the l* family of
        // functions in that case.
        let res = match self.open_inode_or_path(inode, libc::O_RDONLY | libc::O_NONBLOCK)? {
            FileOrLink::File(file) => {
                // Safe because this will only modify the contents of `buf`.
                unsafe {
                    libc::flistxattr(
                        file.as_raw_fd(),
                        buf.as_mut_ptr() as *mut libc::c_char,
                        size as libc::size_t,
                    )
                }
            }
            FileOrLink::Link(link) => unsafe {
                libc::llistxattr(
                    link.as_ptr(),
                    buf.as_mut_ptr() as *mut libc::c_char,
                    size as libc::size_t,
                )
            },
        };
        if res < 0 {
            return Err(io::Error::last_os_error());
        }

        if hide {
            buf.resize(res as usize, 0);
            let names = guest_xattr_list(&buf, ctx.uid == 0);
            return if want == 0 {
                Ok(ListxattrReply::Count(names.len() as u32))
            } else if names.len() > want as usize {
                Err(io::Error::from_raw_os_error(libc::ERANGE))
            } else {
                Ok(ListxattrReply::Names(names))
            };
        }

        if size == 0 {
            Ok(ListxattrReply::Count(res as u32))
        } else {
            buf.resize(res as usize, 0);
            Ok(ListxattrReply::Names(buf))
        }
    }

    fn removexattr(&self, ctx: Context, inode: Inode, name: &CStr) -> io::Result<()> {
        if !self.cfg.xattr {
            return Err(io::Error::from_raw_os_error(libc::ENOSYS));
        }

        let mapped = self.virtual_owner() && name.to_bytes().starts_with(b"trusted.");
        let name = self.host_xattr(name, libc::EPERM)?;
        let name = name.as_c_str();
        // A mapped name cannot be on a file that keeps no `user.*` attributes (see `setxattr`).
        if mapped {
            let kind = self.inodes.read().unwrap().get(&inode).map(|d| d.kind);
            if !kind.is_some_and(can_override) {
                return Err(io::Error::from_raw_os_error(libc::ENODATA));
            }
        }

        // chown and the like do this first, in the same call.
        let more = name.to_bytes() == b"security.capability";
        self.check_change(&ctx, inode, false, more)?;

        // The f{set,get,remove,list}xattr functions don't work on an fd opened with `O_PATH` so we
        // need to get a new fd. This doesn't work for symlinks, so we use the l* family of
        // functions in that case.
        let res = match self.open_inode_or_path(inode, libc::O_RDONLY | libc::O_NONBLOCK)? {
            FileOrLink::File(file) => {
                // Safe because this doesn't modify any memory and we check the return value.
                unsafe { libc::fremovexattr(file.as_raw_fd(), name.as_ptr()) }
            }
            FileOrLink::Link(link) => {
                // Safe because this doesn't modify any memory and we check the return value.
                unsafe { libc::lremovexattr(link.as_ptr(), name.as_ptr()) }
            }
        };

        if res == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn fallocate(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        mode: u32,
        offset: u64,
        length: u64,
    ) -> io::Result<()> {
        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let file = data.file.write().unwrap();
        let fd = file.as_raw_fd();
        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe {
            libc::fallocate64(
                fd,
                mode as libc::c_int,
                offset as libc::off64_t,
                length as libc::off64_t,
            )
        };
        if res == 0 {
            let keep_size = mode as i32 & libc::FALLOC_FL_KEEP_SIZE != 0;
            let end = if keep_size {
                0
            } else {
                offset.saturating_add(length)
            };
            self.guest_wrote(inode, &file, end);
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn lseek(
        &self,
        _ctx: Context,
        inode: Inode,
        handle: Handle,
        offset: u64,
        whence: u32,
    ) -> io::Result<u64> {
        let data = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .filter(|hd| hd.inode == inode)
            .cloned()
            .ok_or_else(ebadf)?;

        let fd = data.file.write().unwrap().as_raw_fd();

        // Safe because this doesn't modify any memory and we check the return value.
        let res = unsafe { libc::lseek(fd, offset as libc::off64_t, whence as libc::c_int) };
        if res < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(res as u64)
        }
    }

    fn copyfilerange(
        &self,
        _ctx: Context,
        inode_in: Inode,
        handle_in: Handle,
        offset_in: u64,
        inode_out: Inode,
        handle_out: Handle,
        offset_out: u64,
        len: u64,
        flags: u64,
    ) -> io::Result<usize> {
        let data_in = self
            .handles
            .read()
            .unwrap()
            .get(&handle_in)
            .filter(|hd| hd.inode == inode_in)
            .cloned()
            .ok_or_else(ebadf)?;

        // Take just a read lock as we're not going to alter the file descriptor offset.
        let fd_in = data_in.file.read().unwrap().as_raw_fd();

        let data_out = self
            .handles
            .read()
            .unwrap()
            .get(&handle_out)
            .filter(|hd| hd.inode == inode_out)
            .cloned()
            .ok_or_else(ebadf)?;

        // Take just a read lock as we're not going to alter the file descriptor offset.
        let file_out = data_out.file.read().unwrap();
        let fd_out = file_out.as_raw_fd();

        // Safe because this will only modify `offset_in` and `offset_out` and we check
        // the return value.
        let res = unsafe {
            libc::copy_file_range(
                fd_in,
                &mut (offset_in as i64) as &mut _ as *mut _,
                fd_out,
                &mut (offset_out as i64) as &mut _ as *mut _,
                len.try_into().map_err(|_| einval())?,
                flags.try_into().map_err(|_| einval())?,
            )
        };
        if res < 0 {
            Err(io::Error::last_os_error())
        } else {
            self.guest_wrote(inode_out, &file_out, offset_out.saturating_add(res as u64));
            Ok(res as usize)
        }
    }

    fn setupmapping(
        &self,
        _ctx: Context,
        inode: Inode,
        _handle: Handle,
        foffset: u64,
        len: u64,
        flags: u64,
        moffset: u64,
        host_shm_base: u64,
        shm_size: u64,
    ) -> io::Result<()> {
        let open_flags = if (flags & fuse::SetupmappingFlags::WRITE.bits()) != 0 {
            libc::O_RDWR
        } else {
            libc::O_RDONLY
        };

        let prot_flags = if (flags & fuse::SetupmappingFlags::WRITE.bits()) != 0 {
            libc::PROT_READ | libc::PROT_WRITE
        } else {
            libc::PROT_READ
        };

        let addr = host_shm_base + window::range(moffset, len, shm_size, window::page_size())?;

        debug!("setupmapping: ino {inode:?} addr={addr:x} len={len}");

        let (file, _) = self.open_inode(inode, open_flags)?;
        let fd = file.as_raw_fd();

        let ret = unsafe {
            libc::mmap(
                addr as *mut libc::c_void,
                len as usize,
                prot_flags,
                libc::MAP_SHARED | libc::MAP_FIXED,
                fd,
                foffset as libc::off_t,
            )
        };
        if std::ptr::eq(ret, libc::MAP_FAILED) {
            return Err(io::Error::last_os_error());
        }

        Ok(())
    }

    fn removemapping(
        &self,
        _ctx: Context,
        requests: Vec<fuse::RemovemappingOne>,
        host_shm_base: u64,
        shm_size: u64,
    ) -> io::Result<()> {
        for req in requests {
            let page = window::page_size();
            let addr = host_shm_base + window::range(req.moffset, req.len, shm_size, page)?;
            debug!("removemapping: addr={:x} len={:?}", addr, req.len);
            let ret = unsafe {
                libc::mmap(
                    addr as *mut libc::c_void,
                    req.len as usize,
                    libc::PROT_NONE,
                    libc::MAP_ANONYMOUS | libc::MAP_PRIVATE | libc::MAP_FIXED,
                    -1,
                    0_i64,
                )
            };
            if std::ptr::eq(ret, libc::MAP_FAILED) {
                return Err(io::Error::last_os_error());
            }
        }

        Ok(())
    }

    fn ioctl(
        &self,
        _ctx: Context,
        inode: Self::Inode,
        handle: Self::Handle,
        _flags: u32,
        cmd: u32,
        _arg: u64,
        _in_size: u32,
        out_size: u32,
        _exit_code: &Arc<AtomicI32>,
    ) -> io::Result<Vec<u8>> {
        const VIRTIO_IOC_MAGIC: u8 = b'v';

        const VIRTIO_IOC_TYPE_EXPORT_FD: u8 = 1;
        const VIRTIO_IOC_EXPORT_FD_SIZE: usize = 2 * mem::size_of::<u64>();
        const VIRTIO_IOC_EXPORT_FD_REQ: u32 = request_code_read!(
            VIRTIO_IOC_MAGIC,
            VIRTIO_IOC_TYPE_EXPORT_FD,
            VIRTIO_IOC_EXPORT_FD_SIZE
        ) as u32;

        match cmd {
            VIRTIO_IOC_EXPORT_FD_REQ => {
                if out_size as usize != VIRTIO_IOC_EXPORT_FD_SIZE {
                    return Err(einval());
                }

                let mut exports = self
                    .cfg
                    .export_table
                    .as_ref()
                    .ok_or(io::Error::from_raw_os_error(libc::EOPNOTSUPP))?
                    .lock()
                    .unwrap();

                let handles = self.handles.read().unwrap();
                let data = handles
                    .get(&handle)
                    .filter(|hd| hd.inode == inode)
                    .ok_or_else(ebadf)?;

                data.exported.store(true, Ordering::Relaxed);

                let fd = data.file.read().unwrap().try_clone()?;

                exports.insert((self.cfg.export_fsid, handle), fd);

                let mut ret: Vec<_> = self.cfg.export_fsid.to_ne_bytes().into();
                ret.extend_from_slice(&handle.to_ne_bytes());
                Ok(ret)
            }
            // OverlayFS treats ENOTTY as an unsupported lower fileattr query.
            _ => Err(io::Error::from_raw_os_error(libc::ENOTTY)),
        }
    }
}

#[cfg(test)]
#[path = "../stale_tests.rs"]
mod stale_tests;

#[cfg(test)]
#[path = "../share_tests.rs"]
mod share_tests;

#[cfg(test)]
#[path = "override_tests.rs"]
mod override_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_bits_give_the_server_owner_access_and_no_special_bits() {
        // The guest's root file system: the server's own access only, as on macOS.
        assert_eq!(host_bits(0, true, true), 0o700, "overlayfs' work folder");
        assert_eq!(host_bits(0o444, false, true), 0o600);
        assert_eq!(host_bits(0o4755, false, true), 0o600);
        assert_eq!(host_bits(0o1777, true, true), 0o700);
        // Another share keeps the guest's permission bits for the host user, not its setuid,
        // setgid or sticky bits.
        assert_eq!(host_bits(0, true, false), 0o700);
        assert_eq!(host_bits(0o444, false, false), 0o644);
        assert_eq!(host_bits(0o4755, false, false), 0o755);
        assert_eq!(host_bits(0o2775, true, false), 0o775);
        assert_eq!(host_bits(libc::S_IFDIR | 0o555, true, false), 0o755);
    }

    #[test]
    fn override_values_round_trip() {
        assert_eq!(
            parse_override(b"0:0:0644"),
            Some((Some(0), Some(0), Some(0o644)))
        );
        assert_eq!(parse_override(b"1000:x:x"), Some((Some(1000), None, None)));
        assert_eq!(parse_override(b"x:5"), Some((None, Some(5), None)));
        assert_eq!(
            parse_override(b"7:8:0600\0"),
            Some((Some(7), Some(8), Some(0o600)))
        );
        // The runtime writes modes without the leading 0.
        assert_eq!(
            parse_override(b"0:0:755"),
            Some((Some(0), Some(0), Some(0o755)))
        );
        for v in [
            (Some(0), Some(0), Some(0o4755)),
            (Some(7), None, None),
            (None, None, None),
        ] {
            assert_eq!(
                parse_override(format_override(v.0, v.1, v.2).as_bytes()),
                Some(v)
            );
        }
    }

    #[test]
    fn a_value_that_is_no_override_is_not_read_as_one() {
        for v in [
            &b"junk"[..],
            b"0:0:0644:1",
            b"0:-1:0644",
            b"0:0:0999",
            b" 0:0:0644",
            b"0:0:0644\n",
            b"99999999999:0:0644",
        ] {
            assert_eq!(parse_override(v), None, "{}", String::from_utf8_lossy(v));
        }
    }

    #[test]
    fn an_override_changes_owner_group_and_permissions_not_the_type() {
        let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
        st.st_mode = libc::S_IFREG | 0o600;
        st.st_uid = 1001;
        st.st_gid = 1001;
        apply_override(&mut st, (Some(0), None, Some(0o444)));
        assert_eq!((st.st_uid, st.st_gid), (0, 1001));
        assert_eq!(st.st_mode, libc::S_IFREG | 0o444);
        apply_override(&mut st, (None, Some(0), None));
        assert_eq!(
            (st.st_uid, st.st_gid, st.st_mode),
            (0, 0, libc::S_IFREG | 0o444)
        );
    }

    #[test]
    fn a_write_by_another_takes_the_setuid_bit_and_an_executable_setgid_bit() {
        assert_eq!(killed_suidgid(0o4755), 0o755);
        assert_eq!(killed_suidgid(0o2755), 0o755);
        assert_eq!(killed_suidgid(0o6755), 0o755);
        // Mandatory-locking style setgid without group execute stays, as on Linux.
        assert_eq!(killed_suidgid(0o2745), 0o2745);
        assert_eq!(killed_suidgid(0o1777), 0o1777);
    }

    #[test]
    fn the_override_is_left_out_of_a_listing_and_trusted_names_come_back() {
        let mut list = b"user.a\0".to_vec();
        list.extend_from_slice(OVERRIDE_KEY);
        list.extend_from_slice(b"security.capability\0user.virtiofs.trusted.overlay.opaque\0");
        list.extend_from_slice(b"user.virtiofs.other\0");
        assert_eq!(
            guest_xattr_list(&list, true),
            b"user.a\0security.capability\0trusted.overlay.opaque\0"
        );
        assert_eq!(guest_xattr_list(OVERRIDE_KEY, true), b"");
    }

    #[test]
    fn trusted_names_are_listed_to_the_guests_root_only() {
        let mut list = b"user.a\0user.virtiofs.trusted.overlay.opaque\0".to_vec();
        // A host name that is not mapped (a privileged host user set it).
        list.extend_from_slice(b"trusted.b\0");
        assert_eq!(guest_xattr_list(&list, false), b"user.a\0");
        assert_eq!(
            guest_xattr_list(&list, true),
            b"user.a\0trusted.overlay.opaque\0trusted.b\0"
        );
    }

    #[test]
    fn trusted_names_map_under_user_virtiofs_and_mapped_names_are_refused() {
        assert_eq!(
            host_xattr_name(b"trusted.overlay.opaque").unwrap(),
            b"user.virtiofs.trusted.overlay.opaque"
        );
        assert_eq!(host_xattr_name(b"user.x").unwrap(), b"user.x");
        assert_eq!(
            host_xattr_name(b"security.capability").unwrap(),
            b"security.capability"
        );
        assert_eq!(host_xattr_name(b"user.virtiofs.trusted.a"), None);
        assert_eq!(host_xattr_name(b"user.containers.override_stat"), None);
    }

    /// On a host file system with user xattrs: an override written through a descriptor of a
    /// file or folder is read back; "no such attribute" is no override; a symlink takes none.
    #[test]
    fn overrides_are_kept_through_descriptors() {
        let dir = std::env::temp_dir().join(format!("krun-override-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("d")).unwrap();
        std::fs::write(dir.join("f"), b"x").unwrap();
        std::os::unix::fs::symlink("f", dir.join("l")).unwrap();
        let open = |n: &str, flags| {
            let p = CString::new(dir.join(n).to_str().unwrap()).unwrap();
            let fd = unsafe { libc::open(p.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
            assert!(fd >= 0);
            unsafe { File::from_raw_fd(fd) }
        };
        let f = open("f", libc::O_RDONLY);
        assert_eq!(read_override(&f).unwrap(), None);
        match write_override(&f, "0:0:x") {
            Err(e) if e.raw_os_error() == Some(libc::ENOTSUP) => {
                eprintln!("SKIP: no user xattrs on {}", dir.display());
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            r => r.unwrap(),
        }
        assert_eq!(read_override(&f).unwrap(), Some((Some(0), Some(0), None)));
        let d = open("d", libc::O_RDONLY | libc::O_DIRECTORY);
        write_override(&d, "5:6:0750").unwrap();
        assert_eq!(
            read_override(&d).unwrap(),
            Some((Some(5), Some(6), Some(0o750)))
        );
        // A value that is no override, or longer than one, is an error, not "none".
        write_override(&d, "5:junk:0750").unwrap();
        assert_eq!(
            read_override(&d).unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        write_override(&d, &"7".repeat(100)).unwrap();
        assert_eq!(
            read_override(&d).unwrap_err().raw_os_error(),
            Some(libc::EIO)
        );
        remove_override(&d).unwrap();
        remove_override(&d).unwrap();
        assert_eq!(read_override(&d).unwrap(), None);
        let l = open("l", libc::O_PATH);
        assert!(!can_override(stat(&l).unwrap().st_mode));
        assert!(can_override(stat(&f).unwrap().st_mode) && can_override(stat(&d).unwrap().st_mode));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // A non-zero uid the server can be made to run as, plus a guest
    // uid distinct from it and from root. Both must be mappable when
    // the test runs inside a user namespace (e.g. `buildah unshare`),
    // so keep them inside the conventional 65536-wide subid range.
    const SERVER_UID: libc::uid_t = 1;
    const SERVER_GID: libc::gid_t = 1;
    const GUEST_UID: libc::uid_t = 1000;

    /// Regression test for the `scoped_cred` credential restore.
    ///
    /// The fs server switches the worker thread's effective uid per
    /// request (`ScopedUid`) and restores it on drop. When the server
    /// runs as a non-root user that holds CAP_SETUID — e.g. an
    /// unprivileged daemon granted the capability via systemd's
    /// `AmbientCapabilities=` — restoring to a hardcoded euid 0 (the
    /// old behavior) wedges the thread: the next switch from euid 0 to
    /// a non-zero uid clears its effective capability set, the restore
    /// after that fails EPERM, and the thread is stranded at the guest
    /// uid, failing every later request (including ones for guest
    /// root). Restoring the *previous* euid keeps switching between
    /// non-zero uids only, which never clears the capabilities.
    ///
    /// This drives the real `ScopedUid` through repeated switches and
    /// asserts the thread is left back at the server uid. Credential
    /// changes are per-thread (raw syscalls, by design), so it runs on
    /// a dedicated thread and leaves the rest of the test binary
    /// untouched. It needs CAP_SETUID and the ability to move to a
    /// non-zero uid; without them (a plain `cargo test` as a normal
    /// user) it skips rather than fails.
    #[test]
    fn scoped_uid_restores_server_uid_without_wedging() {
        let outcome = std::thread::spawn(scoped_uid_no_wedge_body)
            .join()
            .expect("worker thread panicked");
        match outcome {
            Ok(()) => {}
            Err(skip) => eprintln!("SKIP scoped_uid_restores_server_uid_without_wedging: {skip}"),
        }
    }

    /// Establish the non-root-with-CAP_SETUID substrate on the current
    /// thread, then exercise `ScopedUid`. `Err(reason)` means the
    /// substrate could not be set up and the test should skip; a real
    /// regression (the thread left wedged) panics via `assert` so the
    /// test fails.
    fn scoped_uid_no_wedge_body() -> Result<(), String> {
        if !has_cap(None, CapSet::Effective, Capability::CAP_SETUID).map_err(|e| e.to_string())? {
            return Err("missing CAP_SETUID (run as root or under a userns with caps)".into());
        }

        // Keep the permitted caps across the upcoming uid change.
        if unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) } != 0 {
            return Err(format!("PR_SET_KEEPCAPS: {}", io::Error::last_os_error()));
        }
        // Per-thread setresgid/setresuid via raw syscalls, mirroring how
        // `scoped_cred` changes only the calling thread's credentials.
        // gid first — once euid is non-zero the right to setgid may be
        // gone. A failure here is a substrate problem (e.g. the target
        // uid is not mapped into the namespace), so it skips.
        if unsafe { libc::syscall(libc::SYS_setresgid, SERVER_GID, SERVER_GID, SERVER_GID) } != 0 {
            return Err(format!("setresgid: {}", io::Error::last_os_error()));
        }
        if unsafe { libc::syscall(libc::SYS_setresuid, SERVER_UID, SERVER_UID, SERVER_UID) } != 0 {
            return Err(format!("setresuid: {}", io::Error::last_os_error()));
        }
        // The euid 0 -> non-zero move cleared the effective set; raise
        // back the caps the server relies on from the retained permitted
        // set. This is the state an AmbientCapabilities= daemon boots in.
        for cap in [Capability::CAP_SETUID, Capability::CAP_SETGID] {
            caps::raise(None, CapSet::Effective, cap).map_err(|e| e.to_string())?;
        }
        assert_eq!(
            unsafe { libc::geteuid() },
            SERVER_UID,
            "precondition: thread should now run as the server uid"
        );

        // From here the substrate is in place: anything wrong below is a
        // real regression and must fail (assert), not skip.
        //
        // The server's per-request switch: a handful as a non-zero guest
        // uid. Two already suffice (the first restore parks euid at the
        // old hardcoded 0, the second switch then clears the caps), but
        // run more so a wedge is unmistakable.
        for i in 0..4 {
            let scoped = ScopedUid::new(GUEST_UID)
                .expect("switching to the guest uid should succeed while caps are held");
            assert_eq!(
                unsafe { libc::geteuid() },
                GUEST_UID,
                "switch #{i} should land on the guest uid"
            );
            drop(scoped);
        }

        assert_eq!(
            unsafe { libc::geteuid() },
            SERVER_UID,
            "worker thread wedged after repeated switches: euid was not restored to \
             the server uid (the scoped_cred Drop regressed to restoring euid 0)"
        );
        Ok(())
    }
}
