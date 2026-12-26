//! The guest's ownership on a server that cannot chown (an unprivileged host user): what the
//! guest is shown, and what it can change. Against the server's own functions, with a real
//! folder. They need such a server: run with `CAP_SETUID` (as root), or on a host file system
//! without `user.*` attributes, each one says SKIP and passes.

use std::ffi::CString;
use std::io;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

use super::*;

/// A share served by a server that cannot chown.
struct Share {
    dir: PathBuf,
    fs: PassthroughFs,
    /// The server's host uid and gid.
    me: (u32, u32),
}

impl Share {
    fn new(name: &str, root_owned: bool) -> Option<Share> {
        let dir = std::env::temp_dir().join(format!("krun-owner-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let fs = Self::serve(&dir, root_owned);
        if !fs.virtual_owner() {
            eprintln!(
                "SKIP {name}: this server can chown, or {} keeps no user xattrs",
                dir.display()
            );
            let _ = std::fs::remove_dir_all(&dir);
            return None;
        }
        // Safe because these calls always succeed.
        let me = unsafe { (libc::getuid(), libc::getgid()) };
        Some(Share { dir, fs, me })
    }

    fn serve(dir: &std::path::Path, root_owned: bool) -> PassthroughFs {
        let cfg = Config {
            root_dir: dir.to_string_lossy().into_owned(),
            root_owned,
            ..Default::default()
        };
        let fs = PassthroughFs::new(cfg, Arc::new(InodeAllocator::new())).unwrap();
        fs.init(FsOptions::empty()).unwrap();
        fs
    }

    fn lookup(&self, parent: Inode, name: &str) -> io::Result<Entry> {
        self.fs.lookup(root(), parent, &CString::new(name).unwrap())
    }

    /// The guest's stat of `name` in the share's root.
    fn attr(&self, name: &str) -> libc::stat64 {
        self.lookup(fuse::ROOT_ID, name).unwrap().attr
    }

    fn path(&self, rel: &str) -> CString {
        CString::new(self.dir.join(rel).to_str().unwrap()).unwrap()
    }

    fn set_override(&self, rel: &str, value: &str) {
        let p = self.path(rel);
        // Safe because this only reads `value` and the key, and we check the return value.
        let res = unsafe {
            libc::lsetxattr(
                p.as_ptr(),
                OVERRIDE_KEY.as_ptr() as *const libc::c_char,
                value.as_ptr() as *const libc::c_void,
                value.len(),
                0,
            )
        };
        assert_eq!(res, 0, "{}", io::Error::last_os_error());
    }

    fn override_of(&self, rel: &str) -> Option<String> {
        let p = self.path(rel);
        let mut buf = [0u8; 64];
        // Safe because this only writes into `buf`, at most its length.
        let n = unsafe {
            libc::lgetxattr(
                p.as_ptr(),
                OVERRIDE_KEY.as_ptr() as *const libc::c_char,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        (n >= 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
    }

    /// The host's permission bits of `rel`.
    fn host_mode(&self, rel: &str) -> u32 {
        std::fs::symlink_metadata(self.dir.join(rel))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    fn host_write(&self, rel: &str, mode: u32) {
        std::fs::write(self.dir.join(rel), "host").unwrap();
        std::fs::set_permissions(self.dir.join(rel), std::fs::Permissions::from_mode(mode))
            .unwrap();
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn as_user(uid: u32, gid: u32) -> Context {
    Context { uid, gid, pid: 1 }
}

fn root() -> Context {
    as_user(0, 0)
}

fn name(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn mode_attr(mode: u32) -> libc::stat64 {
    // Safe because zero is a valid value of every field.
    let mut st: libc::stat64 = unsafe { std::mem::zeroed() };
    st.st_mode = mode;
    st
}

const ROOT: Inode = fuse::ROOT_ID;
const OTHER: (u32, u32) = (1234, 1235);

fn errno<T>(r: io::Result<T>) -> Option<i32> {
    r.err().and_then(|e| e.raw_os_error())
}

/// C1: on the guest's root file system an entry the server keeps no owner for is root's, not
/// the host user's, which can be the workload's own uid: the runtime's files, the share's
/// root, folders the image does not name, what the host user makes there.
#[test]
fn an_entry_without_an_owner_is_roots_on_the_root_share() {
    let Some(s) = Share::new("fallback", true) else {
        return;
    };
    s.host_write(".nanosb_user.json", 0o644);
    std::fs::create_dir(s.dir.join("etc")).unwrap();
    std::fs::set_permissions(s.dir.join("etc"), std::fs::Permissions::from_mode(0o755)).unwrap();
    symlink("etc", s.dir.join("l")).unwrap();

    let st = s.fs.getattr(root(), ROOT, None).unwrap().0;
    assert_eq!((st.st_uid, st.st_gid, st.st_mode & 0o7777), (0, 0, 0o755));
    for n in [".nanosb_user.json", "etc", "l"] {
        let st = s.attr(n);
        assert_eq!((st.st_uid, st.st_gid), (0, 0), "{n}");
    }
    assert_eq!(s.attr(".nanosb_user.json").st_mode & 0o7777, 0o644);

    // The workload, with the host user's uid, may not write what is root's.
    let me = as_user(s.me.0, s.me.1);
    let f = s.lookup(ROOT, ".nanosb_user.json").unwrap().inode;
    assert_eq!(
        errno(s.fs.access(me, f, libc::W_OK as u32)),
        Some(libc::EACCES)
    );
    assert_eq!(
        errno(s.fs.access(me, ROOT, libc::W_OK as u32)),
        Some(libc::EACCES)
    );
    assert!(s.fs.access(me, f, libc::R_OK as u32).is_ok());

    // An owner or group the override does not keep is root's too.
    s.set_override(".nanosb_user.json", "x:x:0600");
    let st = s.attr(".nanosb_user.json");
    assert_eq!((st.st_uid, st.st_gid, st.st_mode & 0o7777), (0, 0, 0o600));
    s.set_override(".nanosb_user.json", "1000:x:x");
    let st = s.attr(".nanosb_user.json");
    assert_eq!(
        (st.st_uid, st.st_gid, st.st_mode & 0o7777),
        (1000, 0, 0o644)
    );
}

/// C1: any other share (a project folder) keeps the host's owner for such an entry.
#[test]
fn an_entry_without_an_owner_is_the_host_users_on_another_share() {
    let Some(s) = Share::new("fallback-other", false) else {
        return;
    };
    s.host_write("f", 0o644);
    let st = s.attr("f");
    assert_eq!((st.st_uid, st.st_gid), s.me);
    let st = s.fs.getattr(root(), ROOT, None).unwrap().0;
    assert_eq!((st.st_uid, st.st_gid), s.me);
}

/// I5: an override that cannot be read is an error, never the host's owner; a file the server
/// may not read at all has the share's fallback owner.
#[test]
fn an_override_that_cannot_be_read_is_no_host_owner() {
    let Some(s) = Share::new("unreadable", true) else {
        return;
    };
    s.host_write("junk", 0o644);
    s.set_override("junk", "0:root:0644");
    assert_eq!(errno(s.lookup(ROOT, "junk")), Some(libc::EIO));
    s.host_write("long", 0o644);
    s.set_override("long", &"0".repeat(80));
    assert_eq!(errno(s.lookup(ROOT, "long")), Some(libc::EIO));

    s.host_write("closed", 0o000);
    let st = s.attr("closed");
    assert_eq!((st.st_uid, st.st_gid, st.st_mode & 0o7777), (0, 0, 0));
}

/// I1: guest users other than root and the host user make files too (apt's `_apt`, postgres,
/// a container's `USER`), and own them.
#[test]
fn any_guest_user_makes_files_and_owns_them() {
    let Some(s) = Share::new("any-uid", true) else {
        return;
    };
    let u = as_user(OTHER.0, OTHER.1);
    let ext = Extensions::default;
    let d =
        s.fs.mkdir(u, ROOT, &name("d"), 0o777, 0o022, ext())
            .unwrap();
    assert_eq!(
        (d.attr.st_uid, d.attr.st_gid, d.attr.st_mode & 0o7777),
        (OTHER.0, OTHER.1, 0o755)
    );
    let (f, h, _) =
        s.fs.create(
            u,
            d.inode,
            &name("f"),
            0o666,
            false,
            libc::O_RDWR as u32,
            0o022,
            ext(),
        )
        .unwrap();
    assert_eq!(
        (f.attr.st_uid, f.attr.st_gid, f.attr.st_mode & 0o7777),
        (OTHER.0, OTHER.1, 0o644)
    );
    s.fs.release(u, f.inode, 0, h.unwrap(), false, false, None)
        .unwrap();
    let p =
        s.fs.mknod(u, d.inode, &name("p"), libc::S_IFIFO | 0o600, 0, 0, ext())
            .unwrap();
    assert_eq!((p.attr.st_uid, p.attr.st_gid), OTHER);
    let l =
        s.fs.symlink(u, &name("f"), d.inode, &name("l"), ext())
            .unwrap();
    assert_eq!((l.attr.st_uid, l.attr.st_gid), OTHER);
    // All of them the server's on the host.
    for rel in ["d", "d/f", "d/p", "d/l"] {
        let m = std::fs::symlink_metadata(s.dir.join(rel)).unwrap();
        assert_eq!((m.uid(), m.gid()), s.me, "{rel}");
    }
    // As the guest's kernel sees them later.
    let st = s.fs.getattr(u, f.inode, None).unwrap().0;
    assert_eq!((st.st_uid, st.st_gid), OTHER);
}

/// I2: chmod of a fifo or socket changes its mode (on the host, where the server owns it).
#[test]
fn chmod_of_a_fifo_or_a_socket_is_kept() {
    let Some(s) = Share::new("fifo-mode", true) else {
        return;
    };
    let ext = Extensions::default;
    for (n, kind) in [("p", libc::S_IFIFO), ("sock", libc::S_IFSOCK)] {
        let e =
            s.fs.mknod(root(), ROOT, &name(n), kind | 0o755, 0, 0o022, ext())
                .unwrap();
        let st =
            s.fs.setattr(root(), e.inode, mode_attr(0o660), None, SetattrValid::MODE)
                .unwrap()
                .0;
        assert_eq!(st.st_mode & 0o7777, 0o660, "{n}");
        assert_eq!(s.host_mode(n), 0o660, "{n}");
        assert_eq!(
            s.fs.getattr(root(), e.inode, None).unwrap().0.st_mode & 0o7777,
            0o660
        );
    }
}

/// I3: the host gets the server's own access only on the root share, never setuid, setgid or
/// sticky bits; the guest's whole mode is in the override, so no write on the host takes the
/// guest's setuid bit away.
#[test]
fn host_modes_are_the_servers_own_and_the_guest_keeps_its_mode() {
    let Some(s) = Share::new("host-modes", true) else {
        return;
    };
    let ext = Extensions::default;
    let (f, h, _) =
        s.fs.create(
            root(),
            ROOT,
            &name("su"),
            0o4755,
            false,
            libc::O_RDWR as u32,
            0,
            ext(),
        )
        .unwrap();
    s.fs.release(root(), f.inode, 0, h.unwrap(), false, false, None)
        .unwrap();
    assert_eq!(f.attr.st_mode & 0o7777, 0o4755);
    assert_eq!(s.host_mode("su"), 0o600);
    let d =
        s.fs.mkdir(root(), ROOT, &name("tmp"), 0o1777, 0, ext())
            .unwrap();
    assert_eq!(d.attr.st_mode & 0o7777, 0o1777);
    assert_eq!(s.host_mode("tmp"), 0o700);
    // chmod: the same.
    let st =
        s.fs.setattr(root(), f.inode, mode_attr(0o4711), None, SetattrValid::MODE)
            .unwrap()
            .0;
    assert_eq!(st.st_mode & 0o7777, 0o4711);
    assert_eq!(s.host_mode("su"), 0o600);
    // A file the image gave group and other bits on the host loses them at a chmod.
    s.host_write("img", 0o755);
    let img = s.lookup(ROOT, "img").unwrap().inode;
    s.fs.setattr(root(), img, mode_attr(0o750), None, SetattrValid::MODE)
        .unwrap();
    assert_eq!(s.host_mode("img"), 0o600);
    assert_eq!(s.attr("img").st_mode & 0o7777, 0o750);
    // A write by guest root (it has CAP_FSETID: no kill_priv) keeps the setuid bit.
    let (h, _) =
        s.fs.open(root(), f.inode, false, libc::O_RDWR as u32)
            .unwrap();
    let h = h.unwrap();
    s.fs.write(
        root(),
        f.inode,
        h,
        Bytes(b"#!"),
        2,
        0,
        None,
        false,
        false,
        0,
    )
    .unwrap();
    s.fs.release(root(), f.inode, 0, h, false, false, None)
        .unwrap();
    assert_eq!(s.attr("su").st_mode & 0o7777, 0o4711);

    // Another share: the guest's permission bits for the host user too, not the special ones.
    let Some(o) = Share::new("host-modes-other", false) else {
        return;
    };
    let (f, h, _) =
        o.fs.create(
            root(),
            ROOT,
            &name("su"),
            0o4755,
            false,
            libc::O_RDWR as u32,
            0,
            ext(),
        )
        .unwrap();
    o.fs.release(root(), f.inode, 0, h.unwrap(), false, false, None)
        .unwrap();
    assert_eq!(f.attr.st_mode & 0o7777, 0o4755);
    assert_eq!(o.host_mode("su"), 0o755);
    let d =
        o.fs.mkdir(root(), ROOT, &name("d"), 0o2775, 0, ext())
            .unwrap();
    assert_eq!(d.attr.st_mode & 0o7777, 0o2775);
    assert_eq!(o.host_mode("d") & 0o777, 0o775);
}

/// The guest's kernel asks the server to take the setuid and setgid bits off at a write, a
/// truncation or a chown by a caller without `CAP_FSETID`; they are in the override.
#[test]
fn a_write_by_another_user_takes_the_setuid_bit() {
    let Some(s) = Share::new("kill-priv", true) else {
        return;
    };
    let u = as_user(OTHER.0, OTHER.1);
    s.host_write("su", 0o600);
    s.set_override("su", "0:0:04777");
    let su = s.lookup(ROOT, "su").unwrap().inode;
    let (h, _) = s.fs.open(u, su, false, libc::O_RDWR as u32).unwrap();
    let h = h.unwrap();
    // No kill_priv: the bit stays.
    s.fs.write(u, su, h, Bytes(b"ab"), 2, 0, None, false, false, 0)
        .unwrap();
    assert_eq!(s.attr("su").st_mode & 0o7777, 0o4777);
    s.fs.write(u, su, h, Bytes(b"ab"), 2, 0, None, false, true, 0)
        .unwrap();
    assert_eq!(s.attr("su").st_mode & 0o7777, 0o777);
    s.fs.release(u, su, 0, h, false, false, None).unwrap();
    // A truncating open.
    s.set_override("su", "0:0:06777");
    let flags = (libc::O_RDWR | libc::O_TRUNC) as u32;
    let (h, _) = s.fs.open(u, su, true, flags).unwrap();
    s.fs.release(u, su, 0, h.unwrap(), false, false, None)
        .unwrap();
    assert_eq!(s.attr("su").st_mode & 0o7777, 0o777);
    // A truncation or a chown, by setattr.
    s.set_override("su", "0:0:04777");
    let mut st = mode_attr(0);
    st.st_size = 0;
    s.fs.setattr(u, su, st, None, SetattrValid::SIZE).unwrap();
    assert_eq!(s.attr("su").st_mode & 0o7777, 0o4777);
    let kill = SetattrValid::SIZE | SetattrValid::KILL_SUIDGID;
    s.fs.setattr(u, su, st, None, kill).unwrap();
    assert_eq!(s.attr("su").st_mode & 0o7777, 0o777);
    s.set_override("su", "0:0:02755");
    st.st_gid = 7;
    let kill = SetattrValid::GID | SetattrValid::KILL_SUIDGID;
    let st = s.fs.setattr(root(), su, st, None, kill).unwrap().0;
    assert_eq!((st.st_uid, st.st_gid, st.st_mode & 0o7777), (0, 7, 0o755));
}

/// I4: an entry whose guest owner cannot be recorded is removed again, not left behind as the
/// host user's.
#[test]
fn an_entry_without_its_owner_is_not_left_behind() {
    let Some(s) = Share::new("undo", true) else {
        return;
    };
    let ext = Extensions::default;
    // The new entry's group depends on its folder's guest mode, which cannot be read here:
    // each entry is made, and removed again.
    std::fs::create_dir(s.dir.join("d")).unwrap();
    let d = s.lookup(ROOT, "d").unwrap().inode;
    s.set_override("d", "0:junk:0755");
    let u = as_user(OTHER.0, OTHER.1);
    let eio = Some(libc::EIO);
    assert_eq!(errno(s.fs.mkdir(u, d, &name("sub"), 0o755, 0, ext())), eio);
    let rw = libc::O_RDWR as u32;
    assert_eq!(
        errno(s.fs.create(u, d, &name("f"), 0o644, false, rw, 0, ext())),
        eio
    );
    let fifo = libc::S_IFIFO | 0o644;
    assert_eq!(errno(s.fs.mknod(u, d, &name("p"), fifo, 0, 0, ext())), eio);
    let reg = libc::S_IFREG | 0o644;
    assert_eq!(errno(s.fs.mknod(u, d, &name("r"), reg, 0, 0, ext())), eio);
    assert_eq!(
        errno(s.fs.symlink(u, &name("x"), d, &name("l"), ext())),
        eio
    );
    assert_eq!(std::fs::read_dir(s.dir.join("d")).unwrap().count(), 0);
    assert!(s.fs.link_owners.read().unwrap().is_empty());

    // Only what was made is removed.
    std::fs::write(s.dir.join("kept"), "").unwrap();
    let kept = std::fs::symlink_metadata(s.dir.join("kept")).unwrap();
    let data = s.fs.inodes.read().unwrap().get(&ROOT).cloned().unwrap();
    let mut other = lstat_at(&data, &name("kept")).unwrap();
    other.st_ino += 1;
    s.fs.undo_new(&data, &name("kept"), &other);
    assert!(s.dir.join("kept").exists());
    let made = lstat_at(&data, &name("kept")).unwrap();
    assert_eq!(made.st_ino, kept.ino());
    s.fs.undo_new(&data, &name("kept"), &made);
    assert!(!s.dir.join("kept").exists());
}

/// I4, N2: the guest's writable root file system is not served from a host file system
/// without `user.*` attributes; a read-only one is, all root's; another share is, with the
/// host's owners. `KRUN_TEST_NO_USER_XATTR_DIR` names
/// a writable folder on such a file system (ramfs, for one); the test skips without it.
#[test]
fn a_share_without_user_xattrs_is_refused_as_a_writable_root() {
    let Ok(top) = std::env::var("KRUN_TEST_NO_USER_XATTR_DIR") else {
        eprintln!("SKIP: KRUN_TEST_NO_USER_XATTR_DIR not set");
        return;
    };
    // Safe because this call always succeeds.
    if unsafe { libc::getuid() } == 0 {
        eprintln!("SKIP: run as root, the server can chown");
        return;
    }
    let dir = PathBuf::from(top).join(format!("krun-noxattr-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = |root_owned| Config {
        root_dir: dir.to_string_lossy().into_owned(),
        root_owned,
        ..Default::default()
    };
    let fs = PassthroughFs::new(cfg(true), Arc::new(InodeAllocator::new())).unwrap();
    assert_eq!(errno(fs.init(FsOptions::empty())), Some(libc::ENOTSUP));
    let fs = PassthroughFs::new(cfg(false), Arc::new(InodeAllocator::new())).unwrap();
    fs.init(FsOptions::empty()).unwrap();
    assert!(!fs.virtual_owner());

    // N2: a read-only root share records no owners, so it is served: everything root's.
    std::fs::write(dir.join("f"), "").unwrap();
    std::fs::set_permissions(dir.join("f"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let ro = super::super::super::read_only::PassthroughFsRo::new(
        cfg(true),
        Arc::new(InodeAllocator::new()),
    )
    .unwrap();
    ro.init(FsOptions::empty()).unwrap();
    let st = ro.lookup(root(), ROOT, &name("f")).unwrap().attr;
    assert_eq!((st.st_uid, st.st_gid, st.st_mode & 0o7777), (0, 0, 0o644));
    let st = ro.getattr(root(), ROOT, None).unwrap().0;
    assert_eq!((st.st_uid, st.st_gid), (0, 0));
    // Not read-only: still refused.
    let rw = Config {
        read_only: false,
        ..cfg(true)
    };
    let fs = PassthroughFs::new(rw, Arc::new(InodeAllocator::new())).unwrap();
    assert_eq!(errno(fs.init(FsOptions::empty())), Some(libc::ENOTSUP));
    let _ = std::fs::remove_dir_all(&dir);
}

/// A file that the host renamed over one the guest knows has its own guest owner and mode, not
/// those of the file before it, and none of the host's.
#[test]
fn a_replaced_file_has_the_owner_of_the_new_one() {
    let Some(s) = Share::new("replaced", true) else {
        return;
    };
    let seen = |inode| {
        let st = s.fs.getattr(root(), inode, None).unwrap().0;
        (st.st_uid, st.st_gid, st.st_mode & 0o7777, st.st_size)
    };
    s.host_write("f", 0o600);
    s.set_override("f", "1234:1235:0640");
    let old = s.lookup(ROOT, "f").unwrap().inode;
    assert_eq!(seen(old), (1234, 1235, 0o640, 4));
    s.host_write("n", 0o600);
    s.set_override("n", "7:8:0444");
    std::fs::rename(s.dir.join("n"), s.dir.join("f")).unwrap();
    assert_eq!(seen(old), (7, 8, 0o444, 4));
    // One without an override is root's here.
    s.host_write("n", 0o644);
    std::fs::rename(s.dir.join("n"), s.dir.join("f")).unwrap();
    assert_eq!(seen(old), (0, 0, 0o644, 4));
    // One that is no regular file for the guest is not the new one.
    s.host_write("n", 0o600);
    s.set_override("n", "7:8:020444");
    std::fs::rename(s.dir.join("n"), s.dir.join("f")).unwrap();
    assert_eq!(seen(old), (1234, 1235, 0o640, 4));
    // An owner that cannot be read is an error, as for a lookup.
    s.host_write("n", 0o600);
    s.set_override("n", "what");
    std::fs::rename(s.dir.join("n"), s.dir.join("f")).unwrap();
    assert_eq!(
        errno(s.fs.getattr(root(), old, None)),
        errno(s.lookup(ROOT, "f"))
    );
    assert_eq!(errno(s.lookup(ROOT, "f")), Some(libc::EIO));
}

/// I6: a symlink's, fifo's or socket's guest owner goes with its last name; one recorded for
/// an earlier file with the same inode number is not another's; and none outlives the server:
/// then such a file is root's on the root share.
#[test]
fn owners_of_files_without_an_override_are_not_handed_on() {
    let Some(mut s) = Share::new("links", true) else {
        return;
    };
    // A budget of its own: other tests use the VM's at the same time.
    s.fs.budget = budget::Budget::with_limit(1 << 30);
    let s = s;
    let ext = Extensions::default;
    let u = as_user(OTHER.0, OTHER.1);
    let records = || s.fs.link_owners.read().unwrap().len();
    let used = s.fs.budget.used();
    s.fs.symlink(u, &name("x"), ROOT, &name("l"), ext())
        .unwrap();
    assert_eq!(records(), 1);
    assert!(s.fs.budget.used() >= used + LINK_OWNER);
    s.fs.unlink(u, ROOT, &name("l")).unwrap();
    assert_eq!(records(), 0);
    // A hard link keeps it until the last name goes; a rename onto it drops it.
    let p =
        s.fs.mknod(u, ROOT, &name("p"), libc::S_IFIFO | 0o600, 0, 0, ext())
            .unwrap();
    s.fs.link(u, p.inode, ROOT, &name("p2")).unwrap();
    s.fs.unlink(u, ROOT, &name("p")).unwrap();
    assert_eq!(records(), 1);
    assert_eq!((s.attr("p2").st_uid, s.attr("p2").st_gid), OTHER);
    s.host_write("f", 0o644);
    s.fs.rename(root(), ROOT, &name("f"), ROOT, &name("p2"), 0)
        .unwrap();
    assert_eq!(records(), 0);

    // A record for an earlier file of the same inode number (the host removed it, and made
    // another): the host's new file is not the guest user's.
    let l =
        s.fs.symlink(u, &name("x"), ROOT, &name("l"), ext())
            .unwrap();
    let key = (l.attr.st_dev, l.attr.st_ino);
    s.fs.link_owners
        .write()
        .unwrap()
        .get_mut(&key)
        .unwrap()
        .born = Some((1, 0));
    assert_eq!((s.attr("l").st_uid, s.attr("l").st_gid), (0, 0));
    assert!(!s.fs.link_owners.read().unwrap().contains_key(&key));

    // A new server: no records, root's.
    let l2 =
        s.fs.symlink(u, &name("x"), ROOT, &name("l2"), ext())
            .unwrap();
    assert_eq!((l2.attr.st_uid, l2.attr.st_gid), OTHER);
    let again = Share::serve(&s.dir, true);
    let st = again.lookup(root(), ROOT, &name("l2")).unwrap().attr;
    assert_eq!((st.st_uid, st.st_gid), (0, 0));
}

/// I7, N1: CREATE of a name that already has a file (made on the host since the guest looked)
/// neither takes the file over nor opens it: the guest's kernel would check no permission on
/// what it gets back. ESTALE has it look again and open the file with its check. With O_EXCL
/// it is EEXIST.
#[test]
fn create_of_an_existing_name_takes_no_file_over() {
    let Some(s) = Share::new("create-existing", true) else {
        return;
    };
    let ext = Extensions::default;
    s.host_write("f", 0o600);
    s.set_override("f", "0:0:0644");
    let u = as_user(OTHER.0, OTHER.1);
    for flags in [
        libc::O_WRONLY | libc::O_TRUNC,
        libc::O_RDWR,
        libc::O_WRONLY | libc::O_APPEND,
        libc::O_RDONLY,
    ] {
        let r =
            s.fs.create(u, ROOT, &name("f"), 0o666, false, flags as u32, 0, ext());
        assert_eq!(errno(r), Some(libc::ESTALE), "flags {flags:o}");
    }
    assert_eq!(std::fs::read_to_string(s.dir.join("f")).unwrap(), "host");
    assert_eq!(s.override_of("f").as_deref(), Some("0:0:0644"));
    assert_eq!(s.host_mode("f"), 0o600);
    let excl = (libc::O_RDWR | libc::O_EXCL) as u32;
    let r =
        s.fs.create(u, ROOT, &name("f"), 0o666, false, excl, 0, ext());
    assert_eq!(errno(r), Some(libc::EEXIST));
    // The guest's retry: a lookup finds the file root's, which its kernel checks the caller
    // against before it opens.
    let st = s.attr("f");
    assert_eq!((st.st_uid, st.st_gid, st.st_mode & 0o7777), (0, 0, 0o644));
    let f = s.lookup(ROOT, "f").unwrap().inode;
    assert_eq!(
        errno(s.fs.access(u, f, libc::W_OK as u32)),
        Some(libc::EACCES)
    );
}

/// M1: a regular file from mknod gets the host mode and override of one from create.
#[test]
fn mknod_of_a_regular_file_is_as_create() {
    let Some(s) = Share::new("mknod-reg", true) else {
        return;
    };
    let ext = Extensions::default;
    for (n, mode) in [("r", libc::S_IFREG | 0o444), ("bare", 0o444)] {
        let e =
            s.fs.mknod(root(), ROOT, &name(n), mode, 0, 0, ext())
                .unwrap();
        assert_eq!(e.attr.st_mode, libc::S_IFREG | 0o444, "{n}");
        assert_eq!(s.host_mode(n), 0o600, "{n}");
        // Guest root can write it: the server has owner access on the host.
        let mut st = mode_attr(0);
        st.st_size = 3;
        s.fs.setattr(root(), e.inode, st, None, SetattrValid::SIZE)
            .unwrap();
    }
}

/// M2: in a folder whose guest mode has the setgid bit, what is made gets the folder's group,
/// and a new folder the bit too.
#[test]
fn a_setgid_folder_hands_on_its_group() {
    let Some(s) = Share::new("setgid", true) else {
        return;
    };
    let ext = Extensions::default;
    std::fs::create_dir(s.dir.join("shared")).unwrap();
    std::fs::set_permissions(s.dir.join("shared"), std::fs::Permissions::from_mode(0o700)).unwrap();
    s.set_override("shared", "0:50:02775");
    let dir = s.lookup(ROOT, "shared").unwrap().inode;
    let u = as_user(OTHER.0, OTHER.1);
    let (f, h, _) =
        s.fs.create(
            u,
            dir,
            &name("f"),
            0o664,
            false,
            libc::O_RDWR as u32,
            0,
            ext(),
        )
        .unwrap();
    s.fs.release(u, f.inode, 0, h.unwrap(), false, false, None)
        .unwrap();
    assert_eq!((f.attr.st_uid, f.attr.st_gid), (OTHER.0, 50));
    assert_eq!(f.attr.st_mode & 0o7777, 0o664);
    let d = s.fs.mkdir(u, dir, &name("sub"), 0o775, 0, ext()).unwrap();
    assert_eq!((d.attr.st_uid, d.attr.st_gid), (OTHER.0, 50));
    assert_eq!(d.attr.st_mode & 0o7777, 0o2775);
    let l = s.fs.symlink(u, &name("f"), dir, &name("l"), ext()).unwrap();
    assert_eq!((l.attr.st_uid, l.attr.st_gid), (OTHER.0, 50));
    // Without the bit, the caller's group.
    let e =
        s.fs.mkdir(u, ROOT, &name("plain"), 0o775, 0, ext())
            .unwrap();
    assert_eq!(e.attr.st_gid, OTHER.1);
}

/// M3: `trusted.*` names are listed to the guest's root only, as a local file system lists
/// them to a caller with `CAP_SYS_ADMIN`.
#[test]
fn trusted_names_are_listed_to_root_only() {
    let Some(s) = Share::new("list", true) else {
        return;
    };
    std::fs::create_dir(s.dir.join("upper")).unwrap();
    let upper = s.lookup(ROOT, "upper").unwrap().inode;
    s.fs.setxattr(root(), upper, &name("trusted.overlay.opaque"), b"y", 0)
        .unwrap();
    s.fs.setxattr(root(), upper, &name("user.a"), b"1", 0)
        .unwrap();
    let list = |ctx| match s.fs.listxattr(ctx, upper, 4096).unwrap() {
        ListxattrReply::Names(n) => n,
        ListxattrReply::Count(_) => unreachable!(),
    };
    let mut all = list(root());
    all.sort();
    let mut want = b"trusted.overlay.opaque\0user.a\0".to_vec();
    want.sort();
    assert_eq!(all, want);
    assert_eq!(list(as_user(OTHER.0, OTHER.1)), b"user.a\0");
    match s.fs.listxattr(root(), upper, 0).unwrap() {
        ListxattrReply::Count(n) => assert_eq!(n as usize, want.len()),
        ListxattrReply::Names(_) => unreachable!(),
    }
}

/// M4: a chmod always leaves an override that says the guest's mode: no mode stays from
/// before, and the owner the guest saw stays.
#[test]
fn chmod_leaves_no_old_mode_behind() {
    let Some(s) = Share::new("chmod", true) else {
        return;
    };
    s.host_write("f", 0o600);
    s.set_override("f", "x:x:0755");
    let f = s.lookup(ROOT, "f").unwrap().inode;
    // The new mode is the host's: the override keeps no mode, and the owner root's.
    let st =
        s.fs.setattr(root(), f, mode_attr(0o600), None, SetattrValid::MODE)
            .unwrap()
            .0;
    assert_eq!(st.st_mode & 0o7777, 0o600);
    assert_eq!(s.override_of("f").as_deref(), Some("0:0:x"));
    let st =
        s.fs.setattr(root(), f, mode_attr(0o640), None, SetattrValid::MODE)
            .unwrap()
            .0;
    assert_eq!((st.st_uid, st.st_gid, st.st_mode & 0o7777), (0, 0, 0o640));
    assert_eq!(s.override_of("f").as_deref(), Some("0:0:0640"));
    // chown keeps the mode.
    let mut st = mode_attr(0);
    st.st_uid = OTHER.0;
    let st =
        s.fs.setattr(root(), f, st, None, SetattrValid::UID)
            .unwrap()
            .0;
    assert_eq!(
        (st.st_uid, st.st_gid, st.st_mode & 0o7777),
        (OTHER.0, 0, 0o640)
    );
}

/// M5: overlayfs' `trusted.*` attributes on a symlink or a whiteout cannot be kept (the host
/// keeps `user.*` ones on regular files and folders only): "not supported", which overlayfs
/// works around, where EPERM would fail its copy-up.
#[test]
fn trusted_attributes_on_a_symlink_are_not_supported() {
    let Some(s) = Share::new("link-xattr", true) else {
        return;
    };
    let ext = Extensions::default;
    let l =
        s.fs.symlink(root(), &name("x"), ROOT, &name("l"), ext())
            .unwrap();
    let r =
        s.fs.setxattr(root(), l.inode, &name("trusted.overlay.origin"), b"", 0);
    assert_eq!(errno(r), Some(libc::EOPNOTSUPP));
    let wh =
        s.fs.mknod(root(), ROOT, &name("wh"), libc::S_IFCHR, 0, 0, ext())
            .unwrap();
    let r =
        s.fs.setxattr(root(), wh.inode, &name("trusted.overlay.x"), b"", 0);
    assert_eq!(errno(r), Some(libc::EOPNOTSUPP));
    let r =
        s.fs.removexattr(root(), l.inode, &name("trusted.overlay.origin"));
    assert_eq!(errno(r), Some(libc::ENODATA));
    let r =
        s.fs.getxattr(root(), l.inode, &name("trusted.overlay.origin"), 64);
    assert_eq!(errno(r), Some(libc::ENODATA));
}

/// The override and the mapped names stay the server's (unchanged by this series, kept
/// covered): the guest can neither read nor change them.
#[test]
fn the_guest_cannot_reach_the_override() {
    let Some(s) = Share::new("hidden", true) else {
        return;
    };
    s.host_write("f", 0o600);
    s.set_override("f", "0:0:0644");
    let f = s.lookup(ROOT, "f").unwrap().inode;
    let key = name("user.containers.override_stat");
    assert_eq!(
        errno(s.fs.setxattr(root(), f, &key, b"1000:1000:0777", 0)),
        Some(libc::EPERM)
    );
    assert_eq!(errno(s.fs.removexattr(root(), f, &key)), Some(libc::EPERM));
    assert_eq!(
        errno(s.fs.getxattr(root(), f, &key, 64)),
        Some(libc::ENODATA)
    );
    let mapped = name("user.virtiofs.trusted.overlay.opaque");
    assert_eq!(
        errno(s.fs.setxattr(root(), f, &mapped, b"y", 0)),
        Some(libc::EPERM)
    );
    assert_eq!(s.override_of("f").as_deref(), Some("0:0:0644"));
}

/// M6, informational: what a lookup costs with the guest's owners kept and without, over a
/// folder of many files (a `node_modules` walk). `cargo test ... -- --ignored --nocapture`.
#[test]
#[ignore]
fn lookup_cost() {
    let Some(s) = Share::new("cost", true) else {
        return;
    };
    const N: usize = 5000;
    for i in 0..N {
        std::fs::write(s.dir.join(format!("f{i}")), "").unwrap();
    }
    let run = |label: &str| {
        let t = std::time::Instant::now();
        for i in 0..N {
            let e = s.lookup(ROOT, &format!("f{i}")).unwrap();
            s.fs.forget(root(), e.inode, 1);
        }
        eprintln!("{label}: {:?} a lookup", t.elapsed() / N as u32);
    };
    run("warm-up, kept");
    run("owners kept");
    s.fs.virtual_owner.store(false, Ordering::Relaxed);
    run("host owners");
    s.fs.virtual_owner.store(true, Ordering::Relaxed);
    run("owners kept");
}

struct Bytes(&'static [u8]);

impl io::Read for Bytes {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        unreachable!()
    }
}

impl ZeroCopyReader for Bytes {
    fn read_to(&mut self, f: &File, n: usize, at: u64) -> io::Result<usize> {
        std::os::unix::fs::FileExt::write_at(f, &self.0[..n], at)
    }
    fn append_to(&mut self, mut f: &File, n: usize) -> io::Result<usize> {
        io::Write::write(&mut f, &self.0[..n])
    }
}
