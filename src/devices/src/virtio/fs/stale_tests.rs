//! What an open, and a name that is not found, must do when the host changed, moved
//! or removed files meanwhile (`Stale`): the same on Linux and macOS, against the
//! server's own functions. Each test plays the guest's kernel.

use std::ffi::CString;
use std::io;
use std::sync::Arc;

use super::*;

const ENOENT: i32 = 2;
const ESTALE: i32 = 116;

/// A share of a new folder, as the guest's kernel would use it.
struct Share {
    dir: std::path::PathBuf,
    fs: PassthroughFs,
}

impl Share {
    fn new(name: &str) -> Share {
        let dir = std::env::temp_dir().join(format!("krun-fs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Config {
            root_dir: dir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let fs = PassthroughFs::new(cfg, Arc::new(InodeAllocator::new())).unwrap();
        fs.init(FsOptions::empty()).unwrap();
        Share { dir, fs }
    }

    fn lookup(&self, name: &str) -> Inode {
        let name = CString::new(name).unwrap();
        let entry = self.fs.lookup(ctx(), fuse::ROOT_ID, &name).unwrap();
        entry.inode
    }

    /// Open and read as the guest would.
    fn read(&self, inode: Inode) -> io::Result<String> {
        use std::os::unix::fs::FileExt;
        let (handle, _) = self.fs.open(ctx(), inode, false, libc::O_RDONLY as u32)?;
        let handles = self.fs.handles.read().unwrap();
        let file = handles[&handle.unwrap()].file.read().unwrap();
        let mut buf = [0; 64];
        let n = file.read_at(&mut buf, 0)?;
        drop(file);
        drop(handles);
        let handle = handle.unwrap();
        self.fs
            .release(ctx(), inode, 0, handle, false, false, None)?;
        Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
    }

    /// The host renames a new file over `name`.
    #[cfg(target_os = "linux")]
    fn replace(&self, name: &str, text: &str) {
        std::fs::write(self.dir.join("new"), text).unwrap();
        std::fs::rename(self.dir.join("new"), self.dir.join(name)).unwrap();
    }

    /// stat and fstat: the guest's kernel does not say which.
    #[cfg(target_os = "linux")]
    fn stat(&self, inode: Inode) -> libc::stat64 {
        self.fs.getattr(ctx(), inode, None).unwrap().0
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn ctx() -> Context {
    Context {
        uid: 0,
        gid: 0,
        pid: 1,
    }
}

fn is_stale<T>(r: io::Result<T>) -> bool {
    r.err().and_then(|e| e.raw_os_error()) == Some(ESTALE)
}

#[test]
fn a_file_the_host_replaced_is_looked_up_again() {
    let s = Share::new("replaced");
    std::fs::write(s.dir.join("f"), "old").unwrap();
    let old = s.lookup("f");
    assert_eq!(s.read(old).unwrap(), "old");
    std::fs::write(s.dir.join("n"), "new").unwrap();
    std::fs::rename(s.dir.join("n"), s.dir.join("f")).unwrap();
    assert!(is_stale(s.read(old)));
    let new = s.lookup("f");
    assert_ne!(new, old);
    assert_eq!(s.read(new).unwrap(), "new");
}

#[test]
fn a_deleted_file_that_is_still_open_can_be_opened_again() {
    let s = Share::new("deleted");
    std::fs::write(s.dir.join("f"), "text").unwrap();
    let inode = s.lookup("f");
    let (handle, _) = s.fs.open(ctx(), inode, false, 2).unwrap();
    let name = CString::new("f").unwrap();
    s.fs.unlink(ctx(), fuse::ROOT_ID, &name).unwrap();
    // As through /proc/self/fd. The guest took the name away itself, so nothing is stale.
    assert_eq!(s.read(inode).unwrap(), "text");
    by_descriptor(&s, inode, handle.unwrap());
}

/// What programs do with a file by its descriptor, sent without the handle: it works as
/// on a file with a name, and never gets ESTALE, which the kernel would not repeat.
fn by_descriptor(s: &Share, inode: Inode, handle: Handle) {
    let get = |h| {
        s.fs.getattr(ctx(), inode, h)
            .map_err(|e| s.fs.inode_error(ctx(), inode, e))
    };
    let set = |st, what| {
        let r = s.fs.setattr(ctx(), inode, st, None, what);
        r.map_err(|e| s.fs.inode_error(ctx(), inode, e)).unwrap()
    };
    let mut st = get(None).unwrap().0;
    st.st_mode = (st.st_mode & !0o777) | 0o640;
    assert_eq!(set(st, SetattrValid::MODE).0.st_mode & 0o777, 0o640);
    set(st, SetattrValid::ATIME_NOW | SetattrValid::MTIME_NOW);
    // Only ftruncate names its handle.
    st.st_size = 2;
    let size = SetattrValid::SIZE;
    let set = s.fs.setattr(ctx(), inode, st, Some(handle), size);
    assert_eq!(set.unwrap().0.st_size, 2);
    assert_eq!(get(Some(handle)).unwrap().0.st_size, 2);
    #[cfg(target_os = "macos")]
    s.fs.setxattr(ctx(), inode, c"user.x", b"v", 0).unwrap();
}

/// The host deletes, or replaces, a file that the guest has open.
#[test]
fn a_file_the_host_deleted_works_while_it_is_open() {
    for (n, replaced) in [false, true].into_iter().enumerate() {
        let s = Share::new(&format!("host-deleted-{n}"));
        let f = s.dir.join("f");
        std::fs::write(&f, "text").unwrap();
        let inode = s.lookup("f");
        let first = s.fs.open(ctx(), inode, false, 0).unwrap().0.unwrap();
        let handle = s.fs.open(ctx(), inode, false, 2).unwrap().0.unwrap();
        s.fs.release(ctx(), inode, 0, first, false, false, None)
            .unwrap();
        if replaced {
            std::fs::write(s.dir.join("n"), "new").unwrap();
            std::fs::rename(s.dir.join("n"), &f).unwrap();
        } else {
            std::fs::remove_file(&f).unwrap();
        }
        by_descriptor(&s, inode, handle);
        // By its name it is another file, or none.
        assert_eq!(errno(s.fs.open(ctx(), inode, false, 0)), ESTALE);
        if replaced {
            let new = s.lookup("f");
            assert_eq!(s.read(new).unwrap(), "new");
        } else {
            assert_eq!(errno(s.fs.lookup(ctx(), fuse::ROOT_ID, c"f")), ENOENT);
        }
    }
}

/// `stat` by a name that the guest's kernel still follows to the old file: the reply is that
/// of the file the host renamed over it, whole.
#[cfg(target_os = "linux")]
#[test]
fn a_replaced_file_has_the_attributes_of_the_new_one() {
    use std::os::unix::fs::MetadataExt;
    let s = Share::new("replaced-stat");
    let f = s.dir.join("f");
    std::fs::write(&f, "old").unwrap();
    let old = s.lookup("f");
    assert_eq!(s.read(old).unwrap(), "old");
    s.replace("f", "a longer text");
    let (st, new) = (s.stat(old), std::fs::metadata(&f).unwrap());
    assert_eq!((st.st_size, st.st_ino), (13, new.ino()));
    assert_eq!((st.st_nlink, st.st_mtime), (1, new.mtime()));
    // The host goes on with it, by the same name or with another file.
    std::fs::write(&f, "short").unwrap();
    assert_eq!(s.stat(old).st_size, 5);
    s.replace("f", "and again");
    assert_eq!(s.stat(old).st_size, 9);
    // The old inode is no more the file of that name than before.
    assert!(is_stale(s.read(old)));
    let new = s.lookup("f");
    assert_ne!(new, old);
    assert_eq!(s.read(new).unwrap(), "and again");
    // The guest knows now where the name leads, so it means the old file by the old inode.
    assert_eq!((s.stat(old).st_size, s.stat(new).st_size), (3, 9));
}

/// Requests for the old file itself, though its name leads to a new one.
#[cfg(target_os = "linux")]
#[test]
fn a_replaced_file_that_is_meant_itself_has_its_own_attributes() {
    let s = Share::new("replaced-own");
    let known = |name: &str| {
        std::fs::write(s.dir.join(name), "old").unwrap();
        s.lookup(name)
    };
    // It is open.
    let open = known("open");
    let handle = s.fs.open(ctx(), open, false, 0).unwrap().0.unwrap();
    s.replace("open", "a longer text");
    assert_eq!(s.stat(open).st_size, 3);
    s.fs.release(ctx(), open, 0, handle, false, false, None)
        .unwrap();
    assert_eq!(s.stat(open).st_size, 13);
    // The name is gone.
    let gone = known("gone");
    std::fs::remove_file(s.dir.join("gone")).unwrap();
    assert_eq!(s.stat(gone).st_size, 3);
    // The reply to a change that was made to it.
    let changed = known("changed");
    let mut st = s.stat(changed);
    s.replace("changed", "a longer text");
    st.st_mode = (st.st_mode & !0o777) | 0o640;
    let chmod = || {
        s.fs.setattr(ctx(), changed, st, None, SetattrValid::MODE)
            .map(|(st, _)| (st.st_size, st.st_mode & 0o777))
    };
    assert!(is_stale(chmod()));
    assert_eq!(chmod().unwrap(), (3, 0o640));
    // The guest's kernel no longer goes by the name without a lookup.
    let late = known("late");
    s.replace("late", "a longer text");
    let data = s.fs.inodes.read().unwrap().get(&late).cloned().unwrap();
    data.told.age_names(Duration::from_secs(7));
    assert_eq!(s.stat(late).st_size, 3);
}

/// A file with several names, of which the guest's kernel does not say the one it means.
#[cfg(target_os = "linux")]
#[test]
fn a_file_that_still_has_a_name_has_its_own_attributes() {
    let s = Share::new("replaced-links");
    let (f, g) = (s.dir.join("f"), s.dir.join("g"));
    std::fs::write(&f, "old").unwrap();
    std::fs::hard_link(&f, &g).unwrap();
    let old = s.lookup("f");
    // The guest knows `f` only, and is sent back to look it up.
    s.replace("f", "a longer text");
    assert_eq!(errno(s.fs.getattr(ctx(), old, None)), ENOENT);
    // Then `g` as well, which is still the old file.
    assert_eq!(s.lookup("g"), old);
    assert_eq!(s.stat(old).st_size, 3);
    // Both are replaced: by two files, and by one.
    s.replace("g", "another one");
    assert_eq!(s.stat(old).st_size, 3);
    std::fs::remove_file(&g).unwrap();
    assert_eq!(s.stat(old).st_size, 3);
    std::fs::hard_link(&f, &g).unwrap();
    assert_eq!(s.stat(old).st_size, 13);

    // The same with a backup, which the guest finds by its new name.
    std::fs::write(s.dir.join("h"), "old").unwrap();
    let old = s.lookup("h");
    std::fs::rename(s.dir.join("h"), s.dir.join("h~")).unwrap();
    std::fs::write(s.dir.join("h"), "a longer text").unwrap();
    assert_eq!(s.stat(old).st_size, 13);
    assert_eq!(s.lookup("h~"), old);
    assert_eq!(s.stat(old).st_size, 3);
}

/// The guest's kernel takes the size of the reply for the old inode. The server must know,
/// or an open of the old file would be read, and edited, only up to that size.
#[cfg(target_os = "linux")]
#[test]
fn the_size_of_the_new_file_is_not_taken_for_that_of_the_old() {
    let s = Share::new("replaced-back");
    let (f, b) = (s.dir.join("f"), s.dir.join("f~"));
    let direct = |inode| {
        let (_, opts) = s.fs.open(ctx(), inode, false, 0)?;
        io::Result::Ok(opts.contains(OpenOptions::DIRECT_IO))
    };
    // The host puts the old file back.
    std::fs::write(&f, "a longer text").unwrap();
    let old = s.lookup("f");
    std::fs::rename(&f, &b).unwrap();
    std::fs::write(&f, "new").unwrap();
    assert_eq!(s.stat(old).st_size, 3);
    std::fs::rename(&b, &f).unwrap();
    assert!(is_stale(direct(old)));
    assert_eq!(s.lookup("f"), old);
    // The guest may have dropped that reply.
    assert!(direct(old).unwrap());

    // The old one is opened without a name, as one that is mounted elsewhere in the guest.
    std::fs::write(s.dir.join("g"), "a longer text").unwrap();
    let old = s.lookup("g");
    s.replace("g", "new");
    assert_eq!(s.stat(old).st_size, 3);
    assert!(is_stale(direct(old)));
    assert!(direct(old).unwrap());
}

/// What has the name now is no regular file, or is out of the guest's reach.
#[cfg(target_os = "linux")]
#[test]
fn a_replaced_file_has_the_attributes_of_no_other_kind_of_file() {
    let s = Share::new("replaced-kind");
    let out = Share::new("replaced-kind-out");
    std::fs::write(s.dir.join("target"), "a longer text").unwrap();
    type Make = fn(&std::path::Path);
    let kinds: [(&str, Make); 3] = [
        ("link", |p| std::os::unix::fs::symlink("target", p).unwrap()),
        ("folder", |p| std::fs::create_dir(p).unwrap()),
        ("socket", |p| {
            std::os::unix::net::UnixListener::bind(p).unwrap();
        }),
    ];
    for (name, make) in kinds {
        let p = s.dir.join(name);
        std::fs::write(&p, "old").unwrap();
        let old = s.lookup(name);
        std::fs::remove_file(&p).unwrap();
        make(&p);
        let st = s.stat(old);
        let kind = st.st_mode & libc::S_IFMT;
        assert_eq!((st.st_size, kind), (3, libc::S_IFREG), "{name}");
    }

    // Another file in a folder that the host moved out of the share.
    let d = s.dir.join("d");
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join("f"), "old").unwrap();
    let dir = s.lookup("d");
    let old = s.fs.lookup(ctx(), dir, c"f").unwrap().inode;
    std::fs::rename(d.join("f"), s.dir.join("kept")).unwrap();
    std::fs::write(d.join("f"), "a longer text").unwrap();
    assert_eq!(s.stat(old).st_size, 13);
    std::fs::rename(&d, out.dir.join("d")).unwrap();
    assert_eq!(s.stat(old).st_size, 3);
}

/// A file that the host mounted over the name. Needs `CAP_SYS_ADMIN`; says SKIP without.
#[cfg(target_os = "linux")]
#[test]
fn a_file_mounted_over_the_name_is_not_the_new_one() {
    // In a thread of its own, whose mounts end with it.
    let check = || {
        let none = std::ptr::null();
        let private = libc::MS_REC | libc::MS_PRIVATE;
        // Safe because the strings outlive the calls, and we check the return values.
        let apart = unsafe {
            libc::unshare(libc::CLONE_NEWNS) == 0
                && libc::mount(none, c"/".as_ptr(), none, private, none.cast()) == 0
        };
        if !apart {
            eprintln!("SKIP replaced-mount: {}", io::Error::last_os_error());
            return;
        }
        let s = Share::new("replaced-mount");
        std::fs::write(s.dir.join("f"), "old").unwrap();
        std::fs::write(s.dir.join("n"), "a longer text").unwrap();
        let old = s.lookup("f");
        let path = |name| CString::new(s.dir.join(name).to_str().unwrap()).unwrap();
        let (f, n) = (path("f"), path("n"));
        // Safe as above.
        let res = unsafe { libc::mount(n.as_ptr(), f.as_ptr(), none, libc::MS_BIND, none.cast()) };
        assert_eq!(res, 0, "{}", io::Error::last_os_error());
        let size = s.stat(old).st_size;
        // Safe as above.
        unsafe { libc::umount2(f.as_ptr(), libc::MNT_DETACH) };
        assert_eq!(size, 3);
    };
    std::thread::scope(|t| t.spawn(check).join().unwrap());
}

/// A temporary name that is linked or renamed to the final one and removed, as git writes
/// its objects; a name that another file takes; and sizes the guest sets itself.
#[test]
fn what_the_guest_changes_itself_is_not_stale() {
    let s = Share::new("own-changes");
    let root = fuse::ROOT_ID;
    for name in ["tmp", "old", "other"] {
        std::fs::write(s.dir.join(name), name).unwrap();
    }
    let tmp = s.lookup("tmp");
    let linked = s.fs.link(ctx(), tmp, root, c"object").unwrap().inode;
    assert_eq!(linked, tmp);
    s.fs.unlink(ctx(), root, c"tmp").unwrap();
    assert_eq!(s.read(tmp).unwrap(), "tmp");
    // The host's change to a file like that is seen all the same.
    std::fs::rename(s.dir.join("object"), s.dir.join("object~")).unwrap();
    std::fs::write(s.dir.join("object"), "new").unwrap();
    assert!(is_stale(s.read(tmp)));
    assert_ne!(s.lookup("object"), tmp);

    let (old, other) = (s.lookup("old"), s.lookup("other"));
    let (handle, _) = s.fs.open(ctx(), old, false, 0).unwrap();
    s.fs.rename(ctx(), root, c"other", root, c"old", 0).unwrap();
    assert_eq!(s.read(old).unwrap(), "old");
    assert_eq!(s.read(other).unwrap(), "other");
    s.fs.release(ctx(), old, 0, handle.unwrap(), false, false, None)
        .unwrap();

    // O_TRUNC: the guest's kernel sets the size to 0 without asking.
    s.fs.open(ctx(), other, false, 1 | 0o1000).unwrap();
    assert_eq!(s.read(other).unwrap(), "");
    let mut st = s.fs.getattr(ctx(), other, None).unwrap().0;
    st.st_size = 3;
    s.fs.setattr(ctx(), other, st, None, SetattrValid::SIZE)
        .unwrap();
    assert_eq!(s.read(other).unwrap(), "\0\0\0");
}

#[test]
fn a_file_with_another_name_is_not_gone() {
    let s = Share::new("links");
    std::fs::write(s.dir.join("f"), "text").unwrap();
    std::fs::hard_link(s.dir.join("f"), s.dir.join("g")).unwrap();
    let inode = s.lookup("f");
    std::fs::remove_file(s.dir.join("f")).unwrap();
    // Which name the guest opens is not known, so it is sent back; it finds the file.
    assert!(is_stale(s.read(inode)));
    assert_eq!(s.lookup("g"), inode);
    assert_eq!(s.read(inode).unwrap(), "text");
}

#[test]
fn a_file_the_host_changed_is_looked_up_again_before_an_open() {
    let s = Share::new("changed");
    let f = s.dir.join("f");
    std::fs::write(&f, "short").unwrap();
    let inode = s.lookup("f");
    assert_eq!(s.read(inode).unwrap(), "short");
    std::fs::write(&f, "a longer text").unwrap();
    assert!(is_stale(s.read(inode)));
    assert_eq!(s.lookup("f"), inode);
    assert_eq!(s.read(inode).unwrap(), "a longer text");
    // An attribute reply tells the guest as well.
    std::fs::write(&f, "short").unwrap();
    s.fs.getattr(ctx(), inode, None).unwrap();
    assert_eq!(s.read(inode).unwrap(), "short");
    // A mount point is not looked up: the guest comes back, and gets the file.
    std::fs::write(&f, "once more").unwrap();
    assert!(is_stale(s.read(inode)));
    assert_eq!(s.read(inode).unwrap(), "once more");
}

#[test]
fn a_file_the_host_kept_as_a_backup_is_not_the_one_of_that_name() {
    let s = Share::new("backup");
    let (f, b) = (s.dir.join("f"), s.dir.join("f~"));
    std::fs::write(&f, "old").unwrap();
    let old = s.lookup("f");
    std::fs::rename(&f, &b).unwrap();
    // The new one is not there yet, or it is.
    assert!(is_stale(s.read(old)));
    std::fs::write(&f, "new").unwrap();
    assert_ne!(s.lookup("f"), old);
    // A process that comes back to the same file means it; the next open is checked.
    assert_eq!(s.read(old).unwrap(), "old");
    assert!(is_stale(s.read(old)));
    assert_eq!(s.read(old).unwrap(), "old");
    // By its new name it is good, once the old one has timed out.
    assert_eq!(s.lookup("f~"), old);
    let data = s.fs.inodes.read().unwrap().get(&old).cloned().unwrap();
    s.fs.names.forget(1, c"f", old, &data.told);
    assert_eq!(s.read(old).unwrap(), "old");
}

#[test]
fn a_folder_the_host_replaced_is_not_the_one_of_that_name() {
    let s = Share::new("folder");
    let (d, b) = (s.dir.join("d"), s.dir.join("b"));
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join("f"), "old").unwrap();
    let dir = s.lookup("d");
    let f = s.fs.lookup(ctx(), dir, c"f").unwrap().inode;
    assert_eq!(s.read(f).unwrap(), "old");
    std::fs::rename(&d, &b).unwrap();
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join("f"), "new").unwrap();
    assert!(is_stale(s.read(f)));
    let other = Context { pid: 5, ..ctx() };
    let r = s.fs.opendir(other, dir, libc::O_RDONLY as u32);
    assert_eq!(r.unwrap_err().raw_os_error(), Some(ESTALE));
}

#[test]
fn a_file_the_guest_renamed_is_good() {
    let s = Share::new("own-rename");
    std::fs::write(s.dir.join("f"), "one").unwrap();
    std::fs::write(s.dir.join("g"), "two").unwrap();
    let (f, g) = (s.lookup("f"), s.lookup("g"));
    let root = fuse::ROOT_ID;
    s.fs.rename(ctx(), root, c"f", root, c"h", 0).unwrap();
    assert_eq!(s.read(f).unwrap(), "one");
    let exchange = 2; // RENAME_EXCHANGE
    s.fs.rename(ctx(), root, c"h", root, c"g", exchange)
        .unwrap();
    assert_eq!(s.read(f).unwrap(), "one");
    assert_eq!(s.read(g).unwrap(), "two");
    // The rename tells the guest nothing about the size.
    std::fs::write(s.dir.join("g"), "one and more").unwrap();
    s.fs.rename(ctx(), root, c"g", root, c"f", 0).unwrap();
    assert!(is_stale(s.read(f)));
}

fn errno<T>(r: io::Result<T>) -> i32 {
    r.err().and_then(|e| e.raw_os_error()).unwrap_or(0)
}

/// A folder with the old `d/f` and `d/g` in it, known to the guest, that the host then
/// replaced by one with a new `f` and an `x`.
fn replaced_folder(name: &str) -> (Share, Inode, Inode) {
    let s = Share::new(name);
    let d = s.dir.join("d");
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join("f"), "old").unwrap();
    std::fs::write(d.join("g"), "old").unwrap();
    let dir = s.lookup("d");
    let f = s.fs.lookup(ctx(), dir, c"f").unwrap().inode;
    s.fs.lookup(ctx(), dir, c"g").unwrap();
    std::fs::rename(&d, s.dir.join("moved")).unwrap();
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join("f"), "new").unwrap();
    std::fs::write(d.join("x"), "new").unwrap();
    (s, dir, f)
}

/// A name the guest never had: one lookup, then the retry from the top.
#[test]
fn a_new_name_in_a_replaced_folder_is_found() {
    let (s, dir, _) = replaced_folder("new-name");
    assert_eq!(errno(s.fs.lookup(ctx(), dir, c"x")), ESTALE);
    let new = s.lookup("d");
    let x = s.fs.lookup(ctx(), new, c"x").unwrap().inode;
    assert_eq!(s.read(x).unwrap(), "new");
}

/// A name the guest had, gone from the old folder: the kernel checks it, drops it and
/// looks it up again, all in the first try. The ESTALE must come with the second lookup.
#[test]
fn the_check_of_a_known_name_does_not_use_up_the_answer() {
    let (s, dir, _) = replaced_folder("known-name");
    std::fs::remove_file(s.dir.join("moved/g")).unwrap();
    std::fs::write(s.dir.join("d/g"), "new").unwrap();
    assert_eq!(errno(s.fs.lookup(ctx(), dir, c"g")), ENOENT);
    assert_eq!(errno(s.fs.lookup(ctx(), dir, c"g")), ESTALE);
    let new = s.lookup("d");
    let g = s.fs.lookup(ctx(), new, c"g").unwrap().inode;
    assert_eq!(s.read(g).unwrap(), "new");
}

/// A program that works in the old folder has no other to go to. It never sees ESTALE,
/// however often its retry asks, and gets the files of the old folder.
#[test]
fn a_program_in_the_old_folder_sees_no_estale() {
    let (s, dir, f) = replaced_folder("working-dir");
    // A missing name: lookup, ESTALE, the retry.
    assert_eq!(errno(s.fs.lookup(ctx(), dir, c"y")), ESTALE);
    assert_eq!(errno(s.fs.lookup(ctx(), dir, c"y")), ENOENT);
    assert_eq!(errno(s.fs.lookup(ctx(), dir, c"y")), ENOENT);
    // An open: ESTALE, and the retry looks the name up, twice if it is gone by now.
    let other = Context { pid: 2, ..ctx() };
    let open = |inode| s.fs.open(other, inode, false, libc::O_RDONLY as u32);
    assert_eq!(errno(open(f)), ESTALE);
    assert_eq!(s.fs.lookup(other, dir, c"f").unwrap().inode, f);
    assert_eq!(errno(open(f)), 0);
    assert_eq!(errno(open(f)), ESTALE);
    std::fs::remove_file(s.dir.join("moved/f")).unwrap();
    assert_eq!(errno(s.fs.lookup(other, dir, c"f")), ENOENT);
    assert_eq!(errno(s.fs.lookup(other, dir, c"f")), ENOENT);
    assert_eq!(errno(s.fs.lookup(other, dir, c"f")), ENOENT);
}

/// A deleted file that a program wants to create: the kernel still believes in the name
/// and sends an open. The ESTALE makes it look the name up, find nothing, and create.
#[test]
fn a_deleted_file_is_created_anew() {
    for (n, folder) in [false, true].into_iter().enumerate() {
        let s = Share::new(&format!("create-{n}"));
        let d = s.dir.join("d");
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("f"), "old").unwrap();
        let mut dir = s.lookup("d");
        let f = s.fs.lookup(ctx(), dir, c"f").unwrap().inode;
        if folder {
            std::fs::remove_dir_all(&d).unwrap();
            std::fs::create_dir(&d).unwrap();
        } else {
            std::fs::remove_file(d.join("f")).unwrap();
        }
        let write = libc::O_WRONLY as u32;
        assert_eq!(errno(s.fs.open(ctx(), f, false, write)), ESTALE);
        // The retry, from the top.
        dir = if folder { s.lookup("d") } else { dir };
        assert_eq!(errno(s.fs.lookup(ctx(), dir, c"f")), ENOENT);
        assert_eq!(errno(s.fs.lookup(ctx(), dir, c"f")), ENOENT);
        // O_CREAT | O_EXCL
        let flags = write | 0o300;
        let ext = Extensions::default();
        let made = s.fs.create(ctx(), dir, c"f", 0o644, false, flags, 0, ext);
        assert_eq!(errno(made), 0);
        assert!(d.join("f").exists());
    }
}

/// Requests of the guest's kernel itself, and of threads it has no number for.
#[test]
fn thread_0_gets_no_estale() {
    let (s, dir, f) = replaced_folder("thread-0");
    let kernel = Context { pid: 0, ..ctx() };
    for _ in 0..3 {
        assert_eq!(errno(s.fs.lookup(kernel, dir, c"x")), ENOENT);
        assert_eq!(errno(s.fs.open(kernel, f, false, 0)), 0);
    }
}

/// Opening to empty a file: the one of that name is not touched before the guest has
/// looked it up, nor is the backup.
#[test]
fn a_truncating_open_empties_no_other_file() {
    let s = Share::new("truncate");
    let (f, b) = (s.dir.join("f"), s.dir.join("f~"));
    std::fs::write(&f, "old").unwrap();
    let old = s.lookup("f");
    std::fs::rename(&f, &b).unwrap();
    std::fs::write(&f, "new").unwrap();
    let trunc = libc::O_WRONLY as u32 | 0o1000;
    assert_eq!(errno(s.fs.open(ctx(), old, false, trunc)), ESTALE);
    assert_eq!(std::fs::read_to_string(&b).unwrap(), "old");
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "new");
}

/// The retry finds its file gone once more. macOS cannot open a file without a name.
#[cfg(target_os = "macos")]
#[test]
fn a_retry_opens_the_file_of_that_name_if_that_is_certain() {
    let s = Share::new("gone-again");
    let f = s.dir.join("f");
    let replace = |text: &str| {
        std::fs::write(s.dir.join("n"), text).unwrap();
        std::fs::rename(s.dir.join("n"), &f).unwrap();
    };
    replace("one");
    let one = s.lookup("f");
    replace("two");
    assert!(is_stale(s.read(one)));
    let two = s.lookup("f");
    replace("three");
    assert_eq!(s.read(two).unwrap(), "three");
    // Not to empty it.
    let trunc = libc::O_WRONLY as u32 | 0o1000;
    assert_eq!(errno(s.fs.open(ctx(), two, false, trunc)), ESTALE);
    assert_eq!(errno(s.fs.open(ctx(), two, false, trunc)), ENOENT);
    assert_eq!(std::fs::read_to_string(&f).unwrap(), "three");
    // Nor with two names: which one the guest opened is not known.
    let three = s.lookup("f");
    std::fs::hard_link(&f, s.dir.join("g")).unwrap();
    assert_eq!(s.lookup("g"), three);
    std::fs::remove_file(s.dir.join("g")).unwrap();
    std::fs::write(s.dir.join("g"), "other").unwrap();
    replace("four");
    assert!(is_stale(s.read(three)));
    assert_eq!(errno(s.read(three)), ENOENT);
}

/// stat, access and the like of a file that is gone: once ESTALE, and the retry of the
/// same call never again.
#[cfg(target_os = "macos")]
#[test]
fn a_request_for_a_file_that_is_gone_is_sent_back_once() {
    let s = Share::new("getattr");
    std::fs::write(s.dir.join("f"), "text").unwrap();
    let inode = s.lookup("f");
    std::fs::remove_file(s.dir.join("f")).unwrap();
    let stat = || {
        let e = s.fs.getattr(ctx(), inode, None).unwrap_err();
        s.fs.inode_error(ctx(), inode, e).raw_os_error()
    };
    assert_eq!(
        [stat(), stat(), stat()],
        [Some(ESTALE), Some(ENOENT), Some(ENOENT)]
    );
}

/// The host saves right after the guest has changed the size itself, or before the guest
/// does without having seen it: the next open must notice.
#[test]
fn a_save_on_the_host_is_seen_after_the_guest_wrote() {
    let s = Share::new("both-write");
    let f = s.dir.join("f");
    let host = |text: &str| std::fs::write(&f, text).unwrap();
    host("text");
    let inode = s.lookup("f");
    let open = |flags| s.fs.open(ctx(), inode, false, flags).unwrap().0.unwrap();
    // The guest comes back after an ESTALE and is told.
    let seen = |what: &str, text: &str| {
        assert!(is_stale(s.read(inode)), "{what}");
        assert_eq!(s.lookup("f"), inode);
        assert_eq!(s.read(inode).unwrap(), text, "{what}");
    };
    let handle = open(2);
    let write = |text: &'static str, at: u64, flags: u32| {
        let r = Bytes(text.as_bytes());
        let n = text.len() as u32;
        let done =
            s.fs.write(ctx(), inode, handle, r, n, at, None, false, false, flags);
        assert_eq!(done.unwrap(), text.len());
    };

    write("TEXT more", 0, 0);
    assert_eq!(s.read(inode).unwrap(), "TEXT more");
    host("saved, and longer");
    seen("after a write", "saved, and longer");

    let mut st = s.fs.getattr(ctx(), inode, None).unwrap().0;
    st.st_size = 5;
    let size = SetattrValid::SIZE;
    s.fs.setattr(ctx(), inode, st, Some(handle), size).unwrap();
    assert_eq!(s.read(inode).unwrap(), "saved");
    host("saved once more");
    seen("after a truncate", "saved once more");

    let empty = open(1 | 0o1000);
    assert_eq!(s.read(inode).unwrap(), "");
    host("and again");
    seen("after O_TRUNC", "and again");
    s.fs.release(ctx(), inode, 0, empty, false, false, None)
        .unwrap();

    s.fs.fallocate(ctx(), inode, handle, 0, 0, 12).unwrap();
    assert_eq!(s.read(inode).unwrap(), "and again\0\0\0");
    host("after the allocation");
    seen("after fallocate", "after the allocation");

    // The host was first: the guest's kernel has the append at the old end.
    host("a much longer text than before");
    write("+", 20, 0o2000);
    seen("append to a longer file", "a much longer text than before+");
    host("short");
    write("+", 31, 0o2000);
    seen("append to a shorter file", "short+");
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
        use std::io::{Seek, Write};
        f.seek(io::SeekFrom::End(0))?;
        f.write(&self.0[..n])
    }
}

/// A folder is not known by the entries `.` and `..` that a listing looks up.
#[test]
fn a_folder_has_only_its_own_name() {
    let s = Share::new("dots");
    std::fs::create_dir_all(s.dir.join("d/e")).unwrap();
    let d = s.lookup("d");
    let e = s.fs.lookup(ctx(), d, c"e").unwrap().inode;
    let _ = s.fs.find(ctx(), d, c".");
    let _ = s.fs.find(ctx(), e, c"..");
    let data = s.fs.inodes.read().unwrap().get(&d).cloned().unwrap();
    let minute = std::time::Duration::from_secs(60);
    assert_eq!(data.told.names(minute), [(fuse::ROOT_ID, c"d".to_owned())]);
}

/// A call by path after the ESTALE of another request, and another file right after it:
/// each gets one ESTALE, the retry none.
#[test]
fn the_note_is_for_its_own_call_only() {
    let s = Share::new("note");
    for name in ["f", "g"] {
        std::fs::write(s.dir.join(name), "old").unwrap();
    }
    let (f, g) = (s.lookup("f"), s.lookup("g"));
    let replace = |name: &str, text: &str| {
        std::fs::write(s.dir.join("n"), text).unwrap();
        std::fs::rename(s.dir.join("n"), s.dir.join(name)).unwrap();
    };
    replace("f", "new f");
    replace("g", "new g");
    // An open of f, whose name is gone by the time of the retry; then one of g.
    assert!(is_stale(s.read(f)));
    assert!(is_stale(s.read(g)));
    let g2 = s.lookup("g");
    replace("g", "newer g");
    assert_eq!(
        s.fs.open(ctx(), g2, false, 0)
            .err()
            .map(|e| e.raw_os_error()),
        None
    );

    // The same with a request that is not an open first (macOS: the file is gone).
    #[cfg(target_os = "macos")]
    {
        let f2 = s.lookup("f");
        replace("f", "newer f");
        let e = s.fs.getattr(ctx(), f2, None).unwrap_err();
        assert_eq!(s.fs.inode_error(ctx(), f2, e).raw_os_error(), Some(ESTALE));
        let f3 = s.lookup("f");
        assert_eq!(s.read(f3).unwrap(), "newer f");
        std::fs::write(s.dir.join("f"), "newer f, and longer").unwrap();
        assert!(is_stale(s.read(f3)));
    }
}

/// Opens whose retry has no name to look up: a file or folder that is mounted elsewhere
/// in the guest, `.`, `/proc/self/fd/3`. The kernel only sends the open again.
#[test]
fn an_open_without_a_name_is_served_the_second_time() {
    let (s, dir, f) = replaced_folder("no-name");
    std::fs::write(s.dir.join("one"), "old").unwrap();
    let one = s.lookup("one");
    std::fs::write(s.dir.join("one"), "longer now").unwrap();
    for _ in 0..2 {
        assert!(is_stale(s.read(one)));
        assert_eq!(s.read(one).unwrap(), "longer now");
        assert!(is_stale(s.read(f)));
        assert_eq!(s.read(f).unwrap(), "old");
        assert_eq!(errno(s.fs.opendir(ctx(), dir, 0)), ESTALE);
        assert_eq!(errno(s.fs.opendir(ctx(), dir, 0)), 0);
    }
}

/// What tells the guest about an inode without a lookup does not make the name good by
/// which it opens it next.
#[test]
fn only_a_lookup_proves_a_name() {
    let s = Share::new("proof");
    for name in ["a", "b", "f"] {
        std::fs::write(s.dir.join(name), "old").unwrap();
    }
    let (a, b, f) = (s.lookup("a"), s.lookup("b"), s.lookup("f"));
    let handle = s.fs.open(ctx(), f, false, 0).unwrap().0.unwrap();
    let change = |name: &str, text: &str| std::fs::write(s.dir.join(name), text).unwrap();
    // The thread's note, from another file.
    change("a", "changed a");
    let note = || assert!(is_stale(s.read(a)));

    // Not looked up at all since.
    note();
    change("b", "changed b");
    assert!(is_stale(s.read(b)));
    s.lookup("b");
    assert_eq!(s.read(b).unwrap(), "changed b");

    // fstat of the file that is open, but moved to a backup.
    note();
    std::fs::rename(s.dir.join("f"), s.dir.join("f~")).unwrap();
    change("f", "new");
    s.fs.getattr(ctx(), f, Some(handle)).unwrap();
    assert!(is_stale(s.read(f)));
    assert_eq!(s.read(f).unwrap(), "old");

    // The guest's own rename, link and listing.
    note();
    change("b", "changed b again");
    s.fs.rename(ctx(), fuse::ROOT_ID, c"b", fuse::ROOT_ID, c"c", 0)
        .unwrap();
    assert!(is_stale(s.read(b)));
    assert_eq!(s.read(b).unwrap(), "changed b again");
    note();
    change("c", "and again b");
    s.fs.link(ctx(), b, fuse::ROOT_ID, c"d").unwrap();
    change("c", "and once again b");
    assert!(is_stale(s.read(b)));
}

/// The host deletes a folder that the guest has open, more than once.
#[test]
fn listings_of_a_deleted_folder_are_apart() {
    let s = Share::new("listing");
    std::fs::create_dir(s.dir.join("d")).unwrap();
    let d = s.lookup("d");
    let open = |pid| {
        let ctx = Context { pid, ..ctx() };
        s.fs.opendir(ctx, d, 0).map(|(h, _)| h.unwrap())
    };
    let list = |h| {
        let mut n = 0;
        let r = s.fs.readdir(ctx(), d, h, 4096, 0, |_| {
            n += 1;
            Ok(24)
        });
        r.map(|()| n)
    };
    let first = open(1).unwrap();
    std::fs::remove_dir(s.dir.join("d")).unwrap();
    // By another program that still has it as its working directory.
    assert_eq!(errno(open(2)), ESTALE);
    if let Ok(second) = open(2) {
        // Linux says that a deleted folder is gone; it does not hang or mix them up.
        let _ = list(second);
        s.fs.releasedir(ctx(), d, 0, second).unwrap();
    }
    assert!(list(first).is_ok() || cfg!(target_os = "linux"));
    s.fs.getattr(ctx(), d, None).unwrap();
    s.fs.releasedir(ctx(), d, 0, first).unwrap();
}

/// A file that is mounted on its own in the guest, saved in place on the host. The guest's
/// kernel learns nothing between the ESTALE and the retry, so the file is read past it.
#[test]
fn a_file_without_a_name_is_read_to_its_end() {
    let s = Share::new("mounted");
    let f = s.dir.join("f");
    std::fs::write(&f, "old").unwrap();
    let inode = s.lookup("f");
    let open = |flags| s.fs.open(ctx(), inode, false, flags);
    assert!(open(0).unwrap().1.is_empty());
    std::fs::write(&f, "a longer text").unwrap();
    for _ in 0..2 {
        assert_eq!(errno(open(0)), ESTALE);
        assert!(open(0).unwrap().1.contains(OpenOptions::DIRECT_IO));
    }
    // Once it knows, as before.
    let data = s.fs.inodes.read().unwrap().get(&inode).cloned().unwrap();
    data.told.wait();
    s.fs.getattr(ctx(), inode, None).unwrap();
    assert!(open(0).unwrap().1.is_empty());
    // An open that empties the file needs no size.
    std::fs::write(&f, "again longer than that").unwrap();
    assert!(open(1 | 0o1000).unwrap().1.is_empty());
}

/// The host saves a file, one thread is told, and others open it before that one has run
/// again: the guest still has the old size. Each is sent back once and looks it up.
#[test]
fn an_open_waits_for_what_another_thread_was_told() {
    let s = Share::new("threads");
    let f = s.dir.join("f");
    std::fs::write(&f, "old").unwrap();
    let inode = s.lookup("f");
    let data = s.fs.inodes.read().unwrap().get(&inode).cloned().unwrap();
    let by = |pid| Context { pid, ..ctx() };
    let lookup = |pid| s.fs.lookup(by(pid), fuse::ROOT_ID, c"f").unwrap().inode;
    let open = |pid| s.fs.open(by(pid), inode, false, 0);
    let direct = |pid| open(pid).unwrap().1.contains(OpenOptions::DIRECT_IO);
    assert_eq!((lookup(1), errno(open(2))), (inode, 0));
    data.told.wait();

    std::fs::write(&f, "a longer text").unwrap();
    assert_eq!(errno(open(1)), ESTALE);
    lookup(1);
    assert_eq!((errno(open(2)), errno(open(3))), (ESTALE, ESTALE));
    lookup(2);
    // The first to come back shows that the guest has it. No retry gets a second ESTALE.
    assert!(!direct(1) && !direct(2) && !direct(4));
    lookup(3);
    assert!(!direct(3) && !direct(2) && !direct(3));

    // The same after a stat, whose thread has no more requests.
    data.told.wait();
    std::fs::write(&f, "an even longer text").unwrap();
    s.fs.getattr(by(1), inode, None).unwrap();
    assert_eq!(errno(open(2)), ESTALE);
    lookup(2);
    assert!(!direct(2) && !direct(3));
    // Without a name, the file is read past the size.
    data.told.wait();
    std::fs::write(&f, "the longest text of them all").unwrap();
    s.fs.getattr(by(1), inode, None).unwrap();
    assert_eq!(errno(open(2)), ESTALE);
    assert!(direct(2));
}

/// Two lookups are under way while the host saves the file: one is answered with the old
/// size, one with the new. The guest's kernel may take in the old one first, and then it
/// drops the new one. So the thread that was told the new size is not served as if the
/// guest had it, until a reply that nothing can have overtaken.
#[test]
fn a_new_size_that_the_guest_may_have_dropped_is_not_relied_on() {
    let s = Share::new("dropped");
    let f = s.dir.join("f");
    std::fs::write(&f, "old").unwrap();
    let inode = s.lookup("f");
    let data = s.fs.inodes.read().unwrap().get(&inode).cloned().unwrap();
    let by = |pid| Context { pid, ..ctx() };
    let lookup = |pid| s.fs.lookup(by(pid), fuse::ROOT_ID, c"f").unwrap().inode;
    let open = |pid| s.fs.open(by(pid), inode, false, 0);
    let direct = |pid| open(pid).unwrap().1.contains(OpenOptions::DIRECT_IO);
    lookup(2);
    std::fs::write(&f, "a longer text").unwrap();
    lookup(1);
    // Served, as it has been told, but not from what the guest has.
    assert!(direct(1) && direct(1));
    // Another thread is sent back once, and then the same.
    assert_eq!(errno(open(3)), ESTALE);
    lookup(3);
    assert!(direct(3) && direct(1));
    // Every reply with the old size is taken in by now.
    data.told.wait();
    assert_eq!(errno(open(1)), ESTALE);
    lookup(1);
    assert!(!direct(1) && !direct(3) && !direct(4));
}

/// A listing that also looks its entries up: the server knows them by their whole names.
#[test]
fn a_listing_tells_names_as_a_lookup_does() {
    let s = Share::new("listed");
    let names = ["a", "f0", "f1", "longer-name.txt"];
    for name in names {
        std::fs::write(s.dir.join(name), "old").unwrap();
    }
    let root = fuse::ROOT_ID;
    let handle = s.fs.opendir(ctx(), root, 0).unwrap().0.unwrap();
    let mut listed = Vec::new();
    let r = s.fs.readdirplus(ctx(), root, handle, 1 << 16, 0, |d, e| {
        listed.push((String::from_utf8(d.name.to_vec()).unwrap(), e.inode));
        Ok(100)
    });
    r.unwrap();
    // Linux lists the way back as well.
    listed.retain(|(name, _)| name != "." && name != "..");
    listed.sort();
    assert_eq!(
        listed.iter().map(|l| l.0.as_str()).collect::<Vec<_>>(),
        names
    );
    let minute = std::time::Duration::from_secs(60);
    for (name, inode) in &listed {
        let data = s.fs.inodes.read().unwrap().get(inode).cloned().unwrap();
        let name = CString::new(name.as_str()).unwrap();
        assert_eq!(data.told.names(minute), [(root, name)]);
        // Nothing has changed, so an open is served at once.
        assert_eq!(s.read(*inode).unwrap(), "old");
    }
    // One that the host replaced is noticed.
    std::fs::rename(s.dir.join("f0"), s.dir.join("f0~")).unwrap();
    std::fs::write(s.dir.join("f0"), "new").unwrap();
    assert!(is_stale(s.read(listed[1].1)));
}

type Call<'a> = (&'a str, &'a dyn Fn(&Share, Inode) -> io::Result<()>);

/// Calls by a path that change a file, as the guest's kernel sends them: by the inode.
fn with_changes(test: impl Fn(&[Call])) {
    let set = |s: &Share, inode, what, change: &dyn Fn(&mut crate::virtio::bindings::stat64)| {
        let mut st = s.fs.getattr(ctx(), inode, None)?.0;
        change(&mut st);
        s.fs.setattr(ctx(), inode, st, None, what).map(drop)
    };
    test(&[
        ("truncate", &|s, i| {
            set(s, i, SetattrValid::SIZE, &|st| st.st_size = 0)
        }),
        ("chmod", &|s, i| {
            set(s, i, SetattrValid::MODE, &|st| st.st_mode ^= 0o022)
        }),
        ("chown", &|s, i| {
            // No such xattr is fine for the kernel, ESTALE ends the call.
            match s.fs.removexattr(ctx(), i, c"security.capability") {
                Err(e) if e.raw_os_error() == Some(ESTALE) => return Err(e),
                _ => {}
            }
            set(s, i, SetattrValid::UID | SetattrValid::GID, &|st| {
                (st.st_uid, st.st_gid) = (12, 34)
            })
        }),
        ("utimes", &|s, i| {
            set(s, i, SetattrValid::MTIME, &|st| st.st_mtime = 1000)
        }),
        ("setxattr", &|s, i| {
            s.fs.setxattr(ctx(), i, c"user.x", b"v", 0)
        }),
        ("removexattr", &|s, i| {
            s.fs.removexattr(ctx(), i, c"user.none")
        }),
        ("link", &|s, i| {
            s.fs.link(ctx(), i, fuse::ROOT_ID, c"made").map(drop)
        }),
    ]);
}

fn state(path: &std::path::Path) -> (String, u32, std::time::SystemTime, u64) {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).unwrap();
    let text = std::fs::read_to_string(path).unwrap();
    (text, m.mode(), m.modified().unwrap(), m.nlink())
}

/// The host saves by renaming, and the guest's kernel still has the old inode for the
/// name. It is the backup now, or a file with another name: that must not be changed.
#[test]
fn a_change_by_name_is_made_to_no_other_file() {
    with_changes(|calls| {
        for (what, call) in calls {
            for linked in [false, true] {
                let s = Share::new(&format!("change-{what}-{linked}"));
                let at = |n: &str| s.dir.join(n);
                std::fs::write(at("b"), "old").unwrap();
                if linked {
                    std::fs::hard_link(at("b"), at("a")).unwrap();
                    s.lookup("a");
                }
                let old = s.lookup("b");
                if !linked {
                    std::fs::rename(at("b"), at("a")).unwrap();
                }
                std::fs::write(at("n"), "new").unwrap();
                std::fs::rename(at("n"), at("b")).unwrap();
                let before = state(&at("a"));
                assert!(is_stale(call(&s, old)), "{what} {linked}");
                assert_eq!(state(&at("a")), before, "{what} {linked}");
                // The retry looks the name up. No second ESTALE, whatever it answers.
                let new = s.lookup("b");
                assert_ne!(new, old);
                if let Err(e) = call(&s, new) {
                    assert_ne!(e.raw_os_error(), Some(ESTALE), "{what}");
                }
                assert_eq!(state(&at("a")), before, "{what} {linked}");
                // The next call is one of its own, also right after that.
                assert!(is_stale(call(&s, old)), "{what} {linked}");
            }
        }
    });
}

/// By a mount point there is no name to look up: served the second time. And a program
/// that has the file open goes on with it, but `truncate` is by a path.
#[test]
fn a_change_without_a_name_is_sent_back_at_most_once() {
    with_changes(|calls| {
        for (what, call) in calls {
            let s = Share::new(&format!("change-open-{what}"));
            std::fs::write(s.dir.join("f"), "old").unwrap();
            let f = s.lookup("f");
            std::fs::rename(s.dir.join("f"), s.dir.join("f~")).unwrap();
            std::fs::write(s.dir.join("f"), "new").unwrap();
            assert!(is_stale(call(&s, f)), "{what}");
            if let Err(e) = call(&s, f) {
                assert_ne!(e.raw_os_error(), Some(ESTALE), "{what}");
            }
            let _ = std::fs::remove_file(s.dir.join("made"));
            // Another thread has no note.
            let by = Context { pid: 7, ..ctx() };
            s.fs.open(by, f, false, 0).unwrap_err();
            s.fs.open(by, f, false, 0).unwrap();
            s.fs.sent_back.forget_all();
            let by_path = matches!(*what, "truncate" | "link");
            assert_eq!(is_stale(call(&s, f)), by_path, "{what}");
        }
    });
}

/// `chmod a b` by one thread, two names of one file, of which the host has replaced one.
/// Each goes to the file of its name, in either order.
#[test]
fn a_change_of_two_names_reaches_both() {
    use std::os::unix::fs::MetadataExt;
    for (first, second) in [("a", "b"), ("b", "a")] {
        let s = Share::new(&format!("two-names-{first}"));
        let at = |n: &str| s.dir.join(n);
        std::fs::write(at("a"), "old").unwrap();
        std::fs::hard_link(at("a"), at("b")).unwrap();
        let old = s.lookup("a");
        assert_eq!(s.lookup("b"), old);
        std::fs::write(at("n"), "new").unwrap();
        std::fs::rename(at("n"), at("b")).unwrap();
        let mut seconds = 1000;
        for name in [first, second] {
            seconds += 1000;
            // As the guest's kernel: by what it knows, then once more after a lookup.
            let touch = |inode| {
                let mut st = s.fs.getattr(ctx(), inode, None).unwrap().0;
                st.st_mtime = seconds;
                s.fs.setattr(ctx(), inode, st, None, SetattrValid::MTIME)
            };
            if touch(old).is_err_and(|e| e.raw_os_error() == Some(ESTALE)) {
                assert_eq!(errno(touch(s.lookup(name))), 0, "{first} {name}");
            }
            assert_eq!(std::fs::metadata(at(name)).unwrap().mtime(), seconds);
        }
        let of = |n: &str| std::fs::metadata(at(n)).unwrap().mtime();
        assert_eq!((of(first), of(second)), (2000, 3000));
    }
}

/// One thread: `chmod 600 a`, then `truncate("b", 0)`, two names of one file, of which
/// the host has replaced `b`. The note of the first call does not cover the second.
#[test]
fn the_note_of_one_change_does_not_cover_the_next() {
    let s = Share::new("chmod-truncate");
    let at = |n: &str| s.dir.join(n);
    std::fs::write(at("a"), "old").unwrap();
    std::fs::hard_link(at("a"), at("b")).unwrap();
    let old = s.lookup("a");
    assert_eq!(s.lookup("b"), old);
    std::fs::write(at("n"), "new").unwrap();
    std::fs::rename(at("n"), at("b")).unwrap();
    let mut st = s.fs.getattr(ctx(), old, None).unwrap().0;
    // chmod a: sent back, as `b` no longer leads to it; the retry finds `a` again.
    st.st_mode = (st.st_mode & !0o777) | 0o600;
    let chmod = |inode| s.fs.setattr(ctx(), inode, st, None, SetattrValid::MODE);
    assert!(is_stale(chmod(old)));
    assert_eq!(s.lookup("a"), old);
    assert_eq!(errno(chmod(old)), 0);
    // truncate b, by what the guest still knows for it: sent back as well.
    st.st_size = 0;
    let truncate = |inode| s.fs.setattr(ctx(), inode, st, None, SetattrValid::SIZE);
    assert!(is_stale(truncate(old)));
    let new = s.lookup("b");
    assert_eq!(errno(truncate(new)), 0);
    assert_eq!(std::fs::read_to_string(at("a")).unwrap(), "old");
    assert_eq!(std::fs::read_to_string(at("b")).unwrap(), "");
}

/// A symlink that the host replaced leads on to the new place.
#[test]
fn a_path_goes_on_through_what_is_there_now() {
    let s = Share::new("path");
    let at = |n: &str| s.dir.join(n);
    std::os::unix::fs::symlink("one", at("l")).unwrap();
    let l = s.lookup("l");
    assert_eq!(s.fs.readlink(ctx(), l).unwrap(), b"one");
    std::os::unix::fs::symlink("two", at("n")).unwrap();
    std::fs::rename(at("n"), at("l")).unwrap();
    let e = |e| s.fs.inode_error(ctx(), l, e).raw_os_error();
    assert_eq!(s.fs.readlink(ctx(), l).map_err(e), Err(Some(ESTALE)));
    assert_eq!(s.fs.readlink(ctx(), s.lookup("l")).unwrap(), b"two");
}
