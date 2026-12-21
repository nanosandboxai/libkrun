//! What the server accepts: names, kinds of files, handles. Against its own functions, with
//! a real folder.

use std::ffi::CString;
use std::io;
use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

use super::*;

struct Share {
    /// Holds the share and `other`, a folder beside it.
    top: PathBuf,
    dir: PathBuf,
    other: PathBuf,
    fs: PassthroughFs,
}

impl Share {
    fn new(name: &str) -> Share {
        let top = std::env::temp_dir().join(format!("krun-share-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&top);
        let (dir, other) = (top.join("share"), top.join("other"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("f"), "other").unwrap();
        let cfg = Config {
            root_dir: dir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let fs = PassthroughFs::new(cfg, Arc::new(InodeAllocator::new())).unwrap();
        fs.init(FsOptions::empty()).unwrap();
        Share {
            top,
            dir,
            other,
            fs,
        }
    }

    fn lookup(&self, name: &str) -> Inode {
        let name = CString::new(name).unwrap();
        self.fs.lookup(ctx(), fuse::ROOT_ID, &name).unwrap().inode
    }
}

impl Drop for Share {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.top);
    }
}

fn ctx() -> Context {
    Context {
        uid: 0,
        gid: 0,
        pid: 1,
    }
}

const RDONLY: u32 = 0;
const WRONLY: u32 = 1;

#[test]
fn a_link_is_not_followed() {
    let s = Share::new("links");
    symlink(&s.other, s.dir.join("dir")).unwrap();
    symlink(s.other.join("f"), s.dir.join("file")).unwrap();
    let mode = |p: &str| {
        std::fs::metadata(s.other.join(p))
            .unwrap()
            .permissions()
            .mode()
    };
    let before = mode("f");
    let (dir, file) = (s.lookup("dir"), s.lookup("file"));

    // A link is no folder: nothing is found, made or removed below it.
    let ext = Extensions::default;
    assert!(s.fs.lookup(ctx(), dir, c"f").is_err());
    let made =
        s.fs.create(ctx(), dir, c"a", 0o644, false, WRONLY, 0, ext());
    assert!(made.is_err());
    assert!(s.fs.mkdir(ctx(), dir, c"b", 0o755, 0, ext()).is_err());
    assert!(s.fs.symlink(ctx(), c"x", dir, c"c", ext()).is_err());
    assert!(s
        .fs
        .mknod(ctx(), dir, c"d", libc::S_IFREG as u32, 0, 0, ext())
        .is_err());
    assert!(s.fs.unlink(ctx(), dir, c"f").is_err());
    std::fs::write(s.dir.join("own"), "").unwrap();
    let own = s.lookup("own");
    assert!(s.fs.link(ctx(), own, dir, c"e").is_err());
    let root = fuse::ROOT_ID;
    assert!(s.fs.rename(ctx(), root, c"own", dir, c"g", 0).is_err());
    assert!(s.fs.rename(ctx(), dir, c"f", root, c"h", 0).is_err());

    // Nor is it opened or truncated as the file it leads to.
    for flags in [RDONLY, WRONLY, WRONLY | 0o1000] {
        assert!(s.fs.open(ctx(), file, false, flags).is_err(), "{flags:o}");
    }
    assert!(s.fs.opendir(ctx(), dir, RDONLY).is_err());
    let mut st = s.fs.getattr(ctx(), file, None).unwrap().0;
    st.st_size = 0;
    assert!(s
        .fs
        .setattr(ctx(), file, st, None, SetattrValid::SIZE)
        .is_err());
    // These may work, on the link itself.
    st.st_mode = 0o100777 as _;
    let _ = s.fs.setattr(ctx(), file, st, None, SetattrValid::MODE);
    let _ = s.fs.setattr(
        ctx(),
        file,
        st,
        None,
        SetattrValid::UID | SetattrValid::MTIME_NOW,
    );
    let _ = s.fs.setxattr(ctx(), file, c"user.x", b"v", 0);
    let _ = s.fs.removexattr(ctx(), file, c"user.x");
    if s.fs.link(ctx(), file, root, c"hard").is_ok() {
        let hard = std::fs::symlink_metadata(s.dir.join("hard")).unwrap();
        assert!(hard.file_type().is_symlink());
    }

    // The link still reads as one, and nothing changed where it leads.
    let target = s.fs.readlink(ctx(), file).unwrap();
    assert_eq!(target, s.other.join("f").to_string_lossy().as_bytes());
    let names: Vec<_> = std::fs::read_dir(&s.other)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["f"]);
    assert_eq!(std::fs::read_to_string(s.other.join("f")).unwrap(), "other");
    assert_eq!(mode("f"), before);
    let path = CString::new(s.other.join("f").to_string_lossy().as_bytes()).unwrap();
    let mut buf = [0u8; 256];
    #[cfg(target_os = "macos")]
    let len = unsafe { libc::listxattr(path.as_ptr(), buf.as_mut_ptr().cast(), 256, 0) };
    #[cfg(target_os = "linux")]
    let len = unsafe { libc::listxattr(path.as_ptr(), buf.as_mut_ptr().cast(), 256) };
    let list = String::from_utf8_lossy(&buf[..len.max(0) as usize]).into_owned();
    assert!(!list.contains("user."), "{list:?}");
}

#[test]
fn fifos_sockets_and_devices_are_not_opened() {
    let s = Share::new("special");
    let path = |n: &str| CString::new(s.dir.join(n).to_string_lossy().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path("fifo").as_ptr(), 0o644) }, 0);
    let socket = std::os::unix::net::UnixListener::bind(s.dir.join("socket"));
    for name in ["fifo", "socket"] {
        if name == "socket" && socket.is_err() {
            continue; // the path of the temp folder is too long for one
        }
        let inode = s.lookup(name);
        for flags in [RDONLY, WRONLY] {
            assert!(s.fs.open(ctx(), inode, false, flags).is_err(), "{name}");
        }
        // They are seen for what they are, and can be removed without waiting.
        assert!(s.fs.getattr(ctx(), inode, None).is_ok());
        let name = CString::new(name).unwrap();
        s.fs.unlink(ctx(), fuse::ROOT_ID, &name).unwrap();
    }
    // The guest makes its own, but no device nodes on the host.
    let ext = Extensions::default;
    for (name, kind, rdev) in [
        (c"p", libc::S_IFIFO as u32, 0),
        (c"s", libc::S_IFSOCK as u32, 0),
        (c"c", libc::S_IFCHR as u32, 0x103),
        (c"b", libc::S_IFBLK as u32, 0x700),
    ] {
        let made =
            s.fs.mknod(ctx(), fuse::ROOT_ID, name, kind | 0o644, rdev, 0, ext());
        let there = std::fs::symlink_metadata(s.dir.join(name.to_str().unwrap()));
        let device =
            there.is_ok_and(|m| m.file_type().is_char_device() || m.file_type().is_block_device());
        assert!(!device, "{name:?}");
        if rdev == 0 {
            made.map_err(|e| e.to_string()).ok().unwrap();
        }
    }
}

/// macOS takes no other names than UTF-8, Linux takes any bytes as they are.
#[test]
fn a_name_is_the_bytes_that_were_sent() {
    let s = Share::new("bytes");
    let make = |name| {
        let ext = Extensions::default();
        s.fs.mkdir(ctx(), fuse::ROOT_ID, name, 0o755, 0, ext)
    };
    let made = (make(c"a\xff").is_ok(), make(c"a\xfe").is_ok());
    assert_eq!(made.0, made.1);
    let n = std::fs::read_dir(&s.dir).unwrap().count();
    assert_eq!(n, if made.0 { 2 } else { 0 });
    assert!(make(c"a\u{fffd}").is_ok());
}

/// A name of 255 letters can take more bytes, and is good if the host has it.
#[test]
fn a_long_name_is_up_to_the_host() {
    let s = Share::new("long");
    let letters = |n| CString::new("\u{431}".repeat(n)).unwrap();
    for n in [127, 128, 255, 256] {
        let name = letters(n);
        let made = std::fs::write(s.dir.join(name.to_str().unwrap()), "text");
        let found = s.fs.lookup(ctx(), fuse::ROOT_ID, &name);
        match made {
            Ok(()) => {
                let inode = found.map_err(|e| e.to_string()).ok().unwrap().inode;
                s.fs.open(ctx(), inode, false, RDONLY).unwrap();
            }
            Err(_) => assert_eq!(found.err().unwrap().raw_os_error(), Some(36)),
        }
        assert!(n > 128 || cfg!(target_os = "linux") || s.dir.read_dir().unwrap().count() > 0);
    }
}

/// The host moves a file or a folder out of the share, and later the share itself.
#[test]
fn what_is_moved_out_of_the_share_is_gone() {
    let s = Share::new("moved-out");
    let root = fuse::ROOT_ID;
    std::fs::create_dir(s.dir.join("d")).unwrap();
    for name in ["f", "d/g", "open", "two"] {
        std::fs::write(s.dir.join(name), "text").unwrap();
    }
    std::fs::hard_link(s.dir.join("two"), s.other.join("two")).unwrap();
    let (f, d, open, two) = (
        s.lookup("f"),
        s.lookup("d"),
        s.lookup("open"),
        s.lookup("two"),
    );
    let g = s.fs.lookup(ctx(), d, c"g").unwrap().inode;
    let st = s.fs.getattr(ctx(), f, None).unwrap().0;
    let handle = s.fs.open(ctx(), open, false, 2).unwrap().0.unwrap();
    for name in ["f", "d", "open"] {
        std::fs::rename(s.dir.join(name), s.other.join(format!("{name}-moved"))).unwrap();
    }
    std::fs::write(s.other.join("d-moved/new"), "new").unwrap();

    // More than once: the first try may only send the guest back.
    let ext = Extensions::default;
    for pid in [1, 1, 1, 2, 2] {
        let ctx = Context { pid, ..ctx() };
        for inode in [f, g] {
            assert!(s.fs.open(ctx, inode, false, RDONLY).is_err());
            assert!(s.fs.open(ctx, inode, false, WRONLY | 0o1000).is_err());
            assert!(s.fs.link(ctx, inode, root, c"back").is_err());
        }
        assert!(s.fs.opendir(ctx, d, 0).is_err());
        assert!(s.fs.lookup(ctx, d, c"new").is_err());
        assert!(s.fs.getattr(ctx, f, None).is_err());
        assert!(s.fs.access(ctx, f, 4).is_err());
        assert!(s.fs.setattr(ctx, f, st, None, SetattrValid::MODE).is_err());
        assert!(s.fs.mkdir(ctx, d, c"made", 0o755, 0, ext()).is_err());
        assert!(s
            .fs
            .create(ctx, d, c"made", 0o644, false, 1, 0, ext())
            .is_err());
        assert!(s.fs.symlink(ctx, c"x", d, c"made", ext()).is_err());
        assert!(s.fs.unlink(ctx, d, c"new").is_err());
        assert!(s.fs.rename(ctx, d, c"new", root, c"back", 0).is_err());
    }
    let count = |p| std::fs::read_dir(p).unwrap().count();
    assert_eq!(
        (count(s.other.join("d-moved")), count(s.dir.clone())),
        (2, 1)
    );
    // A program that has the file open goes on with it.
    s.fs.getattr(ctx(), open, None).unwrap();
    let r = Bytes(b"more");
    let n =
        s.fs.write(ctx(), open, handle, r, 4, 0, None, false, false, 0);
    assert_eq!(n.unwrap(), 4);
    // A file with another name elsewhere is still here by this one.
    assert!(s.fs.open(ctx(), two, false, RDONLY).is_ok());
    std::fs::remove_file(s.dir.join("two")).unwrap();

    // The share moves as a whole.
    std::fs::write(s.dir.join("h"), "text").unwrap();
    let h = s.lookup("h");
    std::fs::rename(&s.dir, s.top.join("elsewhere")).unwrap();
    assert!(s.fs.open(ctx(), h, false, RDONLY).is_ok());
    s.lookup("h");
}

/// Two projects share a file by hard links. One is moved away, and the other goes on,
/// whichever name the guest used first.
#[test]
fn a_file_with_another_name_in_the_share_stays() {
    for first in ["one", "two"] {
        let s = Share::new(&format!("linked-{first}"));
        for name in ["one", "two"] {
            std::fs::create_dir(s.dir.join(name)).unwrap();
        }
        std::fs::write(s.dir.join("one/f"), "text").unwrap();
        std::fs::hard_link(s.dir.join("one/f"), s.dir.join("two/f")).unwrap();
        let lookup = |dir| s.fs.lookup(ctx(), s.lookup(dir), c"f").unwrap().inode;
        let inode = lookup(first);
        assert_eq!((lookup("one"), lookup("two")), (inode, inode));
        std::fs::rename(s.dir.join("one"), s.other.join("one")).unwrap();
        assert_eq!(lookup("two"), inode);
        for pid in [1, 2] {
            let ctx = Context { pid, ..ctx() };
            assert!(s.fs.getattr(ctx, inode, None).is_ok(), "{first}");
            let opened = s.fs.open(ctx, inode, false, RDONLY);
            // The old name may have to be looked up first.
            let opened = opened.or_else(|_| s.fs.open(ctx, inode, false, RDONLY));
            let handle = opened.map_err(|e| e.to_string()).unwrap().0.unwrap();
            s.fs.release(ctx, inode, 0, handle, false, false, None)
                .unwrap();
        }
        std::fs::rename(s.dir.join("two"), s.other.join("two")).unwrap();
        for _ in 0..2 {
            assert!(s.fs.getattr(ctx(), inode, None).is_err());
        }
    }
}

/// The guest cannot forget the share itself.
#[test]
fn the_share_is_known_as_long_as_the_server() {
    let s = Share::new("root");
    std::fs::write(s.dir.join("f"), "text").unwrap();
    let f = s.lookup("f");
    s.fs.forget(ctx(), fuse::ROOT_ID, u64::MAX);
    s.fs.batch_forget(ctx(), vec![(fuse::ROOT_ID, 9)]);
    assert_eq!(s.lookup("f"), f);
    std::fs::rename(s.dir.join("f"), s.other.join("f-moved")).unwrap();
    for _ in 0..2 {
        assert!(s.fs.open(ctx(), f, false, RDONLY).is_err());
    }
}

/// Linux does not say a path that is longer than its limit; macOS makes none.
#[test]
fn a_file_far_down_is_in_the_share() {
    let s = Share::new("deep");
    let name = CString::new("folder-".repeat(30)).unwrap();
    let depth = if cfg!(target_os = "macos") { 3 } else { 24 };
    let mut parent = fuse::ROOT_ID;
    for _ in 0..depth {
        let ext = Extensions::default();
        let made = s.fs.mkdir(ctx(), parent, &name, 0o755, 0, ext);
        parent = made.map(|e| e.inode).map_err(|e| e.to_string()).unwrap();
    }
    let ext = Extensions::default();
    let made = s.fs.create(ctx(), parent, c"f", 0o644, false, 1, 0, ext);
    let inode = made.map(|m| m.0.inode).map_err(|e| e.to_string()).unwrap();
    assert!(s.fs.open(ctx(), inode, false, RDONLY).is_ok());
    let top = s.dir.join(name.to_str().unwrap());
    std::fs::rename(top, s.other.join("deep-moved")).unwrap();
    for _ in 0..2 {
        assert!(s.fs.lookup(ctx(), parent, c"f").is_err());
    }
}

/// The guest may know a file for as long as it likes: no new one has its inode.
#[test]
fn a_new_file_is_not_an_old_inode() {
    let s = Share::new("numbers");
    std::fs::write(s.dir.join("old"), "").unwrap();
    let old = s.lookup("old");
    std::fs::remove_file(s.dir.join("old")).unwrap();
    for i in 0..300 {
        let name = format!("n{i}");
        std::fs::write(s.dir.join(&name), "").unwrap();
        assert_ne!(s.lookup(&name), old);
        std::fs::remove_file(s.dir.join(&name)).unwrap();
    }
}

/// When the room is used up, the guest gets an error for a file that is new to it, and all
/// is well again once it forgets some.
#[test]
fn a_guest_that_forgets_nothing_runs_out_of_room() {
    let mut s = Share::new("room");
    for i in 0..60 {
        std::fs::write(s.dir.join(format!("f{i}")), "text").unwrap();
    }
    let budget = Budget::with_limit(40 * 800);
    s.fs.budget = budget;
    s.fs.names = Names::new(budget);
    let lookup = |i| {
        let name = CString::new(format!("f{i}")).unwrap();
        s.fs.lookup(ctx(), fuse::ROOT_ID, &name).map(|e| e.inode)
    };
    let known: Vec<_> = (0..60).map_while(|i| lookup(i).ok()).collect();
    assert!((35..50).contains(&known.len()), "{}", known.len());
    assert_eq!(lookup(59).unwrap_err().raw_os_error(), Some(12));
    // What it knows goes on, but there is no room to open it.
    assert!(lookup(0).is_ok() && s.fs.getattr(ctx(), known[1], None).is_ok());
    s.fs.batch_forget(ctx(), known[10..].iter().map(|i| (*i, 1)).collect());
    let (handle, _) = s.fs.open(ctx(), known[1], false, RDONLY).unwrap();
    assert!(lookup(59).is_ok());
    let handle = handle.unwrap();
    s.fs.release(ctx(), known[1], 0, handle, false, false, None)
        .unwrap();
    let rest = [lookup(59).unwrap()];
    let all = known[..10].iter().chain(&rest);
    s.fs.batch_forget(ctx(), all.map(|i| (*i, 9)).collect());
    assert_eq!(budget.used(), 0);
}

/// A listing that fills the reply: the guest hears of what fits, and only that is known.
#[test]
fn a_listing_leaves_nothing_behind() {
    let mut s = Share::new("reply");
    for i in 0..60 {
        std::fs::write(s.dir.join(format!("f{i}")), "text").unwrap();
    }
    let budget = Budget::with_limit(1 << 20);
    s.fs.budget = budget;
    s.fs.names = Names::new(budget);
    let root = fuse::ROOT_ID;
    let handle = s.fs.opendir(ctx(), root, 0).unwrap().0.unwrap();
    for error in [false, true] {
        let (mut told, mut offset) = (Vec::new(), 0);
        loop {
            // Seven fit into each reply.
            let start = told.len();
            let r =
                s.fs.readdirplus(ctx(), root, handle, 1 << 16, offset, |d, e| {
                    if told.len() == start + 7 {
                        return match error {
                            true => Err(einval()),
                            false => Ok(0),
                        };
                    }
                    told.push(e.inode);
                    offset = d.offset;
                    Ok(100)
                });
            assert!(error || r.is_ok());
            if told.len() == start {
                break;
            }
        }
        told.retain(|inode| *inode != 0);
        assert_eq!(told.len(), 60);
        s.fs.batch_forget(ctx(), told.iter().map(|i| (*i, 1)).collect());
        for inode in told {
            assert!(s.fs.inodes.read().unwrap().get(&inode).is_none());
        }
    }
    s.fs.releasedir(ctx(), root, 0, handle).unwrap();
    assert_eq!(budget.used(), 0);
}

/// The name in the share is removed, and the file has another one elsewhere.
#[test]
fn a_removed_name_is_no_place_in_the_share() {
    let s = Share::new("removed");
    std::fs::write(s.dir.join("f"), "text").unwrap();
    std::fs::hard_link(s.dir.join("f"), s.other.join("f2")).unwrap();
    std::fs::write(s.dir.join("x (deleted)"), "text").unwrap();
    let (f, x) = (s.lookup("f"), s.lookup("x (deleted)"));
    std::fs::remove_file(s.dir.join("f")).unwrap();
    for _ in 0..2 {
        assert!(s.fs.open(ctx(), f, false, RDONLY).is_err());
    }
    assert!(s.fs.open(ctx(), x, false, RDONLY).is_ok());
}

/// At the limit nothing is made that the guest could not be told of, a listing still has
/// all names, and what the guest knows needs no more room. All is given back at the end.
#[test]
fn at_the_limit_nothing_is_left_half_done() {
    let mut s = Share::new("half");
    for i in 0..30 {
        std::fs::write(s.dir.join(format!("f{i}")), "text").unwrap();
    }
    for i in 0..7 {
        std::fs::hard_link(s.dir.join("f0"), s.dir.join(format!("again{i}"))).unwrap();
    }
    let budget = Budget::with_limit(20 * 800);
    s.fs.budget = budget;
    s.fs.names = Names::new(budget);
    let root = fuse::ROOT_ID;
    let handle = s.fs.opendir(ctx(), root, 0).unwrap().0.unwrap();
    let f0 = s.lookup("f0");
    let mut n = 0;
    while (s
        .fs
        .lookup(ctx(), root, &CString::new(format!("f{n}")).unwrap()))
    .is_ok()
    {
        n += 1;
    }
    assert!((10..25).contains(&n), "{n}");
    let ext = Extensions::default;
    let count = || std::fs::read_dir(&s.dir).unwrap().count();
    let before = count();
    assert!(s.fs.mkdir(ctx(), root, c"d", 0o755, 0, ext()).is_err());
    assert!(s.fs.symlink(ctx(), c"x", root, c"l", ext()).is_err());
    let file = libc::S_IFREG as u32 | 0o644;
    assert!(s.fs.mknod(ctx(), root, c"m", file, 0, 0, ext()).is_err());
    assert!(s
        .fs
        .create(ctx(), root, c"c", 0o644, false, 1, 0, ext())
        .is_err());
    assert!(s.fs.link(ctx(), f0, root, c"h").is_err());
    assert_eq!(count(), before);
    // Another name of a known file needs room, too; the known one does not.
    let again = (0..7).filter(|i| {
        let name = CString::new(format!("again{i}")).unwrap();
        s.fs.lookup(ctx(), root, &name).is_ok()
    });
    assert!(again.count() < 4 && budget.used() <= 20 * 800);
    assert_eq!(s.lookup("f0"), f0);
    let (mut names, mut known) = (0, 0);
    let mut offset = 0;
    loop {
        let start = names;
        let listed =
            s.fs.readdirplus(ctx(), root, handle, 1 << 16, offset, |d, e| {
                names += 1;
                known += usize::from(e.inode != 0);
                offset = d.offset;
                Ok(100)
            });
        listed.unwrap();
        if names == start {
            break;
        }
    }
    assert!(
        names >= before && known > 5 && known < names,
        "{names} {known}"
    );
    s.fs.releasedir(ctx(), root, 0, handle).unwrap();
    s.fs.destroy();
    assert_eq!(budget.used(), 0);
}

/// A device node is refused with its number on both systems.
#[test]
fn a_device_number_is_refused() {
    let s = Share::new("device");
    let make = |rdev| {
        let (kind, ext) = (libc::S_IFCHR as u32 | 0o644, Extensions::default());
        s.fs.mknod(ctx(), fuse::ROOT_ID, c"c", kind, rdev, 0, ext)
    };
    assert_eq!(make(0x103).map(|_| ()).unwrap_err().raw_os_error(), Some(1));
    assert!(!s.dir.join("c").exists());
}

/// The server has a descriptor for each file that the guest knows. When they run out, a
/// new file is an error, and those the guest knows can still be opened. In a process of
/// its own, as the limit is that of the process.
#[cfg(target_os = "linux")]
#[test]
fn a_guest_knows_as_many_files_as_there_are_descriptors() {
    const CHILD: &str = "KRUN_TEST_DESCRIPTORS";
    let name = std::thread::current().name().unwrap().to_owned();
    if std::env::var_os(CHILD).is_none() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        let out = child.args(["--exact", &name]).env(CHILD, "1").output();
        let out = out.unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        return;
    }
    let limit = |soft| {
        let l = libc::rlimit {
            rlim_cur: soft,
            rlim_max: 20_000,
        };
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &l) }, 0);
    };
    for (soft, known) in [(12_000, 10_000), (1_000, 875)] {
        limit(soft);
        let s = Share::new("descriptors");
        for i in 0..10_000 {
            std::fs::write(s.dir.join(i.to_string()), "").unwrap();
        }
        let lookup = |i: usize| {
            let name = CString::new(i.to_string()).unwrap();
            s.fs.lookup(ctx(), fuse::ROOT_ID, &name)
        };
        let all: Vec<_> = (0..10_000).map_while(|i| lookup(i).ok()).collect();
        assert!((known - 30..=known).contains(&all.len()), "{}", all.len());
        if all.len() < 10_000 {
            let e = lookup(9_999).map(|_| ()).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::ENFILE));
            assert!(lookup(1).is_ok());
            let first = all.iter().take(100);
            let opened = first.map(|e| s.fs.open(ctx(), e.inode, false, 0).map(|_| ()));
            assert!(opened.collect::<io::Result<Vec<_>>>().is_ok());
            s.fs.batch_forget(ctx(), all[500..].iter().map(|e| (e.inode, 1)).collect());
            assert!(lookup(9_999).is_ok());
        }
    }
}

/// A handle is good for the inode it was opened on, as it was opened, until it is closed,
/// and no number is used twice.
#[test]
fn a_handle_is_good_for_its_own_file_only() {
    let s = Share::new("handles");
    std::fs::write(s.dir.join("a"), "aaaa").unwrap();
    std::fs::write(s.dir.join("b"), "bbbb").unwrap();
    let (a, b) = (s.lookup("a"), s.lookup("b"));
    let open = |i, flags| s.fs.open(ctx(), i, false, flags).unwrap().0.unwrap();
    let is_ebadf = |r: io::Result<()>| r.unwrap_err().raw_os_error() == Some(9);
    // Everything that goes by a handle.
    let bad = |inode: Inode, h: Handle| {
        let st = s.fs.getattr(ctx(), inode, None).unwrap().0;
        let size = SetattrValid::SIZE;
        assert!(is_ebadf(
            s.fs.setattr(ctx(), inode, st, Some(h), size).map(drop)
        ));
        assert!(is_ebadf(s.fs.fsync(ctx(), inode, false, h)));
        assert!(is_ebadf(s.fs.flush(ctx(), inode, h, 0)));
        assert!(is_ebadf(s.fs.fallocate(ctx(), inode, h, 0, 0, 1)));
        assert!(is_ebadf(s.fs.lseek(ctx(), inode, h, 0, 0).map(drop)));
        assert!(is_ebadf(s.fs.readdir(ctx(), inode, h, 100, 0, |_| Ok(0))));
        assert!(is_ebadf(s.fs.fsyncdir(ctx(), inode, false, h)));
        assert!(is_ebadf(
            s.fs.read(ctx(), inode, h, Null, 4, 0, None, 0).map(drop)
        ));
        let write =
            s.fs.write(ctx(), inode, h, Null, 4, 0, None, false, false, 0);
        assert!(is_ebadf(write.map(drop)));
        assert!(s
            .fs
            .release(ctx(), inode, 0, h, false, false, None)
            .is_err());
    };
    let h = open(a, 2);
    bad(b, h);
    bad(a, h + 1000);
    s.fs.release(ctx(), a, 0, h, false, false, None).unwrap();
    bad(a, h);
    assert!(open(a, RDONLY) > h && open(b, RDONLY) > h);
    // What is only open for reading is not written to. The host's kernel sees to it.
    let ro = open(a, RDONLY);
    let write =
        s.fs.write(ctx(), a, ro, Bytes(b"xxxx"), 4, 0, None, false, false, 0);
    assert!(write.is_err());
    let append = 0o2000;
    let write = s.fs.write(
        ctx(),
        a,
        ro,
        Bytes(b"xxxx"),
        4,
        0,
        None,
        false,
        false,
        append,
    );
    assert!(write.is_err());
    assert!(s.fs.fallocate(ctx(), a, ro, 0, 0, 100).is_err());
    let mut st = s.fs.getattr(ctx(), a, None).unwrap().0;
    st.st_size = 0;
    assert!(s
        .fs
        .setattr(ctx(), a, st, Some(ro), SetattrValid::SIZE)
        .is_err());
    assert_eq!(std::fs::read_to_string(s.dir.join("a")).unwrap(), "aaaa");
}

struct Null;
struct Bytes(&'static [u8]);

impl io::Read for Null {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        panic!("read for a handle that is not good")
    }
}

impl io::Write for Null {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        panic!("write for a handle that is not good")
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl ZeroCopyReader for Null {
    fn read_to(&mut self, _: &File, _: usize, _: u64) -> io::Result<usize> {
        panic!("read for a handle that is not good")
    }
    fn append_to(&mut self, _: &File, _: usize) -> io::Result<usize> {
        panic!("read for a handle that is not good")
    }
}

impl ZeroCopyWriter for Null {
    fn write_from(&mut self, _: &File, _: usize, _: u64) -> io::Result<usize> {
        panic!("write for a handle that is not good")
    }
}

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
