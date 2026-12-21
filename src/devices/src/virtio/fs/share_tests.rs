//! What the server accepts: names, kinds of files, handles. Against its own functions, with
//! a real folder.

use std::ffi::CString;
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

    // A link as the folder.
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

    // A link as the file.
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
