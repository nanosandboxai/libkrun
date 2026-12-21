//! What the server accepts: names, kinds of files, handles. Against its own functions, with
//! a real folder.

use std::ffi::CString;
use std::path::PathBuf;
use std::sync::Arc;

use super::*;

struct Share {
    /// Holds the share and `other`, a folder beside it.
    top: PathBuf,
    dir: PathBuf,
    _other: PathBuf,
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
            _other: other,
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
