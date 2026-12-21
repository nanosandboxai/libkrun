use std::ffi::{CStr, CString};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// What the server knows about the guest's copy of one inode, to tell when an open
/// must send the guest back to the name (ESTALE). The guest's kernel repeats the open
/// once, after it has looked the name up again; a second ESTALE would reach the
/// program. So one is all an open gets.
#[derive(Debug, Default)]
pub(super) struct Stale(Mutex<State>);

const MAX_SENT_BACK: usize = 64;

/// Names kept per file. One with more hard links than that is not checked by all.
const MAX_NAMES: usize = 8;

/// A name that led the guest to the inode.
#[derive(Debug)]
struct Name {
    parent: u64,
    name: CString,
    at: Instant,
}

#[derive(Debug, Default)]
struct State {
    /// The guest processes (threads) whose last open was answered with ESTALE. Not only
    /// one: two may open the file at the same time, or one of them by a name that is gone
    /// while the other's is not.
    sent_back: Vec<u32>,
    /// The attributes the guest may still use: those of the last reply, unless the guest
    /// has written since, which makes its kernel ask again.
    told: Option<Version>,
    /// The names the guest's kernel may still follow to this inode without asking.
    names: Vec<Name>,
}

/// What changes when a file's content does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Version {
    pub(super) size: i64,
    pub(super) mtime: i64,
    pub(super) mtime_nsec: i64,
}

impl Stale {
    /// The guest gets these attributes in a reply.
    pub(super) fn told(&self, version: Version) {
        let mut state = self.0.lock().unwrap();
        state.told = Some(version);
        state.sent_back.clear();
    }

    /// The guest changes the file itself.
    pub(super) fn guest_writes(&self) {
        self.0.lock().unwrap().told = None;
    }

    /// The guest looked `name` up in `parent`, and it led here.
    pub(super) fn found_by(&self, parent: u64, name: &CStr) {
        let mut state = self.0.lock().unwrap();
        state
            .names
            .retain(|n| n.parent != parent || n.name.as_c_str() != name);
        if state.names.len() == MAX_NAMES {
            state.names.remove(0);
        }
        state.names.push(Name {
            parent,
            name: name.to_owned(),
            at: Instant::now(),
        });
    }

    /// The guest itself took this name away.
    pub(super) fn renamed_from(&self, parent: u64, name: &CStr) {
        let mut state = self.0.lock().unwrap();
        state
            .names
            .retain(|n| n.parent != parent || n.name.as_c_str() != name);
    }

    /// The names looked up at most `timeout` ago. The guest's kernel looks an older one
    /// up again before it uses it.
    pub(super) fn names(&self, timeout: Duration) -> Vec<(u64, CString)> {
        let mut state = self.0.lock().unwrap();
        // The timeout starts when the guest has the reply.
        let timeout = timeout + Duration::from_secs(1);
        state.names.retain(|n| n.at.elapsed() <= timeout);
        let names = state.names.iter();
        names.map(|n| (n.parent, n.name.clone())).collect()
    }

    /// Whether the host changed the file since the guest was told its size. The guest
    /// would use that size until its attributes time out: a file that grew is read up to
    /// its old end, and a program that edits it writes the rest away. Looking the name up
    /// brings the new attributes.
    pub(super) fn changed(&self, now: Version) -> bool {
        self.0.lock().unwrap().told.is_some_and(|told| told != now)
    }

    /// Whether to answer a request by the guest process `pid` with ESTALE because what
    /// the guest knows is `stale`. If the guest comes back to the same inode, it has no
    /// name to look up, or means that very file: a mount point, a file it deleted while it
    /// was open, a working directory the host moved. Then it gets what it asks for.
    pub(super) fn send_back(&self, pid: u32, stale: bool) -> bool {
        let mut state = self.0.lock().unwrap();
        if let Some(i) = state.sent_back.iter().position(|p| *p == pid) {
            state.sent_back.swap_remove(i);
            return false;
        }
        // Some never come back, as when the name is gone. They must not add up.
        if !stale || state.sent_back.len() == MAX_SENT_BACK {
            state.sent_back.clear();
            return false;
        }
        state.sent_back.push(pid);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_that_is_gone_sends_the_guest_back_once() {
        let s = Stale::default();
        assert!(!s.send_back(1, s.changed(version(1, 0))));
        assert!(s.send_back(1, true));
        assert!(!s.send_back(1, true));
        assert!(s.send_back(1, true));
        assert!(!s.send_back(1, s.changed(version(1, 0))));
    }

    fn version(size: i64, mtime_nsec: i64) -> Version {
        Version {
            size,
            mtime: 1,
            mtime_nsec,
        }
    }

    #[test]
    fn a_file_the_host_changed_sends_the_guest_back_until_it_is_told() {
        let s = Stale::default();
        // Never told anything: nothing to be wrong about.
        assert!(!s.send_back(1, s.changed(version(1, 0))));
        s.told(version(1, 0));
        assert!(!s.send_back(1, s.changed(version(1, 0))));
        for now in [version(2, 0), version(1, 7)] {
            s.told(version(1, 0));
            assert!(s.send_back(1, s.changed(now)));
            s.told(now);
            assert!(!s.send_back(1, s.changed(now)));
        }
        // Changed all the time, or not looked up again: never twice in a row.
        s.told(version(1, 0));
        assert!(s.send_back(1, s.changed(version(2, 0))));
        assert!(!s.send_back(1, s.changed(version(3, 0))));
        // The guest's own write is no surprise to it.
        s.told(version(1, 0));
        s.guest_writes();
        assert!(!s.send_back(1, s.changed(version(2, 0))));
    }

    #[test]
    fn each_process_is_sent_back_for_itself() {
        let s = Stale::default();
        s.told(version(1, 0));
        // The first one's name is gone, so it does not come back.
        assert!(s.send_back(1, s.changed(version(2, 0))));
        assert!(s.send_back(2, s.changed(version(2, 0))));
        assert!(!s.send_back(2, s.changed(version(2, 0))));
        // Two at once, on a file that is gone: neither gets a second ESTALE.
        let s = Stale::default();
        assert!(s.send_back(1, true));
        assert!(s.send_back(2, true));
        assert!(!s.send_back(1, true));
        assert!(!s.send_back(2, true));
        // And those who never come back are not kept forever.
        for pid in 0..1000 {
            s.send_back(pid, true);
        }
        assert!(s.0.lock().unwrap().sent_back.len() <= MAX_SENT_BACK);
    }

    #[test]
    fn names_are_kept_while_the_guest_may_use_them() {
        let s = Stale::default();
        let (f, g) = (c"f", c"g");
        s.found_by(1, f);
        s.found_by(1, g);
        s.found_by(1, f);
        s.found_by(2, f);
        let minute = Duration::from_secs(60);
        let names = vec![(1, g.to_owned()), (1, f.to_owned()), (2, f.to_owned())];
        assert_eq!(s.names(minute), names);
        s.renamed_from(1, f);
        assert_eq!(s.names(minute).len(), 2);
        s.0.lock().unwrap().names[0].at -= Duration::from_secs(7);
        assert_eq!(s.names(Duration::from_secs(5)), [(2, f.to_owned())]);
        for i in 0..100 {
            s.found_by(i, f);
        }
        assert_eq!(s.names(minute).len(), MAX_NAMES);
    }
}
