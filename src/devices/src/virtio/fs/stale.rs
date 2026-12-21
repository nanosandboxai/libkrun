use std::sync::Mutex;

/// What the server knows about the guest's copy of one inode, to tell when an open
/// must send the guest back to the name (ESTALE). The guest's kernel repeats the open
/// once, after it has looked the name up again; a second ESTALE would reach the
/// program. So one is all an open gets.
#[derive(Debug, Default)]
pub(super) struct Stale(Mutex<State>);

const MAX_SENT_BACK: usize = 64;

#[derive(Debug, Default)]
struct State {
    /// The guest processes (threads) whose last open was answered with ESTALE. Not only
    /// one: two may open the file at the same time, or one of them by a name that is gone
    /// while the other's is not.
    sent_back: Vec<u32>,
    /// The attributes the guest may still use: those of the last reply, unless the guest
    /// has written since, which makes its kernel ask again.
    told: Option<Version>,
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

    /// Whether to answer an open by the guest process `pid` with ESTALE. There are two
    /// reasons:
    ///
    /// - `gone`: no name on the host leads to the file any more. If the guest comes back
    ///   to the same inode, it means that file: it deleted it while it was open, and
    ///   opens it through `/proc/self/fd`.
    /// - The host changed the file since the guest was told its size. The guest would use
    ///   that size until its attributes time out: a file that grew is read up to its old
    ///   end, and a program that edits it writes the rest away. Looking the name up
    ///   brings the new attributes. A mount point is not looked up again, so the guest
    ///   may come back without them; the open succeeds then as it did before.
    pub(super) fn send_back(&self, pid: u32, gone: bool, now: Version) -> bool {
        let mut state = self.0.lock().unwrap();
        if let Some(i) = state.sent_back.iter().position(|p| *p == pid) {
            state.sent_back.swap_remove(i);
            return false;
        }
        // Some never come back, as when the name is gone. They must not add up.
        let stale = gone || state.told.is_some_and(|told| told != now);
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
        assert!(!s.send_back(1, false, version(1, 0)));
        assert!(s.send_back(1, true, version(1, 0)));
        assert!(!s.send_back(1, true, version(1, 0)));
        assert!(s.send_back(1, true, version(1, 0)));
        assert!(!s.send_back(1, false, version(1, 0)));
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
        assert!(!s.send_back(1, false, version(1, 0)));
        s.told(version(1, 0));
        assert!(!s.send_back(1, false, version(1, 0)));
        for now in [version(2, 0), version(1, 7)] {
            s.told(version(1, 0));
            assert!(s.send_back(1, false, now));
            s.told(now);
            assert!(!s.send_back(1, false, now));
        }
        // Changed all the time, or not looked up again: never twice in a row.
        s.told(version(1, 0));
        assert!(s.send_back(1, false, version(2, 0)));
        assert!(!s.send_back(1, false, version(3, 0)));
        // The guest's own write is no surprise to it.
        s.told(version(1, 0));
        s.guest_writes();
        assert!(!s.send_back(1, false, version(2, 0)));
    }

    #[test]
    fn each_process_is_sent_back_for_itself() {
        let s = Stale::default();
        s.told(version(1, 0));
        // The first one's name is gone, so it does not come back.
        assert!(s.send_back(1, false, version(2, 0)));
        assert!(s.send_back(2, false, version(2, 0)));
        assert!(!s.send_back(2, false, version(2, 0)));
        // Two at once, on a file that is gone: neither gets a second ESTALE.
        let s = Stale::default();
        assert!(s.send_back(1, true, version(1, 0)));
        assert!(s.send_back(2, true, version(1, 0)));
        assert!(!s.send_back(1, true, version(1, 0)));
        assert!(!s.send_back(2, true, version(1, 0)));
        // And those who never come back are not kept forever.
        for pid in 0..1000 {
            s.send_back(pid, true, version(1, 0));
        }
        assert!(s.0.lock().unwrap().sent_back.len() <= MAX_SENT_BACK);
    }
}
