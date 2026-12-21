use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long after an ESTALE the guest's kernel can still come back with the retry.
const RETRY_WITHIN: Duration = Duration::from_secs(1);

const MAX_SENT_BACK: usize = 1024;

/// The guest threads that got an ESTALE for something they knew that was no longer so.
///
/// The guest's kernel then looks every name on the way up again and repeats the system
/// call, once; a second ESTALE would reach the program. The retry may well come to
/// another inode, and the host may have changed that one too by then, so there is one
/// note for each thread and not for each inode.
///
/// An open is the last request of its system call, so it uses the note up, whatever it
/// finds. Other requests can be followed by more of the same call, so they leave the note
/// alone, and it runs out.
#[derive(Debug, Default)]
pub(super) struct SentBack(Mutex<HashMap<u32, Instant>>);

/// What to do with a request, given what the guest knows.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Answer {
    /// It is the first try, and all is as the guest knows it.
    Serve,
    /// The guest was sent back for this one. It gets what there is, stale or not.
    ServeRetry,
    /// ESTALE.
    SendBack,
}

impl SentBack {
    /// How to answer a request by the guest thread `pid` when what the guest knows is
    /// `stale`. If the guest comes back and it still is, it has no name to look up, or
    /// means that very file: a mount point, a file it deleted while it was open, a working
    /// directory the host moved.
    pub(super) fn open(&self, pid: u32, stale: bool) -> Answer {
        self.answer(pid, stale, true, Instant::now())
    }

    /// The same for a request that is not an open.
    pub(super) fn other(&self, pid: u32, stale: bool) -> Answer {
        self.answer(pid, stale, false, Instant::now())
    }

    fn answer(&self, pid: u32, stale: bool, open: bool, now: Instant) -> Answer {
        let mut notes = self.0.lock().unwrap();
        let recent = |at: &Instant| now.saturating_duration_since(*at) < RETRY_WITHIN;
        let note = if open {
            notes.remove(&pid)
        } else {
            notes.get(&pid).copied()
        };
        if note.is_some_and(|at| recent(&at)) {
            return Answer::ServeRetry;
        }
        // Thread 0 is the guest's kernel itself, or a thread it has no number for: many
        // that cannot be told apart, and who does not repeat a call.
        if !stale || pid == 0 {
            return Answer::Serve;
        }
        // A thread that finds the name gone does not come back.
        if notes.len() >= MAX_SENT_BACK {
            notes.retain(|_, at| recent(at));
        }
        if notes.len() >= MAX_SENT_BACK {
            return Answer::Serve;
        }
        notes.insert(pid, now);
        Answer::SendBack
    }
}

/// What the guest was told about one inode and may still go by.
#[derive(Debug, Default)]
pub(super) struct Told(Mutex<State>);

/// Names kept per file. One with more hard links than that is not checked by all.
const MAX_NAMES: usize = 8;

/// How long one of several names of a file is kept.
const KEEP_OTHER_NAMES: Duration = Duration::from_secs(60);

/// A name that led the guest to the inode.
#[derive(Debug)]
struct Name {
    parent: u64,
    name: CString,
    at: Instant,
}

#[derive(Debug, Default)]
struct State {
    /// The attributes of the last reply, unless the guest has written since, which makes
    /// its kernel ask again.
    version: Option<Version>,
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

impl Told {
    /// The guest gets these attributes in a reply.
    pub(super) fn attributes(&self, version: Version) {
        self.0.lock().unwrap().version = Some(version);
    }

    /// The guest changes the file itself.
    pub(super) fn guest_writes(&self) {
        self.0.lock().unwrap().version = None;
    }

    /// The guest looked `name` up in `parent`, and it led here. Returns the names that are
    /// dropped for it.
    fn found_by(&self, parent: u64, name: &CStr) -> Vec<(u64, CString)> {
        let mut state = self.0.lock().unwrap();
        // The others only while they matter to `names()`; one that is alone stays, so that
        // `Names` knows it for as long as the guest may have it.
        let mut dropped = Vec::new();
        state.names.retain(|n| {
            let same = n.parent == parent && n.name.as_c_str() == name;
            let old = n.at.elapsed() > KEEP_OTHER_NAMES;
            if old && !same {
                dropped.push((n.parent, n.name.clone()));
            }
            !same && !old
        });
        if state.names.len() == MAX_NAMES {
            let n = state.names.remove(0);
            dropped.push((n.parent, n.name));
        }
        state.names.push(Name {
            parent,
            name: name.to_owned(),
            at: Instant::now(),
        });
        dropped
    }

    fn forget_name(&self, parent: u64, name: &CStr) {
        let mut state = self.0.lock().unwrap();
        state
            .names
            .retain(|n| n.parent != parent || n.name.as_c_str() != name);
    }

    /// The names looked up at most `timeout` ago. The guest's kernel looks an older one
    /// up again before it uses it.
    pub(super) fn names(&self, timeout: Duration) -> Vec<(u64, CString)> {
        let state = self.0.lock().unwrap();
        // The timeout starts when the guest has the reply.
        let timeout = timeout + Duration::from_secs(1);
        let names = state.names.iter().filter(|n| n.at.elapsed() <= timeout);
        names.map(|n| (n.parent, n.name.clone())).collect()
    }

    /// Whether the host changed the file since the guest was told its size. The guest
    /// would use that size until its attributes time out: a file that grew is read up to
    /// its old end, and a program that edits it writes the rest away. Looking the name up
    /// brings the new attributes.
    pub(super) fn changed(&self, now: Version) -> bool {
        self.0
            .lock()
            .unwrap()
            .version
            .is_some_and(|told| told != now)
    }
}

/// Where each name led the guest, for all inodes: the counterpart of the names in `Told`.
#[derive(Debug, Default)]
pub(super) struct Names(Mutex<HashMap<(u64, CString), u64>>);

impl Names {
    /// The guest looked `name` up in `parent`, and it led to `inode`.
    pub(super) fn found(&self, parent: u64, name: &CStr, inode: u64, told: &Told) {
        let mut names = self.0.lock().unwrap();
        for dropped in told.found_by(parent, name) {
            remove_if(&mut names, dropped, inode);
        }
        names.insert((parent, name.to_owned()), inode);
    }

    /// The name does not lead to `inode` any more, and the guest knows.
    pub(super) fn forget(&self, parent: u64, name: &CStr, inode: u64, told: &Told) {
        let mut names = self.0.lock().unwrap();
        told.forget_name(parent, name);
        remove_if(&mut names, (parent, name.to_owned()), inode);
    }

    /// The inode that the name led to last, if the guest had it.
    pub(super) fn get(&self, parent: u64, name: &CStr) -> Option<u64> {
        let names = self.0.lock().unwrap();
        names.get(&(parent, name.to_owned())).copied()
    }

    /// The guest has forgotten the whole inode.
    pub(super) fn forget_inode(&self, inode: u64, told: &Told) {
        let mut names = self.0.lock().unwrap();
        for n in std::mem::take(&mut told.0.lock().unwrap().names) {
            remove_if(&mut names, (n.parent, n.name), inode);
        }
    }
}

/// Another inode may have the name by now.
fn remove_if(names: &mut HashMap<(u64, CString), u64>, name: (u64, CString), inode: u64) {
    if names.get(&name) == Some(&inode) {
        names.remove(&name);
    }
}

#[cfg(test)]
mod tests {
    use super::Answer::{SendBack, Serve, ServeRetry};
    use super::*;

    fn version(size: i64, mtime_nsec: i64) -> Version {
        Version {
            size,
            mtime: 1,
            mtime_nsec,
        }
    }

    #[test]
    fn an_open_gets_one_estale_whatever_the_retry_finds() {
        let sent = SentBack::default();
        let (a, b) = (Told::default(), Told::default());
        a.attributes(version(1, 0));
        assert_eq!(sent.open(1, a.changed(version(1, 0))), Serve);
        assert_eq!(sent.open(1, a.changed(version(2, 0))), SendBack);
        // Looked up again, and changed again before the retry.
        a.attributes(version(2, 0));
        assert_eq!(sent.open(1, a.changed(version(3, 0))), ServeRetry);
        // The next open is checked again; its retry comes to another file, changed too.
        assert_eq!(sent.open(1, a.changed(version(3, 0))), SendBack);
        b.attributes(version(1, 0));
        assert_eq!(sent.open(1, b.changed(version(2, 0))), ServeRetry);
        // A retry that finds nothing wrong uses the note up as well.
        assert_eq!(sent.open(1, true), SendBack);
        assert_eq!(sent.open(1, false), ServeRetry);
        assert_eq!(sent.open(1, true), SendBack);
    }

    #[test]
    fn each_thread_is_sent_back_for_itself_and_for_a_moment() {
        let sent = SentBack::default();
        let now = Instant::now();
        assert_eq!(sent.answer(1, true, true, now), SendBack);
        assert_eq!(sent.answer(2, true, true, now), SendBack);
        assert_eq!(sent.answer(1, true, true, now), ServeRetry);
        // The second did not come back: its open much later is another one.
        assert_eq!(sent.answer(2, true, true, now + RETRY_WITHIN), SendBack);
        // Those who never come back do not add up, and nobody waits for them.
        for pid in 10..10 + 2 * MAX_SENT_BACK as u32 {
            sent.answer(pid, true, true, now + RETRY_WITHIN);
        }
        assert_eq!(sent.0.lock().unwrap().len(), MAX_SENT_BACK);
        assert_eq!(sent.answer(5, true, true, now + 3 * RETRY_WITHIN), SendBack);
        assert_eq!(sent.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_change_is_one_the_guest_was_not_told() {
        let t = Told::default();
        assert!(!t.changed(version(1, 0)));
        t.attributes(version(1, 0));
        assert!(!t.changed(version(1, 0)));
        assert!(t.changed(version(2, 0)) && t.changed(version(1, 7)));
        // The guest's own write is no surprise to it.
        t.guest_writes();
        assert!(!t.changed(version(2, 0)));
    }

    #[test]
    fn names_are_kept_while_the_guest_may_use_them() {
        let (all, s) = (Names::default(), Told::default());
        let (f, g) = (c"f", c"g");
        for (parent, name) in [(1, f), (1, g), (1, f), (2, f)] {
            all.found(parent, name, 9, &s);
        }
        let minute = Duration::from_secs(60);
        let names = vec![(1, g.to_owned()), (1, f.to_owned()), (2, f.to_owned())];
        assert_eq!(s.names(minute), names);
        assert_eq!(all.get(1, f), Some(9));
        all.forget(1, f, 9, &s);
        assert_eq!((all.get(1, f), s.names(minute).len()), (None, 2));
        s.0.lock().unwrap().names[0].at -= Duration::from_secs(7);
        assert_eq!(s.names(Duration::from_secs(5)), [(2, f.to_owned())]);
        // Still known, until there are too many or it is old beside others.
        assert_eq!(all.get(1, g), Some(9));
        s.0.lock().unwrap().names[0].at -= KEEP_OTHER_NAMES;
        for i in 10..110 {
            all.found(i, f, 9, &s);
        }
        assert_eq!(s.names(minute).len(), MAX_NAMES);
        assert_eq!(all.0.lock().unwrap().len(), MAX_NAMES);
        assert_eq!((all.get(1, g), all.get(109, f)), (None, Some(9)));
        // A name that leads to another file now stays that one's.
        let other = Told::default();
        all.found(109, f, 10, &other);
        all.forget_inode(9, &s);
        assert_eq!(all.0.lock().unwrap().len(), 1);
        assert_eq!(all.get(109, f), Some(10));
    }

    #[test]
    fn only_an_open_uses_the_note_up() {
        let sent = SentBack::default();
        assert_eq!(sent.other(1, true), SendBack);
        // As often as the retry asks, stale or not.
        assert_eq!(sent.other(1, true), ServeRetry);
        assert_eq!(sent.other(1, false), ServeRetry);
        assert_eq!(sent.open(1, true), ServeRetry);
        assert_eq!(sent.open(1, true), SendBack);
        assert_eq!(sent.other(1, true), ServeRetry);
        // Nobody comes back as thread 0.
        assert_eq!(sent.other(0, true), Serve);
        assert_eq!(sent.open(0, true), Serve);
    }
}
