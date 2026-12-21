use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long after an ESTALE the guest's kernel can still come back with the retry. It does
/// at once, but requests are served one after the other, and an fsync before it can take
/// a while.
const RETRY_WITHIN: Duration = Duration::from_secs(5);

const MAX_SENT_BACK: usize = 1024;

/// The guest threads that got an ESTALE for something they knew that was no longer so.
///
/// The guest's kernel then looks every name on the way up again and repeats the system
/// call, once; a second ESTALE would reach the program. The retry may well come to
/// another inode, and the host may have changed that one too by then, so there is one
/// note for each thread and not for each inode.
///
/// A request belongs to the retry if a lookup has led to its inode since the note was
/// written, as the retry looks up every name there is; or if the note is for that same
/// inode, which has no name to look up then: a mount point, `.`, or `/proc/self/fd/3`.
/// For a request that is not an open, a folder above that inode will do, as a path can
/// start there. Anything else is another system call. Other replies than those to a
/// lookup prove nothing: the guest may still go by a name that leads elsewhere by now.
///
/// An open is the last request of its system call, so it uses the note up, whatever it
/// finds. Other requests can be followed by more of the same call, so they leave the note
/// alone, and it runs out.
#[derive(Debug, Default)]
pub(super) struct SentBack(Mutex<HashMap<u32, Note>>);

#[derive(Debug)]
struct Note {
    at: Instant,
    /// What the request was for, unless that was a name.
    inode: Option<u64>,
    /// The inode, or the folder of the name, and the folders above it.
    path: Vec<u64>,
}

/// A request of the guest.
#[derive(Debug, Clone, Copy)]
pub(super) struct Request {
    /// The thread.
    pub(super) pid: u32,
    pub(super) inode: u64,
    /// When a lookup led the guest to the inode last.
    pub(super) looked_up: Option<Instant>,
    pub(super) kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Open,
    /// A name that is not in the folder `inode`.
    Lookup,
    /// Anything else for an inode.
    Other,
}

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
    /// How to answer `request` when what the guest knows is `stale`. If the guest comes
    /// back and it still is, it has no name to look up, or means that very file: a mount
    /// point, a file it deleted while it was open, a working directory the host moved.
    /// `path` is the inode and the folders above it.
    pub(super) fn answer(
        &self,
        request: Request,
        stale: bool,
        path: impl FnOnce() -> Vec<u64>,
    ) -> Answer {
        self.answer_at(request, stale, path, Instant::now())
    }

    fn answer_at(
        &self,
        request: Request,
        stale: bool,
        path: impl FnOnce() -> Vec<u64>,
        now: Instant,
    ) -> Answer {
        let pid = request.pid;
        let mut notes = self.0.lock().unwrap();
        let recent = |n: &Note| now.saturating_duration_since(n.at) < RETRY_WITHIN;
        let open = request.kind == Kind::Open;
        let retry = notes.get(&pid).is_some_and(|n| {
            let again = request.looked_up.is_some_and(|at| at >= n.at);
            let same = match open {
                true => n.inode == Some(request.inode),
                false => n.path.contains(&request.inode),
            };
            recent(n) && (again || same)
        });
        if open {
            notes.remove(&pid);
        }
        if retry {
            return Answer::ServeRetry;
        }
        // Thread 0 is the guest's kernel itself, or a thread it has no number for: many
        // that cannot be told apart, and who does not repeat a call.
        if !stale || pid == 0 {
            return Answer::Serve;
        }
        // A thread that finds the name gone does not come back.
        if notes.len() >= MAX_SENT_BACK {
            notes.retain(|_, n| recent(n));
        }
        if notes.len() >= MAX_SENT_BACK && !notes.contains_key(&pid) {
            return Answer::Serve;
        }
        let note = Note {
            at: now,
            inode: (request.kind != Kind::Lookup).then_some(request.inode),
            path: path(),
        };
        notes.insert(pid, note);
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
    /// The attributes the guest goes by: those of the last reply, and what it changed
    /// itself since.
    version: Option<Version>,
    /// The names the guest's kernel may still follow to this inode without asking.
    names: Vec<Name>,
    /// When a lookup led here last. Not the time of a name, which other requests set too.
    looked_up: Option<Instant>,
    /// The last reply that changed `version`, while the guest may not have taken it in.
    news: Option<News>,
}

/// A reply with other attributes than the guest had. It only counts once the thread it
/// went to has run again: until then, the others still go by the old ones.
#[derive(Debug)]
struct News {
    at: Instant,
    /// The threads that were told, or as many as it takes for one to come back soon. The
    /// next request of any shows that the guest has it.
    threads: Vec<u32>,
}

/// How long to wait for that. A thread that only asked for the attributes may have no
/// more requests.
const TAKEN_IN_AFTER: Duration = Duration::from_secs(5);

const MAX_TOLD_THREADS: usize = 8;

/// What changes when a file's content does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Version {
    pub(super) size: i64,
    pub(super) mtime: i64,
    pub(super) mtime_nsec: i64,
}

impl Told {
    /// The guest gets these attributes in a reply to its thread `pid`.
    pub(super) fn attributes(&self, version: Version, pid: u32) {
        let mut state = self.0.lock().unwrap();
        state.taken_in(pid);
        // The first ones replace nothing.
        if state.version.is_some_and(|told| told != version) {
            state.news = Some(News {
                at: Instant::now(),
                threads: Vec::new(),
            });
        }
        state.version = Some(version);
        // Thread 0 stands for many.
        if let Some(news) = state.news.as_mut().filter(|_| pid != 0) {
            if news.threads.len() < MAX_TOLD_THREADS {
                news.threads.push(pid);
            }
        }
    }

    /// The guest wrote up to `end`, and the file is as `now`. The guest's kernel makes its
    /// size at least that. If the file's is another, the host changed it as well, and what
    /// is kept here then differs from the file, so that the next open finds out.
    pub(super) fn wrote(&self, end: u64, now: Version) {
        let mut state = self.0.lock().unwrap();
        let size = state.version.map_or(now.size, |v| v.size.max(end as i64));
        state.version = Some(Version { size, ..now });
    }

    /// The guest emptied the file by opening it, and its kernel knows without a reply.
    pub(super) fn emptied(&self, now: Version) {
        let mut state = self.0.lock().unwrap();
        state.version = Some(Version { size: 0, ..now });
        state.news = None;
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

    /// A lookup led here.
    pub(super) fn found(&self) {
        self.0.lock().unwrap().looked_up = Some(Instant::now());
    }

    pub(super) fn looked_up(&self) -> Option<Instant> {
        self.0.lock().unwrap().looked_up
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

    /// Whether the guest's thread `pid` may go by an old size of the file, which is as
    /// `now`: the host changed it since the guest was told, or the guest was told, but has
    /// not taken it in yet. A file that grew is then read up to its old end, and a program
    /// that edits it writes the rest away. Looking the name up brings the new attributes.
    pub(super) fn changed(&self, now: Version, pid: u32) -> bool {
        let mut state = self.0.lock().unwrap();
        state.taken_in(pid);
        state.news.is_some() || state.version.is_some_and(|told| told != now)
    }
}

impl State {
    /// The thread `pid` is back with another request.
    fn taken_in(&mut self, pid: u32) {
        self.news
            .take_if(|news| news.threads.contains(&pid) || news.at.elapsed() >= TAKEN_IN_AFTER);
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

    /// Request for `inode`, which was looked up `at` some time.
    fn request(pid: u32, inode: u64, at: Option<Instant>) -> Request {
        Request {
            pid,
            inode,
            looked_up: at,
            kind: Kind::Open,
        }
    }

    /// The folder 2 is where the paths start, 3 to 9 are files in it.
    fn answer(sent: &SentBack, request: Request, stale: bool, now: Instant) -> Answer {
        sent.answer_at(request, stale, || vec![request.inode, 2, 1], now)
    }

    const MS: Duration = Duration::from_millis(1);

    #[test]
    fn an_open_gets_one_estale_whatever_the_retry_finds() {
        let sent = SentBack::default();
        let start = Instant::now();
        let before = Some(start - MS);
        let ask = |inode, at, stale, n| {
            let request = request(1, inode, at);
            answer(&sent, request, stale, start + n * MS)
        };
        let at = |n| Some(start + n * MS);
        assert_eq!(ask(3, before, false, 0), Serve);
        assert_eq!(ask(3, before, true, 0), SendBack);
        // Looked up again, and changed again before the retry.
        assert_eq!(ask(3, at(1), true, 2), ServeRetry);
        // The next open is checked again; its retry comes to another file, changed too.
        assert_eq!(ask(3, at(1), true, 3), SendBack);
        assert_eq!(ask(4, at(4), true, 5), ServeRetry);
        // A retry that finds nothing wrong uses the note up as well.
        assert_eq!(ask(3, at(1), true, 6), SendBack);
        assert_eq!(ask(3, at(7), false, 8), ServeRetry);
        assert_eq!(ask(3, at(7), true, 9), SendBack);
        // The same file without a lookup: it has no name.
        assert_eq!(ask(3, at(7), true, 10), ServeRetry);
    }

    #[test]
    fn another_call_of_the_thread_is_not_the_retry() {
        let sent = SentBack::default();
        let start = Instant::now();
        let before = Some(start - MS);
        let ask = |inode, at, kind, n| {
            let request = Request {
                kind,
                ..request(1, inode, at)
            };
            answer(&sent, request, true, start + n * MS)
        };
        use Kind::{Lookup, Open, Other};
        // chmod of one file and of the next: each gets its own ESTALE.
        assert_eq!(ask(3, before, Other, 0), SendBack);
        assert_eq!(ask(4, before, Other, 1), SendBack);
        assert_eq!(ask(5, before, Open, 2), SendBack);
        // The retry fails in the folder where its path starts, more than once.
        assert_eq!(ask(2, None, Lookup, 3), ServeRetry);
        assert_eq!(ask(2, None, Lookup, 4), ServeRetry);
        // Only an open uses the note up, also one that it is not for.
        assert_eq!(ask(5, before, Other, 5), ServeRetry);
        assert_eq!(ask(5, before, Open, 6), ServeRetry);
        assert_eq!(ask(5, before, Open, 7), SendBack);
        assert_eq!(
            answer(&sent, request(1, 6, before), false, start + 8 * MS),
            Serve
        );
        assert_eq!(ask(5, before, Open, 9), SendBack);
        // An open of the folder itself is not the retry of a name in it.
        assert_eq!(ask(5, before, Open, 10), ServeRetry);
        assert_eq!(ask(2, None, Lookup, 11), SendBack);
        assert_eq!(ask(2, None, Open, 12), SendBack);
    }

    #[test]
    fn each_thread_is_sent_back_for_itself_and_for_a_moment() {
        let sent = SentBack::default();
        let now = Instant::now();
        let ask = |pid, now| answer(&sent, request(pid, 3, None), true, now);
        assert_eq!(ask(1, now), SendBack);
        assert_eq!(ask(2, now), SendBack);
        assert_eq!(ask(1, now), ServeRetry);
        // The second did not come back: its open much later is another one.
        assert_eq!(ask(2, now + RETRY_WITHIN), SendBack);
        // Those who never come back do not add up, and nobody waits for them.
        for pid in 10..10 + 2 * MAX_SENT_BACK as u32 {
            ask(pid, now + RETRY_WITHIN);
        }
        assert_eq!(sent.0.lock().unwrap().len(), MAX_SENT_BACK);
        assert_eq!(ask(5, now + 3 * RETRY_WITHIN), SendBack);
        assert_eq!(sent.0.lock().unwrap().len(), 1);
        // Nobody comes back as thread 0.
        assert_eq!(ask(0, now), Serve);
        assert_eq!(ask(0, now), Serve);
    }

    #[test]
    fn a_change_is_one_the_guest_was_not_told() {
        let t = Told::default();
        assert!(!t.changed(version(1, 0), 1));
        t.attributes(version(1, 0), 1);
        assert!(!t.changed(version(1, 0), 1));
        assert!(t.changed(version(2, 0), 1) && t.changed(version(1, 7), 1));
        // The guest's own write is no surprise to it.
        t.wrote(3, version(3, 8));
        assert!(!t.changed(version(3, 8), 1));
        t.wrote(2, version(3, 9));
        assert!(!t.changed(version(3, 9), 1));
        // What the host does after that is, though, and what it did before.
        assert!(t.changed(version(5, 10), 1));
        t.wrote(4, version(6, 11));
        assert!(t.changed(version(6, 11), 1));
        t.attributes(version(6, 11), 1);
        t.wrote(6, version(4, 12));
        assert!(t.changed(version(4, 12), 1));
        t.emptied(version(0, 13));
        assert!(!t.changed(version(0, 13), 1) && t.changed(version(1, 14), 1));
        t.emptied(version(2, 15));
        assert!(t.changed(version(2, 15), 1));
    }

    #[test]
    fn what_was_told_counts_once_a_thread_is_back() {
        let t = Told::default();
        let (old, new) = (version(1, 0), version(2, 0));
        t.attributes(old, 1);
        // The first attributes replace nothing.
        assert!(!t.changed(old, 2));
        t.attributes(new, 1);
        // The others wait for the first that comes back.
        assert!(t.changed(new, 2) && t.changed(new, 3));
        t.attributes(new, 2);
        assert!(t.changed(new, 3) && t.changed(new, 0));
        assert!(!t.changed(new, 2) && !t.changed(new, 3));
        // It also is if it asks for the attributes again.
        t.attributes(old, 1);
        assert!(t.changed(old, 2));
        t.attributes(old, 1);
        assert!(!t.changed(old, 2));
        // Nobody comes back: only for a while. Thread 0 stands for many.
        t.attributes(new, 0);
        assert!(t.changed(new, 0) && t.changed(new, 2));
        t.0.lock().unwrap().news.as_mut().unwrap().at -= TAKEN_IN_AFTER;
        assert!(!t.changed(new, 2));
        // The guest's own write is known to it, and many threads do not add up.
        t.wrote(3, version(3, 8));
        assert!(!t.changed(version(3, 8), 2));
        t.attributes(old, 1);
        for pid in 10..100 {
            t.attributes(old, pid);
        }
        let state = t.0.lock().unwrap();
        assert_eq!(state.news.as_ref().unwrap().threads.len(), MAX_TOLD_THREADS);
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
}
