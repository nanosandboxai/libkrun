use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::budget::{self, Budget, Charge};
use super::clock;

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
/// finds, and so does a change that finds its file. Other requests can be followed by
/// more of the same call, so they leave the note alone, and it runs out.
///
/// The note of a thread that was killed stays until then. If another gets its number and
/// has just looked the inode up, one check of its open is left out.
/// Notes also outlive an unmount: no inode gets the number of another, and after a new
/// mount they run out.
#[derive(Debug, Default)]
pub(super) struct SentBack(Mutex<HashMap<u32, Note>>);

#[derive(Debug)]
struct Note {
    at: Instant,
    /// What the request was for, unless that was a name.
    inode: Option<u64>,
    /// The inode, or the folder of the name, and the folders above it.
    path: Vec<u64>,
    /// The retry was a change, and it was served though nothing had improved. The next
    /// change is another call: `chmod a b` can be two names of one file.
    served: bool,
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
    /// A change of an inode, as chmod or truncate. `more`: the same call can have more
    /// requests after it.
    Change {
        more: bool,
    },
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
    /// The call of the guest thread `pid` was a success.
    pub(super) fn done(&self, pid: u32) {
        self.0.lock().unwrap().remove(&pid);
    }

    #[cfg(test)]
    pub(super) fn forget_all(&self) {
        self.0.lock().unwrap().clear();
    }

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
        self.answer_at(request, stale, path, clock::now())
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
        let change = matches!(request.kind, Kind::Change { .. });
        let last = match request.kind {
            Kind::Open => true,
            Kind::Change { more } => !stale && !more,
            Kind::Lookup | Kind::Other => false,
        };
        let retry = notes.get(&pid).is_some_and(|n| {
            let again = request.looked_up.is_some_and(|at| at >= n.at);
            let same = match request.kind {
                Kind::Open => n.inode == Some(request.inode),
                Kind::Change { .. } => n.inode == Some(request.inode) && !n.served,
                Kind::Lookup | Kind::Other => n.path.contains(&request.inode),
            };
            recent(n) && (again && !(n.served && change) || same)
        });
        if last {
            notes.remove(&pid);
        }
        if retry {
            // What it finds now, such as no file at all, still belongs to this call.
            let mark = change && request.kind != (Kind::Change { more: true });
            if let Some(note) = notes.get_mut(&pid).filter(|_| mark) {
                note.served = true;
            }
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
            served: false,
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
    _room: Charge,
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
    /// When `version` was last in a reply.
    told: Option<Instant>,
    /// Set while the guest may not have the size of `version`.
    news: Option<News>,
}

/// The size in the last reply was another than the guest had. It only counts once the
/// guest has taken it in: until then, all its threads go by the old one.
///
/// The guest's kernel drops a reply if it has taken in another one for the same inode since
/// it sent the request. So one that comes back does not have the new size for sure: a
/// reply with the old one, sent to another thread before, may have been last. Once all of
/// those are taken in, every further reply has the new size, and so has the guest after
/// the first of them, whether that one was taken or dropped for another.
#[derive(Debug)]
struct News {
    /// When all replies with an old size are taken in.
    settled: Instant,
    /// Threads that were told the new size. They need not look it up again.
    told: Vec<u32>,
    /// Those that were told after `settled`, or as many as it takes for one to come back
    /// soon. The next request of any shows that the guest has it.
    proof: Vec<u32>,
}

/// How long it can take the guest to take in a reply, and to deliver a request.
const TAKEN_IN_WITHIN: Duration = Duration::from_secs(1);

/// The guest asks again by itself when the attributes have timed out, counted from the
/// last reply with an old size.
const ASKS_AGAIN_AFTER: Duration = Duration::from_secs(5);

const MAX_TOLD: usize = 256;
const MAX_PROOF: usize = 8;

/// What changes when a file's content does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Version {
    pub(super) size: i64,
    pub(super) mtime: i64,
    pub(super) mtime_nsec: i64,
}

impl Told {
    /// The guest gets these attributes in a reply to its thread `pid`. `cached` says that
    /// its kernel keeps the content of a file over an open, unless the times change.
    pub(super) fn attributes(&self, version: Version, pid: u32, cached: bool) {
        self.attributes_at(version, pid, cached, clock::now());
    }

    fn attributes_at(&self, version: Version, pid: u32, cached: bool, now: Instant) {
        let mut state = self.0.lock().unwrap();
        // The first ones replace nothing, and another time alone does no harm.
        let old = state.version.replace(version);
        if old.is_some_and(|old| old.size != version.size || cached && old != version) {
            let last = state.told.map_or(now, |at| at + TAKEN_IN_WITHIN);
            state.news = Some(News {
                settled: last.max(now),
                told: Vec::new(),
                proof: Vec::new(),
            });
        }
        state.told = Some(now);
        // Thread 0 stands for many.
        if let Some(news) = state.news.as_mut().filter(|_| pid != 0) {
            if news.told.len() < MAX_TOLD && !news.told.contains(&pid) {
                news.told.push(pid);
            }
            if now >= news.settled && news.proof.len() < MAX_PROOF {
                news.proof.push(pid);
            }
        }
    }

    /// The thread `pid` sends another request, so it has taken in the replies before.
    pub(super) fn back(&self, pid: u32) {
        self.0.lock().unwrap().back(pid, clock::now());
    }

    /// As if the last replies were a second ago.
    #[cfg(test)]
    pub(super) fn wait(&self) {
        let mut state = self.0.lock().unwrap();
        state.told = state.told.map(|at| at - TAKEN_IN_WITHIN);
        if let Some(news) = &mut state.news {
            news.settled -= TAKEN_IN_WITHIN;
        }
    }

    /// As if the names were looked up that much earlier.
    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn age_names(&self, by: Duration) {
        for name in &mut self.0.lock().unwrap().names {
            name.at -= by;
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

    /// The guest set the size, and has it with the reply.
    pub(super) fn truncated(&self, size: i64) {
        if let Some(told) = &mut self.0.lock().unwrap().version {
            told.size = size;
        }
    }

    /// The guest emptied the file by opening it, and its kernel knows without a reply.
    pub(super) fn emptied(&self, now: Version) {
        let mut state = self.0.lock().unwrap();
        state.version = Some(Version { size: 0, ..now });
        state.news = None;
    }

    /// The guest looked `name` up in `parent`, and it led here. Returns the names that are
    /// dropped for it.
    fn found_by(&self, parent: u64, name: &CStr, room: Charge) -> Vec<(u64, CString)> {
        let mut state = self.0.lock().unwrap();
        // The others only while they matter to `names()`; one that is alone stays, so that
        // `Names` knows it for as long as the guest may have it.
        let mut dropped = Vec::new();
        state.names.retain(|n| {
            let same = n.parent == parent && n.name.as_c_str() == name;
            let old = clock::now().saturating_duration_since(n.at) > KEEP_OTHER_NAMES;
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
            at: clock::now(),
            _room: room,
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
        self.0.lock().unwrap().looked_up = Some(clock::now());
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
        let names = state
            .names
            .iter()
            .filter(|n| clock::now().saturating_duration_since(n.at) <= timeout);
        names.map(|n| (n.parent, n.name.clone())).collect()
    }

    /// What the guest's thread `pid` may go by when it opens the file, which is as `now`.
    pub(super) fn size(&self, now: Version, pid: u32) -> Size {
        self.size_at(now, pid, clock::now())
    }

    fn size_at(&self, now: Version, pid: u32, at: Instant) -> Size {
        let mut state = self.0.lock().unwrap();
        state.back(pid, at);
        if state.version.is_some_and(|told| told != now) {
            return Size::Old;
        }
        match &state.news {
            None => Size::Known,
            // A lookup now would settle it, unless there has been one.
            Some(news) if at >= news.settled && news.proof.is_empty() => Size::Old,
            Some(news) if news.told.contains(&pid) => Size::Unsure,
            Some(_) => Size::Old,
        }
    }
}

/// What the guest knows of a file's size. If it goes by an old one, a file that grew is
/// read up to its old end, and a program that edits it writes the rest away.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Size {
    Known,
    /// The thread was told, but the guest may have dropped that, and asking again proves no
    /// more yet. Direct I/O does not go by the size.
    Unsure,
    /// The host changed the file since, or another thread was told. Looking the name up
    /// brings the new attributes.
    Old,
}

impl State {
    fn back(&mut self, pid: u32, now: Instant) {
        self.news
            .take_if(|news| news.proof.contains(&pid) || now >= news.settled + ASKS_AGAIN_AFTER);
    }
}

/// Where each name led the guest, for all inodes: the counterpart of the names in `Told`.
#[derive(Debug)]
pub(super) struct Names {
    all: Mutex<HashMap<(u64, CString), u64>>,
    budget: &'static Budget,
}

impl Names {
    pub(super) fn new(budget: &'static Budget) -> Self {
        Names {
            all: Mutex::default(),
            budget,
        }
    }

    /// Room for `name` in `parent`, which leads to `inode` if the guest knows that already.
    pub(super) fn room(&self, parent: u64, name: &CStr, inode: Option<u64>) -> io::Result<Charge> {
        let bytes = budget::name(name.to_bytes().len());
        match inode.is_some() && self.get(parent, name) == inode {
            true => Ok(self.budget.count(bytes)),
            false => self.budget.take(bytes),
        }
    }

    pub(super) fn clear(&self) {
        self.all.lock().unwrap().clear();
    }

    /// The guest looked `name` up in `parent`, and it led to `inode`.
    pub(super) fn found(&self, parent: u64, name: &CStr, inode: u64, told: &Told, room: Charge) {
        let mut names = self.all.lock().unwrap();
        for dropped in told.found_by(parent, name, room) {
            remove_if(&mut names, dropped, inode);
        }
        names.insert((parent, name.to_owned()), inode);
    }

    /// The name does not lead to `inode` any more, and the guest knows.
    pub(super) fn forget(&self, parent: u64, name: &CStr, inode: u64, told: &Told) {
        let mut names = self.all.lock().unwrap();
        told.forget_name(parent, name);
        remove_if(&mut names, (parent, name.to_owned()), inode);
    }

    /// The inode that the name led to last, if the guest had it.
    pub(super) fn get(&self, parent: u64, name: &CStr) -> Option<u64> {
        let names = self.all.lock().unwrap();
        names.get(&(parent, name.to_owned())).copied()
    }

    /// The guest has forgotten the whole inode.
    pub(super) fn forget_inode(&self, inode: u64, told: &Told) {
        let mut names = self.all.lock().unwrap();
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
        let start = clock::now();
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
        let start = clock::now();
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
    fn a_change_uses_the_note_up_once_it_finds_its_file() {
        let sent = SentBack::default();
        let start = Instant::now();
        let before = Some(start - MS);
        let ask = |inode, at, stale, kind, n| {
            let request = Request {
                kind,
                ..request(1, inode, at)
            };
            answer(&sent, request, stale, start + n * MS)
        };
        use Kind::Other;
        const CHANGE: Kind = Kind::Change { more: false };
        // Two names of inode 3, both replaced: 4 and 5 now. Each call is sent back once.
        assert_eq!(ask(3, before, true, CHANGE, 0), SendBack);
        assert_eq!(ask(4, Some(start + MS), false, CHANGE, 2), ServeRetry);
        assert_eq!(ask(3, before, true, CHANGE, 3), SendBack);
        assert_eq!(ask(5, Some(start + 4 * MS), false, CHANGE, 5), ServeRetry);
        // Without a name to look up it is served, and what it finds then is no new call.
        assert_eq!(ask(3, before, true, CHANGE, 6), SendBack);
        assert_eq!(ask(3, before, true, CHANGE, 7), ServeRetry);
        assert_eq!(ask(3, before, true, Other, 8), ServeRetry);
        // Once: `chmod a b`, of which `a` is still this file and `b` another one by now.
        assert_eq!(ask(3, before, true, CHANGE, 8), SendBack);
        assert_eq!(ask(3, Some(start + 8 * MS), true, CHANGE, 8), ServeRetry);
        assert_eq!(ask(3, Some(start + 8 * MS), true, CHANGE, 8), SendBack);
        // chown of a file with capabilities: they are removed first, in the same call.
        let first = Kind::Change { more: true };
        assert_eq!(ask(3, before, true, first, 8), ServeRetry);
        assert_eq!(ask(3, before, true, CHANGE, 8), ServeRetry);
        assert_eq!(ask(3, before, true, first, 8), SendBack);
        // A note for a file in it does not let a change of the folder through.
        assert_eq!(ask(2, before, true, CHANGE, 9), SendBack);
    }

    #[test]
    fn each_thread_is_sent_back_for_itself_and_for_a_moment() {
        let sent = SentBack::default();
        let now = clock::now();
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
        let told = |v| t.attributes(v, 1, false);
        let changed = |v| t.size(v, 1) == Size::Old;
        assert!(!changed(version(1, 0)));
        told(version(1, 0));
        assert!(!changed(version(1, 0)));
        assert!(changed(version(2, 0)) && changed(version(1, 7)));
        // The guest's own write is no surprise to it.
        t.wrote(3, version(3, 8));
        assert!(!changed(version(3, 8)));
        t.wrote(2, version(3, 9));
        assert!(!changed(version(3, 9)));
        // What the host does after that is, though, and what it did before.
        assert!(changed(version(5, 10)));
        t.wrote(4, version(6, 11));
        assert!(changed(version(6, 11)));
        told(version(6, 11));
        t.wrote(6, version(4, 12));
        assert!(changed(version(4, 12)));
        t.emptied(version(0, 13));
        assert!(!changed(version(0, 13)) && changed(version(1, 14)));
        t.emptied(version(2, 15));
        assert!(changed(version(2, 15)));
    }

    #[test]
    fn a_new_size_counts_once_the_guest_has_it() {
        use Size::{Known, Old, Unsure};
        let t = Told::default();
        let start = clock::now();
        let at = |ms| start + Duration::from_millis(ms);
        let (old, new) = (version(1, 0), version(2, 0));
        let told = |v, pid, ms| t.attributes_at(v, pid, false, at(ms));
        // The first attributes replace nothing.
        told(old, 1, 0);
        assert_eq!(t.size_at(old, 2, at(0)), Known);
        // Nobody was told the old size lately: the first that comes back proves it.
        told(new, 1, 2000);
        assert_eq!(t.size_at(new, 2, at(2001)), Old);
        assert_eq!(t.size_at(new, 1, at(2002)), Known);
        assert_eq!(t.size_at(new, 2, at(2003)), Known);

        // 2 was told the old size just before 1 the new one. The guest may take in the
        // reply to 2 first and drop the one to 1, which then is back with the old size.
        told(new, 2, 2100);
        told(old, 1, 2101);
        assert_eq!(t.size_at(old, 1, at(2102)), Unsure);
        assert_eq!(t.size_at(old, 3, at(2103)), Old);
        told(old, 3, 2104);
        assert_eq!(t.size_at(old, 3, at(2105)), Unsure);
        // A reply from after the last old one is taken in counts, not the thread's return.
        assert_eq!(t.size_at(old, 1, at(3099)), Unsure);
        assert_eq!(t.size_at(old, 1, at(3200)), Old);
        told(old, 1, 3201);
        assert_eq!(t.size_at(old, 4, at(3202)), Old);
        assert_eq!(t.size_at(old, 1, at(3203)), Known);
        assert_eq!(t.size_at(old, 4, at(3204)), Known);

        // Changed twice: counted from the last other size. Thread 0 stands for many.
        told(new, 0, 9000);
        told(old, 0, 9500);
        assert_eq!(t.size_at(old, 0, at(9999)), Old);
        assert_eq!(t.size_at(old, 0, at(10000 + 4999)), Old);
        // Nobody came back; the guest asks by itself now.
        assert_eq!(t.size_at(old, 0, at(10000 + 5000)), Known);
    }

    #[cfg(unix)]
    fn pause(child: &std::process::Child, stop: bool) {
        let signal = if stop { libc::SIGSTOP } else { libc::SIGCONT };
        // Safe because it only signals our own child.
        assert_eq!(unsafe { libc::kill(child.id() as i32, signal) }, 0);
    }

    #[cfg(windows)]
    fn pause(child: &std::process::Child, stop: bool) {
        use std::os::windows::io::{AsRawHandle, RawHandle};
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtSuspendProcess(process: RawHandle) -> i32;
            fn NtResumeProcess(process: RawHandle) -> i32;
        }
        // Safe because it is the handle of our own child.
        let status = unsafe {
            match stop {
                true => NtSuspendProcess(child.as_raw_handle()),
                false => NtResumeProcess(child.as_raw_handle()),
            }
        };
        assert_eq!(status, 0);
    }

    /// The VM is paused right after a new size was told: that is no time in which the guest
    /// can have taken it in. In a process of its own, which is stopped for two seconds.
    #[test]
    fn a_pause_is_no_time_for_the_guest() {
        use std::io::{BufRead, BufReader, Write};
        use std::process::{Command, Stdio};
        const CHILD: &str = "KRUN_TEST_PAUSED_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let t = Told::default();
            t.attributes(version(1, 0), 2, false);
            t.attributes(version(2, 0), 1, false);
            println!("\ntold");
            std::io::stdin().read_line(&mut String::new()).unwrap();
            println!("\nsize {:?}", t.size(version(2, 0), 1));
            return;
        }
        let name = std::thread::current().name().unwrap().to_owned();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        assert!(lines.any(|l| l.unwrap() == "told"));
        pause(&child, true);
        std::thread::sleep(Duration::from_secs(2));
        pause(&child, false);
        child.stdin.take().unwrap().write_all(b"\n").unwrap();
        // To the end, or the child has nowhere to write.
        let rest: Vec<_> = lines.map(Result::unwrap).collect();
        let size = rest.iter().find(|l| l.starts_with("size"));
        assert_eq!(size.map(String::as_str), Some("size Unsure"));
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn what_opens_the_wait_and_what_does_not() {
        let t = Told::default();
        let news = || t.0.lock().unwrap().news.is_some();
        t.attributes(version(1, 0), 1, false);
        // Another time, unless the guest keeps the content by it; its own write; O_TRUNC.
        t.attributes(version(1, 1), 1, false);
        t.wrote(5, version(5, 2));
        t.attributes(version(5, 2), 1, false);
        assert!(!news());
        t.attributes(version(5, 3), 1, true);
        assert!(news());
        t.emptied(version(0, 4));
        t.truncated(6);
        t.attributes(version(6, 5), 1, false);
        assert!(!news());
        t.attributes(version(7, 5), 1, false);
        assert!(news());
        // Many threads do not add up.
        t.0.lock().unwrap().news.as_mut().unwrap().settled = clock::now();
        for pid in 1..1000 {
            t.attributes(version(7, 5), pid, false);
        }
        let state = t.0.lock().unwrap();
        let n = state.news.as_ref().unwrap();
        assert_eq!((n.told.len(), n.proof.len()), (MAX_TOLD, MAX_PROOF));
    }

    #[test]
    fn names_are_kept_while_the_guest_may_use_them() {
        let (all, s) = (Names::new(&budget::VM), Told::default());
        let (f, g) = (c"f", c"g");
        for (parent, name) in [(1, f), (1, g), (1, f), (2, f)] {
            all.found(parent, name, 9, &s, budget::VM.count(1));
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
            all.found(i, f, 9, &s, budget::VM.count(1));
        }
        assert_eq!(s.names(minute).len(), MAX_NAMES);
        assert_eq!(all.all.lock().unwrap().len(), MAX_NAMES);
        assert_eq!((all.get(1, g), all.get(109, f)), (None, Some(9)));
        // A name that leads to another file now stays that one's.
        let other = Told::default();
        all.found(109, f, 10, &other, budget::VM.count(1));
        all.forget_inode(9, &s);
        assert_eq!(all.all.lock().unwrap().len(), 1);
        assert_eq!(all.get(109, f), Some(10));
    }
}
