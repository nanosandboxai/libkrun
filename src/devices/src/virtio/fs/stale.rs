use std::sync::Mutex;

const MAX_SENT_BACK: usize = 64;

/// What the server knows about the guest's copy of one inode, to tell when an open
/// must send the guest back to the name (ESTALE). The guest's kernel repeats the open
/// once, after it has looked the name up again; a second ESTALE would reach the
/// program. So one is all an open gets.
#[derive(Debug, Default)]
pub(super) struct Stale(Mutex<State>);

#[derive(Debug, Default)]
struct State {
    /// The guest processes (threads) whose last open was answered with ESTALE. Not only
    /// one: two may open the file at the same time.
    sent_back: Vec<u32>,
}

impl Stale {
    /// Whether to answer an open by the guest process `pid` with ESTALE. `gone`: no name
    /// on the host leads to the file any more. If the guest comes back to the same
    /// inode, it means that file: it deleted it while it was open, and opens it through
    /// `/proc/self/fd`.
    pub(super) fn send_back(&self, pid: u32, gone: bool) -> bool {
        let mut state = self.0.lock().unwrap();
        if let Some(i) = state.sent_back.iter().position(|p| *p == pid) {
            state.sent_back.swap_remove(i);
            return false;
        }
        // Some never come back, as when the name is gone. They must not add up.
        if !gone || state.sent_back.len() == MAX_SENT_BACK {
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
    fn a_file_that_is_gone_sends_each_process_back_once() {
        let s = Stale::default();
        assert!(!s.send_back(1, false));
        assert!(s.send_back(1, true));
        assert!(s.send_back(2, true));
        assert!(!s.send_back(1, true));
        assert!(!s.send_back(2, true));
        assert!(s.send_back(1, true));
        // Those who never come back are not kept forever.
        for pid in 0..1000 {
            s.send_back(pid, true);
        }
        assert!(s.0.lock().unwrap().sent_back.len() <= MAX_SENT_BACK);
    }
}
