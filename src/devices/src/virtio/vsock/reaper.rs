use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use super::proxy::{Checked, Proxy};
use crate::virtio::InterruptTransport;
use crossbeam_channel::{Receiver, RecvTimeoutError};
use utils::epoll::{ControlOperation, Epoll, EpollEvent};

pub type ProxyMap = Arc<RwLock<HashMap<u64, Mutex<Box<dyn Proxy>>>>>;
const TIMEOUT: Duration = Duration::new(5, 0);
const CHECK: Duration = Duration::from_secs(1);

/// What is to be done with a proxy later.
pub enum Later {
    /// Remove it.
    Remove(u64),
    /// Ask it ([`Proxy::check`]).
    Check(u64),
}

pub struct ReaperThread {
    receiver: Receiver<Later>,
    proxy_map: ProxyMap,
    released_map: HashMap<u64, Instant>,
    /// Those to ask, and when next.
    pub(super) checks: HashMap<u64, Instant>,
    epoll: Epoll,
    interrupt: InterruptTransport,
}

impl ReaperThread {
    pub fn new(
        receiver: Receiver<Later>,
        proxy_map: ProxyMap,
        epoll: Epoll,
        interrupt: InterruptTransport,
    ) -> Self {
        Self {
            receiver,
            proxy_map,
            released_map: HashMap::new(),
            checks: HashMap::new(),
            epoll,
            interrupt,
        }
    }

    fn check_expiration(&mut self) -> Duration {
        let mut highest_elapsed = Duration::ZERO;
        let mut expired: Vec<u64> = Vec::new();
        let now = Instant::now();

        for (id, exptime) in self.released_map.iter() {
            let elapsed = now.duration_since(*exptime);
            if elapsed >= TIMEOUT {
                expired.push(*id);
            } else if elapsed > highest_elapsed {
                highest_elapsed = elapsed;
            }
        }

        if !expired.is_empty() {
            let mut pmap = self.proxy_map.write().unwrap();
            for id in expired {
                debug!("removing proxy: {id}");
                pmap.remove(&id);
                self.released_map.remove(&id);
            }
            debug!("remainig proxies: {}", pmap.len());
        }

        let mut timeout = Duration::MAX;
        if highest_elapsed > Duration::ZERO {
            timeout = TIMEOUT - highest_elapsed;
            assert!(timeout > Duration::ZERO);
        }
        timeout
    }

    /// Ask those whose time has come, each once however long it was: the VM may have been
    /// suspended. Returns how long the next one has.
    pub(super) fn ask(&mut self) -> Duration {
        let now = Instant::now();
        let due = self.checks.iter().filter(|(_, at)| **at <= now);
        for id in due.map(|(id, _)| *id).collect::<Vec<_>>() {
            let proxies = self.proxy_map.read().unwrap();
            let checked = proxies.get(&id).map_or(Checked::Over, |proxy| {
                let mut proxy = proxy.lock().unwrap();
                let checked = proxy.check();
                if matches!(checked, Checked::End(_)) {
                    // (While it is locked, as everywhere.)
                    let (fd, none) = (proxy.as_raw_fd(), EpollEvent::default());
                    let _ = self.epoll.ctl(ControlOperation::Delete, fd, &none);
                }
                checked
            });
            drop(proxies);
            match checked {
                Checked::Again => drop(self.checks.insert(id, now + CHECK)),
                Checked::Over => drop(self.checks.remove(&id)),
                Checked::End(update) => {
                    self.checks.remove(&id);
                    self.released_map.insert(id, now);
                    if update.signal_queue {
                        self.interrupt.signal_used_queue();
                    }
                }
            }
        }
        let next = self.checks.values().min();
        next.map_or(Duration::MAX, |at| at.saturating_duration_since(now))
    }

    fn work(&mut self) {
        loop {
            let timeout = self.ask().min(self.check_expiration());
            match self.receiver.recv_timeout(timeout) {
                Ok(Later::Remove(id)) => drop(self.released_map.insert(id, Instant::now())),
                Ok(Later::Check(id)) => {
                    self.checks.entry(id).or_insert(Instant::now() + CHECK);
                }
                Err(RecvTimeoutError::Timeout) => {}
                // Nobody is left to send.
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    pub fn run(mut self) {
        thread::Builder::new()
            .name("vsock reaper".into())
            .spawn(move || self.work())
            .unwrap();
    }
}
