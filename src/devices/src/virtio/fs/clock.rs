//! Time that only counts while this process runs.
//!
//! What the guest has done "by now" is known from how long ago it was told. When the VM is
//! paused, or the computer sleeps, the guest does nothing, and other clocks go on. So a
//! thread counts short steps, and one that took much longer is a gap that does not count.
//! It needs no signal and no hook at resume, and it only runs while somebody asks.

use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

const STEP: Duration = Duration::from_millis(100);
/// Anything longer between two steps is a gap. Under load the clock may go slow or stand
/// still, which only makes others wait longer. It never goes fast.
const GAP: Duration = Duration::from_millis(250);
/// Longer than the times by which `stale` trusts the guest.
const IDLE: Duration = Duration::from_secs(10);

#[derive(Debug)]
struct Clock {
    /// What `now()` says.
    now: Instant,
    /// When that was, by the clock of the system.
    step: Instant,
    /// When `now()` was asked last.
    asked: Instant,
    ticking: bool,
}

impl Clock {
    fn new(at: Instant) -> Self {
        Clock {
            now: at,
            step: at,
            asked: at,
            ticking: false,
        }
    }

    fn advance(&mut self, at: Instant) {
        let step = at.saturating_duration_since(self.step);
        if step <= GAP {
            self.now += step;
        }
        self.step = at;
    }

    /// One step of the thread. Whether to go on.
    fn tick(&mut self, at: Instant) -> bool {
        self.advance(at);
        self.ticking = self.now.saturating_duration_since(self.asked) < IDLE;
        self.ticking
    }
}

fn clock() -> &'static Mutex<Clock> {
    static CLOCK: OnceLock<Mutex<Clock>> = OnceLock::new();
    CLOCK.get_or_init(|| Mutex::new(Clock::new(Instant::now())))
}

/// To compare with other results of this function only.
pub(super) fn now() -> Instant {
    let mut c = clock().lock().unwrap();
    c.advance(Instant::now());
    c.asked = c.now;
    if !c.ticking {
        let ticks = || loop {
            thread::sleep(STEP);
            if !clock().lock().unwrap().tick(Instant::now()) {
                break;
            }
        };
        // Without the thread, only requests move the clock.
        let thread = thread::Builder::new().name("fs clock".into());
        c.ticking = thread.spawn(ticks).is_ok();
    }
    c.now
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_gap_does_not_count() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let mut c = Clock::new(start);
        for ms in [100, 200, 300] {
            assert!(c.tick(at(ms)));
        }
        assert_eq!(c.now, at(300));
        // Paused for a minute, for a moment, and again.
        for ms in [60_300, 61_200, 63_000] {
            assert!(c.tick(at(ms)));
        }
        assert_eq!(c.now, at(300));
        assert!(c.tick(at(63_100)));
        assert_eq!(c.now, at(400));
        // It stops when nobody asks.
        let steps = (1..).take_while(|n| c.tick(at(63_100 + n * 100))).count();
        assert_eq!((steps, c.ticking), (95, false));
    }

    #[test]
    fn it_goes_with_the_time() {
        let (real, start) = (Instant::now(), now());
        thread::sleep(Duration::from_millis(1100));
        let (passed, real) = (now() - start, real.elapsed());
        assert!(passed <= real, "{passed:?} {real:?}");
        assert!(passed > Duration::from_millis(300), "{passed:?}");
    }
}
