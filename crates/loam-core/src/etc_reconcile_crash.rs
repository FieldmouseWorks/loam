//! Scoped deterministic crash-point injector for `/etc` symlink reconciliation
//! (`M2-E7e`, `S5`). Strictly dormant unless armed inside a test scope via
//! [`with_etc_crash_after`]; zero production overhead when inactive.

use std::cell::RefCell;
use std::fmt;

use anyhow::Result;

/// Typed marker error emitted when a test-scoped `/etc` crash point fires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtcInjectedCrashError {
    pub step: usize,
    pub site: &'static str,
}

impl fmt::Display for EtcInjectedCrashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "injected /etc crash at step {} ({})",
            self.step, self.site
        )
    }
}

impl std::error::Error for EtcInjectedCrashError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtcCrashStats {
    pub steps_reached: usize,
    pub crashed_at: Option<(usize, &'static str)>,
    pub sites_seen: Vec<&'static str>,
}

struct ArmState {
    target_step: Option<usize>,
    steps_reached: usize,
    crashed_at: Option<(usize, &'static str)>,
    sites_seen: Vec<&'static str>,
}

thread_local! {
    static ETC_CRASH_ARM: RefCell<Option<ArmState>> = const { RefCell::new(None) };
}

/// Invoked at every filesystem mutation and journal persistence boundary inside
/// `etc_reconcile` / `etc_reconcile_fs`. No-op unless a test armed the
/// thread-local injector.
pub(crate) fn etc_crash_point(site: &'static str) -> Result<()> {
    ETC_CRASH_ARM.with(|slot| {
        let mut borrow = slot.borrow_mut();
        let Some(state) = borrow.as_mut() else {
            return Ok(());
        };
        state.steps_reached += 1;
        state.sites_seen.push(site);
        if state.target_step == Some(state.steps_reached) {
            state.crashed_at = Some((state.steps_reached, site));
            return Err(anyhow::Error::new(EtcInjectedCrashError {
                step: state.steps_reached,
                site,
            }));
        }
        Ok(())
    })
}

/// Runs `f` while counting every `/etc` reconciler mutation and journal
/// persistence boundary, injecting [`EtcInjectedCrashError`] if `crash_at_step`
/// is `Some(k)` and reached. Restores any previous thread-local arm via RAII
/// `Drop` even on panic.
pub fn with_etc_crash_after<T>(
    crash_at_step: Option<usize>,
    f: impl FnOnce() -> Result<T>,
) -> (Result<T>, EtcCrashStats) {
    struct Guard(Option<ArmState>);
    impl Drop for Guard {
        fn drop(&mut self) {
            ETC_CRASH_ARM.with(|slot| {
                *slot.borrow_mut() = self.0.take();
            });
        }
    }

    let prev = ETC_CRASH_ARM.with(|slot| {
        slot.borrow_mut().replace(ArmState {
            target_step: crash_at_step,
            steps_reached: 0,
            crashed_at: None,
            sites_seen: Vec::new(),
        })
    });
    let mut guard = Guard(prev);
    let res = f();
    let stats = ETC_CRASH_ARM.with(|slot| {
        let st = slot.borrow_mut().take();
        *slot.borrow_mut() = guard.0.take();
        match st {
            Some(s) => EtcCrashStats {
                steps_reached: s.steps_reached,
                crashed_at: s.crashed_at,
                sites_seen: s.sites_seen,
            },
            None => EtcCrashStats {
                steps_reached: 0,
                crashed_at: None,
                sites_seen: Vec::new(),
            },
        }
    });
    (res, stats)
}
