// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2026 TPT Solutions

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tpt_shatter_common::{FragmentId, ShatterError, VaultId};
use zeroize::Zeroizing;

use crate::backend::VaultBackend;

/// Returns the current Unix time in seconds.
pub type Clock = Box<dyn Fn() -> u64 + Send + Sync>;

/// A [`Clock`] backed by the system time. A pre-epoch clock reads as 0.
#[must_use]
pub fn system_clock() -> Clock {
    Box::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs())
    })
}

/// Tuning for the per-vault circuit breaker and retry loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerConfig {
    /// Consecutive failed operations before the breaker opens.
    pub failure_threshold: u32,
    /// Seconds the breaker stays open before allowing a trial call.
    pub cooldown_secs: u64,
    /// Total attempts per operation (1 means no retry).
    pub attempts: u32,
    /// Wait before the first retry. Each later retry waits twice as long as the one before.
    /// No slot is held during the wait. `Duration::ZERO` retries at once.
    pub retry_backoff: Duration,
    /// Calls allowed in flight at once. A call that would exceed this fails at once with
    /// `VaultUnavailable`. A stalled vault cannot pile up threads past this bound, because a
    /// stalled call never returns and so never trips the breaker.
    pub max_in_flight: u32,
    /// Longest a single backend call may run. At the timeout the caller gets
    /// `VaultUnavailable` and the breaker records a failure, so a stalled vault opens the
    /// breaker. The backend call cannot be interrupted, so its in-flight slot is held until it
    /// returns, and `max_in_flight` still bounds the threads a stalled vault can hold. `None`
    /// waits for the backend indefinitely.
    pub call_timeout: Option<Duration>,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            cooldown_secs: 30,
            attempts: 2,
            retry_backoff: Duration::from_millis(20),
            max_in_flight: 64,
            call_timeout: Some(Duration::from_secs(2)),
        }
    }
}

/// Circuit-breaker state as reported to operators.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    /// Calls flow normally.
    Closed,
    /// Calls are rejected without touching the vault.
    Open,
    /// The cooldown has passed. The next call is a trial.
    HalfOpen,
}

/// Connection status for one vault, for observability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultStatus {
    /// The vault being reported.
    pub vault: VaultId,
    /// Current breaker state.
    pub state: BreakerState,
    /// Consecutive failed operations since the last success.
    pub consecutive_failures: u32,
    /// Calls running now, including stalled ones the breaker has not seen fail.
    pub in_flight: u32,
}

#[derive(Debug, Clone, Copy)]
enum Phase {
    Closed,
    Open { until: u64 },
    HalfOpen,
}

#[derive(Debug)]
struct Breaker {
    phase: Phase,
    failures: u32,
}

impl Breaker {
    fn allow(&mut self, now: u64) -> bool {
        match self.phase {
            Phase::Closed | Phase::HalfOpen => true,
            Phase::Open { until } if now >= until => {
                self.phase = Phase::HalfOpen;
                true
            }
            Phase::Open { .. } => false,
        }
    }

    fn record_success(&mut self) {
        self.phase = Phase::Closed;
        self.failures = 0;
    }

    fn record_failure(&mut self, now: u64, config: BreakerConfig) {
        self.failures = self.failures.saturating_add(1);
        // A failed trial call reopens immediately. Otherwise the threshold applies.
        if matches!(self.phase, Phase::HalfOpen) || self.failures >= config.failure_threshold {
            self.phase = Phase::Open {
                until: now.saturating_add(config.cooldown_secs),
            };
        }
    }

    fn state(&self) -> BreakerState {
        match self.phase {
            Phase::Closed => BreakerState::Closed,
            Phase::Open { .. } => BreakerState::Open,
            Phase::HalfOpen => BreakerState::HalfOpen,
        }
    }
}

/// A vault backend wrapped with a circuit breaker and bounded retries.
///
/// Only [`ShatterError::VaultUnavailable`] counts as a failure. Logic errors such as
/// `InvalidParameter` pass through and do not trip the breaker.
pub struct Guarded {
    backend: Arc<dyn VaultBackend>,
    config: BreakerConfig,
    clock: Clock,
    breaker: Mutex<Breaker>,
    in_flight: Arc<AtomicU32>,
}

/// One backend operation, shareable with the thread that runs it when a timeout is set.
type Op<T> = Arc<dyn Fn(&dyn VaultBackend) -> Result<T, ShatterError> + Send + Sync>;

/// Holds one in-flight slot. Dropping it frees the slot, even if the backend panics. When a
/// call times out, the slot moves into the thread still running the backend, so the slot
/// is freed only when that call really returns.
struct InFlightSlot(Arc<AtomicU32>);

impl Drop for InFlightSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Guarded {
    /// Wraps `backend` with the given breaker settings and clock.
    #[must_use]
    pub fn new(backend: Box<dyn VaultBackend>, config: BreakerConfig, clock: Clock) -> Self {
        Self {
            backend: Arc::from(backend),
            config,
            clock,
            breaker: Mutex::new(Breaker {
                phase: Phase::Closed,
                failures: 0,
            }),
            in_flight: Arc::new(AtomicU32::new(0)),
        }
    }

    /// The vault this guard serves.
    #[must_use]
    pub fn vault(&self) -> VaultId {
        self.backend.vault()
    }

    /// Current status for observability.
    pub fn status(&self) -> Result<VaultStatus, ShatterError> {
        let breaker = self.lock()?;
        Ok(VaultStatus {
            vault: self.vault(),
            state: breaker.state(),
            consecutive_failures: breaker.failures,
            in_flight: self.in_flight.load(Ordering::SeqCst),
        })
    }

    /// Stores a fragment through the breaker.
    pub fn put(&self, id: &FragmentId, bytes: &[u8]) -> Result<(), ShatterError> {
        // The bytes are copied so the call can run on another thread. The copy is wiped on drop.
        let id = id.clone();
        let bytes = Zeroizing::new(bytes.to_vec());
        self.call(move |b| b.put(&id, &bytes))
    }

    /// Reads a fragment through the breaker.
    pub fn get(&self, id: &FragmentId) -> Result<Option<Zeroizing<Vec<u8>>>, ShatterError> {
        let id = id.clone();
        self.call(move |b| b.get(&id))
    }

    /// Deletes a fragment through the breaker.
    pub fn delete(&self, id: &FragmentId) -> Result<bool, ShatterError> {
        let id = id.clone();
        self.call(move |b| b.delete(&id))
    }

    fn unavailable(&self) -> ShatterError {
        ShatterError::VaultUnavailable {
            vault: self.vault(),
        }
    }

    /// Takes an in-flight slot, or `None` when the cap is full. The slot is returned when the
    /// `None` or the `InFlightSlot` is dropped.
    fn reserve(&self) -> Option<InFlightSlot> {
        let prior = self.in_flight.fetch_add(1, Ordering::SeqCst);
        let slot = InFlightSlot(Arc::clone(&self.in_flight));
        (prior < self.config.max_in_flight).then_some(slot)
    }

    fn call<T: Send + 'static>(
        &self,
        op: impl Fn(&dyn VaultBackend) -> Result<T, ShatterError> + Send + Sync + 'static,
    ) -> Result<T, ShatterError> {
        let op: Op<T> = Arc::new(op);
        // A full cap sheds load. It is not a vault failure, so the breaker does not see it.
        let mut first = Some(self.reserve().ok_or_else(|| self.unavailable())?);
        let now = (self.clock)();
        if !self.lock()?.allow(now) {
            return Err(self.unavailable());
        }
        let mut last_error = ShatterError::Internal;
        for attempt in 0..self.config.attempts.max(1) {
            if attempt > 0 {
                // Exponential backoff: the first retry waits `retry_backoff`, then double.
                let factor = 1u32 << (attempt - 1).min(16);
                thread::sleep(self.config.retry_backoff.saturating_mul(factor));
            }
            let slot = match first.take() {
                Some(slot) => slot,
                None => match self.reserve() {
                    Some(slot) => slot,
                    None => break,
                },
            };
            match self.run(&op, slot) {
                Ok(value) => {
                    self.lock()?.record_success();
                    return Ok(value);
                }
                Err(e @ ShatterError::VaultUnavailable { .. }) => last_error = e,
                Err(other) => return Err(other),
            }
        }
        self.lock()?.record_failure(now, self.config);
        Err(last_error)
    }

    /// Runs one attempt. Without a timeout it runs inline. With one, it runs on a thread,
    /// which owns the slot until the backend returns.
    fn run<T: Send + 'static>(&self, op: &Op<T>, slot: InFlightSlot) -> Result<T, ShatterError> {
        let Some(timeout) = self.config.call_timeout else {
            let result = op(self.backend.as_ref());
            drop(slot);
            return result;
        };
        let (tx, rx) = mpsc::channel();
        let backend = Arc::clone(&self.backend);
        let op = Arc::clone(op);
        let spawned = thread::Builder::new().spawn(move || {
            let _slot = slot;
            // A send fails once the caller has timed out. The late result is dropped here.
            let _ = tx.send(op(backend.as_ref()));
        });
        if spawned.is_err() {
            return Err(self.unavailable());
        }
        match rx.recv_timeout(timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => Err(self.unavailable()),
            // The thread ended without sending, which means the backend panicked.
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(ShatterError::Internal),
        }
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Breaker>, ShatterError> {
        self.breaker.lock().map_err(|_| ShatterError::Internal)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::MemoryVault;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Shares a `MemoryVault` so a test can flip its availability after wrapping it.
    struct Shared(Arc<MemoryVault>);

    impl VaultBackend for Shared {
        fn vault(&self) -> VaultId {
            self.0.vault()
        }
        fn put(&self, id: &FragmentId, bytes: &[u8]) -> Result<(), ShatterError> {
            self.0.put(id, bytes)
        }
        fn get(&self, id: &FragmentId) -> Result<Option<Zeroizing<Vec<u8>>>, ShatterError> {
            self.0.get(id)
        }
        fn delete(&self, id: &FragmentId) -> Result<bool, ShatterError> {
            self.0.delete(id)
        }
    }

    fn setup(config: BreakerConfig) -> (Guarded, Arc<MemoryVault>, Arc<AtomicU64>) {
        let vault = Arc::new(MemoryVault::new(VaultId::A));
        let now = Arc::new(AtomicU64::new(1_000));
        let clock_now = Arc::clone(&now);
        let clock: Clock = Box::new(move || clock_now.load(Ordering::SeqCst));
        let guarded = Guarded::new(Box::new(Shared(Arc::clone(&vault))), config, clock);
        (guarded, vault, now)
    }

    fn id() -> FragmentId {
        FragmentId::from_bytes([5; 32])
    }

    #[test]
    fn healthy_calls_pass_through() {
        let (g, _, _) = setup(BreakerConfig::default());
        g.put(&id(), b"x").expect("put");
        assert_eq!(g.status().expect("status").state, BreakerState::Closed);
    }

    #[test]
    fn retries_once_then_reports_unavailable() {
        let (g, vault, _) = setup(BreakerConfig::default());
        vault.set_available(false);
        assert_eq!(
            g.put(&id(), b"x"),
            Err(ShatterError::VaultUnavailable { vault: VaultId::A })
        );
        assert_eq!(g.status().expect("status").consecutive_failures, 1);
    }

    #[test]
    fn retries_wait_with_exponential_backoff() {
        let config = BreakerConfig {
            attempts: 3,
            retry_backoff: Duration::from_millis(30),
            call_timeout: None,
            ..BreakerConfig::default()
        };
        let (g, vault, _) = setup(config);
        vault.set_available(false);
        let started = std::time::Instant::now();
        assert!(g.put(&id(), b"x").is_err());
        // Waits of 30 ms and 60 ms come before the second and third attempts. Sleeps never
        // return early, so the lower bound holds on any machine.
        assert!(started.elapsed() >= Duration::from_millis(90));
    }

    #[test]
    fn opens_after_threshold_and_rejects_without_calling_vault() {
        let config = BreakerConfig {
            failure_threshold: 2,
            cooldown_secs: 30,
            attempts: 1,
            max_in_flight: 64,
            retry_backoff: Duration::ZERO,
            call_timeout: None,
        };
        let (g, vault, _) = setup(config);
        vault.set_available(false);
        let _ = g.put(&id(), b"x");
        let _ = g.put(&id(), b"x");
        assert_eq!(g.status().expect("status").state, BreakerState::Open);
        // Recovery does not matter while the breaker is open.
        vault.set_available(true);
        assert!(g.put(&id(), b"x").is_err());
        assert_eq!(vault.row_count(), Ok(0));
    }

    #[test]
    fn half_open_trial_closes_on_success() {
        let config = BreakerConfig {
            failure_threshold: 1,
            cooldown_secs: 10,
            attempts: 1,
            max_in_flight: 64,
            retry_backoff: Duration::ZERO,
            call_timeout: None,
        };
        let (g, vault, now) = setup(config);
        vault.set_available(false);
        let _ = g.put(&id(), b"x");
        assert_eq!(g.status().expect("status").state, BreakerState::Open);
        vault.set_available(true);
        now.store(1_010, Ordering::SeqCst);
        g.put(&id(), b"x").expect("trial succeeds");
        assert_eq!(g.status().expect("status").state, BreakerState::Closed);
    }

    #[test]
    fn half_open_failure_reopens() {
        let config = BreakerConfig {
            failure_threshold: 1,
            cooldown_secs: 10,
            attempts: 1,
            max_in_flight: 64,
            retry_backoff: Duration::ZERO,
            call_timeout: None,
        };
        let (g, vault, now) = setup(config);
        vault.set_available(false);
        let _ = g.put(&id(), b"x");
        now.store(1_010, Ordering::SeqCst);
        assert!(g.put(&id(), b"x").is_err());
        assert_eq!(g.status().expect("status").state, BreakerState::Open);
    }

    /// A backend that always reports a logic error, not an outage.
    struct Rejecting;

    impl VaultBackend for Rejecting {
        fn vault(&self) -> VaultId {
            VaultId::B
        }
        fn put(&self, _: &FragmentId, _: &[u8]) -> Result<(), ShatterError> {
            Err(ShatterError::InvalidParameter)
        }
        fn get(&self, _: &FragmentId) -> Result<Option<Zeroizing<Vec<u8>>>, ShatterError> {
            Err(ShatterError::InvalidParameter)
        }
        fn delete(&self, _: &FragmentId) -> Result<bool, ShatterError> {
            Err(ShatterError::InvalidParameter)
        }
    }

    #[test]
    fn logic_errors_pass_through_without_tripping_the_breaker() {
        let config = BreakerConfig {
            failure_threshold: 1,
            cooldown_secs: 10,
            attempts: 3,
            max_in_flight: 64,
            retry_backoff: Duration::ZERO,
            call_timeout: None,
        };
        let g = Guarded::new(Box::new(Rejecting), config, system_clock());
        for _ in 0..3 {
            assert_eq!(g.put(&id(), b"x"), Err(ShatterError::InvalidParameter));
        }
        let status = g.status().expect("status");
        assert_eq!(status.state, BreakerState::Closed);
        assert_eq!(status.consecutive_failures, 0);
    }
}

#[cfg(test)]
mod in_flight_tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    /// A vault whose `get` blocks until the test sends a release.
    struct StallingVault {
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl VaultBackend for StallingVault {
        fn vault(&self) -> VaultId {
            VaultId::A
        }

        fn put(&self, _: &FragmentId, _: &[u8]) -> Result<(), ShatterError> {
            Ok(())
        }

        fn get(&self, _: &FragmentId) -> Result<Option<Zeroizing<Vec<u8>>>, ShatterError> {
            let _ = self
                .release
                .lock()
                .map_err(|_| ShatterError::Internal)?
                .recv();
            Ok(None)
        }

        fn delete(&self, _: &FragmentId) -> Result<bool, ShatterError> {
            Ok(false)
        }
    }

    fn id() -> FragmentId {
        FragmentId::from_bytes([1; 32])
    }

    #[test]
    fn a_stalled_vault_cannot_hold_more_calls_than_the_cap() {
        let (release, stalled) = mpsc::channel();
        let config = BreakerConfig {
            attempts: 1,
            max_in_flight: 2,
            call_timeout: None,
            ..BreakerConfig::default()
        };
        let guard = Arc::new(Guarded::new(
            Box::new(StallingVault {
                release: Mutex::new(stalled),
            }),
            config,
            Box::new(|| 0),
        ));

        let blocked: Vec<_> = (0..2)
            .map(|_| {
                let guard = Arc::clone(&guard);
                thread::spawn(move || guard.get(&id()))
            })
            .collect();
        let deadline = Instant::now() + Duration::from_secs(5);
        while guard.in_flight.load(Ordering::SeqCst) < 2 {
            assert!(Instant::now() < deadline, "the calls never started");
            thread::sleep(Duration::from_millis(5));
        }

        // The third call is refused at once, and it gives its slot back.
        assert_eq!(
            guard.get(&id()).err(),
            Some(ShatterError::VaultUnavailable { vault: VaultId::A })
        );
        assert_eq!(guard.in_flight.load(Ordering::SeqCst), 2);

        release.send(()).expect("release");
        release.send(()).expect("release");
        for handle in blocked {
            assert_eq!(handle.join().expect("join"), Ok(None));
        }
        assert_eq!(guard.in_flight.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_stalled_call_times_out_and_opens_the_breaker() {
        let (release, stalled) = mpsc::channel();
        let config = BreakerConfig {
            attempts: 1,
            failure_threshold: 2,
            call_timeout: Some(Duration::from_millis(50)),
            ..BreakerConfig::default()
        };
        let guard = Guarded::new(
            Box::new(StallingVault {
                release: Mutex::new(stalled),
            }),
            config,
            Box::new(|| 0),
        );

        for _ in 0..2 {
            assert_eq!(
                guard.get(&id()).err(),
                Some(ShatterError::VaultUnavailable { vault: VaultId::A })
            );
        }
        // Two timed-out calls are two failures, so the breaker is open and refuses at once.
        assert_eq!(guard.status().expect("status").state, BreakerState::Open);
        assert_eq!(
            guard.get(&id()).err(),
            Some(ShatterError::VaultUnavailable { vault: VaultId::A })
        );

        // The stalled calls still hold their slots until the backend returns.
        assert_eq!(guard.in_flight.load(Ordering::SeqCst), 2);
        release.send(()).expect("release");
        release.send(()).expect("release");
        let deadline = Instant::now() + Duration::from_secs(5);
        while guard.in_flight.load(Ordering::SeqCst) != 0 {
            assert!(Instant::now() < deadline, "slots were never released");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn a_timed_out_call_keeps_its_slot_and_a_full_cap_is_not_a_failure() {
        let (release, stalled) = mpsc::channel();
        let config = BreakerConfig {
            attempts: 1,
            max_in_flight: 1,
            failure_threshold: 5,
            call_timeout: Some(Duration::from_millis(50)),
            ..BreakerConfig::default()
        };
        let guard = Guarded::new(
            Box::new(StallingVault {
                release: Mutex::new(stalled),
            }),
            config,
            Box::new(|| 0),
        );

        assert_eq!(
            guard.get(&id()).err(),
            Some(ShatterError::VaultUnavailable { vault: VaultId::A })
        );
        assert_eq!(guard.status().expect("status").consecutive_failures, 1);
        assert_eq!(guard.status().expect("status").in_flight, 1);

        // The slot is still held by the stalled thread, so the next call is shed at once and
        // the breaker does not count it.
        assert_eq!(
            guard.get(&id()).err(),
            Some(ShatterError::VaultUnavailable { vault: VaultId::A })
        );
        assert_eq!(guard.status().expect("status").consecutive_failures, 1);

        // One token frees the stalled call. The second is for the healthy call below, because
        // every `get` on this vault blocks until released.
        release.send(()).expect("release");
        release.send(()).expect("release");
        let deadline = Instant::now() + Duration::from_secs(5);
        while guard.in_flight.load(Ordering::SeqCst) != 0 {
            assert!(Instant::now() < deadline, "slot was never released");
            thread::sleep(Duration::from_millis(5));
        }
        // With the slot back, a call goes through again.
        assert_eq!(guard.get(&id()).expect("get"), None);
    }
}
