/*
 * Copyright 2026 Julien Bombled
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Daemon-side desired protection: persistence across restarts and timed pauses.

use super::{RouteWardController, COMPONENT_ENGINE};
use crate::config::InterceptionMode;
use crate::error::{
    RouteWardError, RouteWardResult, ERR_KEY_DAEMON_INVALID_PAUSE, ERR_KEY_DAEMON_IPC_ERROR,
    ERR_KEY_DAEMON_PAUSE_NOT_ACTIVE,
};
use crate::system::protection_state::{
    decide_startup_action, is_valid_pause_secs, now_epoch_ms, pause_deadline_ms, ProtectionState,
    StartupAction, MAX_PAUSE_SECS, PAUSE_TIMER_POLL_MS,
};
use crate::telemetry::LogLevel;
use parking_lot::Mutex;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;
use tokio::task::JoinHandle;

/// In-memory side of the persisted protection state.
pub(crate) struct ProtectionRuntime {
    /// State file; `None` for controllers that must not persist (desktop-embedded, CLI, tests).
    path: Option<PathBuf>,
    state: Mutex<ProtectionState>,
    pause_task: Mutex<Option<JoinHandle<()>>>,
    /// Error key of the last failed automatic start, cleared by the next successful start.
    auto_start_error_key: Mutex<Option<String>>,
    /// Serialises whole protection starts (listeners and interceptor). Lock order: before the
    /// engine lifecycle lock.
    start_gate: Mutex<()>,
    /// Pending retries of a failed automatic start.
    retry_task: Mutex<Option<JoinHandle<()>>>,
    /// Bumped by every cancellation: a retry of an older generation does nothing.
    retry_generation: AtomicU64,
    /// Set once the daemon is stopping: no automatic start may follow.
    shutting_down: AtomicBool,
}

impl ProtectionRuntime {
    pub(crate) fn new(path: Option<PathBuf>) -> Self {
        Self {
            path,
            state: Mutex::new(ProtectionState::default()),
            pause_task: Mutex::new(None),
            auto_start_error_key: Mutex::new(None),
            start_gate: Mutex::new(()),
            retry_task: Mutex::new(None),
            retry_generation: AtomicU64::new(0),
            shutting_down: AtomicBool::new(false),
        }
    }
}

/// Outcome of one automatic start.
enum AutoStart {
    Restored,
    /// No longer wanted, or nothing to do.
    Skipped,
    Failed,
}

/// How long a pause ending at `deadline` is meant to last from `now`, capped at the maximum.
fn planned_pause_duration(now_ms: u64, deadline: u64) -> Duration {
    Duration::from_millis(deadline.saturating_sub(now_ms).min(MAX_PAUSE_SECS * 1000))
}

/// True once the wall clock reached the deadline or the planned time elapsed on the monotonic
/// clock, whichever comes first.
fn pause_is_over(now_ms: u64, deadline: u64, elapsed: Duration, planned: Duration) -> bool {
    now_ms >= deadline || elapsed >= planned
}

impl RouteWardController {
    /// Enables persistence of the desired protection state at `path` (daemon only). Must be
    /// called before the controller is cloned.
    pub fn with_protection_state_path(mut self, path: PathBuf) -> Self {
        self.protection = std::sync::Arc::new(ProtectionRuntime::new(Some(path)));
        self
    }

    /// True for the daemon controller, the only one that persists the profile and the protection
    /// state.
    pub(crate) fn persists_protection_state(&self) -> bool {
        self.protection.path.is_some()
    }

    fn save_protection_state(&self, state: &ProtectionState) {
        let Some(path) = self.protection.path.as_ref() else {
            return;
        };
        let harden = Self::detect_elevated_privileges();
        if let Err(err) = state.save_to_path(path, harden) {
            self.telemetry.push_log(
                LogLevel::Error,
                COMPONENT_ENGINE,
                format!("Cannot persist the protection state: {err}"),
            );
        }
    }

    fn cancel_pause_timer(&self) {
        if let Some(handle) = self.protection.pause_task.lock().take() {
            handle.abort();
        }
    }

    fn start_protection_gated(&self) -> RouteWardResult<()> {
        self.start_engine()?;
        let mode = self.profile.read().interception_mode;
        if mode != InterceptionMode::Relay {
            if let Err(err) = self.start_transparent_interceptor() {
                self.stop_engine();
                return Err(err);
            }
        }
        *self.protection.auto_start_error_key.lock() = None;
        Ok(())
    }

    /// Cancels the pending retries of a failed automatic start.
    fn cancel_auto_start_retry(&self) {
        self.protection
            .retry_generation
            .fetch_add(1, Ordering::SeqCst);
        if let Some(handle) = self.protection.retry_task.lock().take() {
            handle.abort();
        }
    }

    /// Cancels the pause timer and the retries, and waits for a start in flight, so that the
    /// daemon can stop the engine knowing that nothing will start it again. The persisted pause
    /// is kept for the next start of the daemon.
    pub fn shutdown_auto_start(&self) {
        self.protection.shutting_down.store(true, Ordering::SeqCst);
        self.cancel_pause_timer();
        self.cancel_auto_start_retry();
        drop(self.protection.start_gate.lock());
    }

    /// Starts protection on the user's request and records that choice. A stop or a pause that
    /// arrives while the start is in flight wins: the engine is stopped again, nothing is
    /// recorded and the call still succeeds, the diagnostics showing the real state.
    pub fn start_protection_for_user(&self) -> RouteWardResult<()> {
        let _gate = self.protection.start_gate.lock();
        // Queued behind the final stop of the daemon: nothing may start any more.
        if self.protection.shutting_down.load(Ordering::SeqCst) {
            return Err(RouteWardError::DaemonError {
                key: ERR_KEY_DAEMON_IPC_ERROR,
                detail: "The daemon is shutting down".to_string(),
            });
        }
        self.cancel_auto_start_retry();
        // Every stop and pause bumps it before writing its own choice.
        let generation = self.protection.retry_generation.load(Ordering::SeqCst);
        let result = self.start_protection_gated();
        {
            // Checked and written under the state lock: a later stop writes after this.
            let mut state = self.protection.state.lock();
            if self.protection.retry_generation.load(Ordering::SeqCst) == generation {
                result?;
                self.cancel_pause_timer();
                *state = ProtectionState {
                    protection_enabled: true,
                    paused_until_epoch_ms: None,
                };
                self.save_protection_state(&state);
                return Ok(());
            }
        }
        self.stop_engine();
        Ok(())
    }

    /// Stops protection on the user's request. The choice is recorded before the engine stops,
    /// so that an automatic start in flight sees it.
    pub fn stop_protection(&self) {
        self.record_protection_choice(false);
        self.stop_engine();
    }

    /// Records the user's choice (start = true, stop = false) and persists it. Either choice
    /// cancels a pending pause and pending retries.
    pub fn record_protection_choice(&self, enabled: bool) {
        self.cancel_auto_start_retry();
        self.cancel_pause_timer();
        let mut state = self.protection.state.lock();
        *state = ProtectionState {
            protection_enabled: enabled,
            paused_until_epoch_ms: None,
        };
        self.save_protection_state(&state);
    }

    /// Stops the engine now and starts it again after `duration_secs`. The deadline is
    /// persisted, so a restart of the daemon or of the machine keeps the pause.
    /// Returns the deadline as Unix milliseconds.
    pub fn pause_protection(&self, duration_secs: u64) -> RouteWardResult<u64> {
        if !is_valid_pause_secs(duration_secs) {
            return Err(RouteWardError::DaemonError {
                key: ERR_KEY_DAEMON_INVALID_PAUSE,
                detail: format!(
                    "Pause duration {duration_secs}s is outside 1..={MAX_PAUSE_SECS} seconds"
                ),
            });
        }
        // Pausing protection that is off would turn it on at the deadline, against the user's
        // choice. A pause that is already running may be replaced (its choice is "on").
        if !self.is_running() && !self.protection.state.lock().protection_enabled {
            return Err(RouteWardError::DaemonError {
                key: ERR_KEY_DAEMON_PAUSE_NOT_ACTIVE,
                detail: "Pause refused: protection is not running and was turned off".to_string(),
            });
        }
        self.cancel_auto_start_retry();
        self.cancel_pause_timer();
        let deadline = pause_deadline_ms(now_epoch_ms(), duration_secs);
        {
            let mut state = self.protection.state.lock();
            *state = ProtectionState {
                protection_enabled: true,
                paused_until_epoch_ms: Some(deadline),
            };
            self.save_protection_state(&state);
        }
        // Recorded first: an automatic start in flight sees the pause.
        self.stop_engine();
        self.schedule_resume(deadline);
        Ok(deadline)
    }

    /// Unix time in milliseconds at which a running pause ends, `None` when not paused.
    pub fn paused_until_epoch_ms(&self) -> Option<u64> {
        let now = now_epoch_ms();
        self.protection
            .state
            .lock()
            .paused_until_epoch_ms
            .filter(|deadline| *deadline > now)
    }

    /// Error key of the last failed automatic start, if no later start succeeded.
    pub fn auto_start_error_key(&self) -> Option<String> {
        self.protection.auto_start_error_key.lock().clone()
    }

    /// Applies the persisted desired state at daemon start: start now, wait for the pause
    /// deadline, or stay stopped. A failure is logged and exposed in diagnostics, never raised.
    /// Needs a running Tokio runtime.
    pub fn apply_persisted_protection(&self) {
        let Some(path) = self.protection.path.as_ref() else {
            return;
        };
        let loaded = ProtectionState::load_or_default(path);
        *self.protection.state.lock() = loaded;
        match decide_startup_action(&loaded, now_epoch_ms()) {
            StartupAction::StayStopped => {}
            StartupAction::StartNow => {
                if loaded.paused_until_epoch_ms.is_some() {
                    let mut state = self.protection.state.lock();
                    state.paused_until_epoch_ms = None;
                    self.save_protection_state(&state);
                }
                self.start_after_restart();
            }
            StartupAction::StartAt(deadline) => {
                self.telemetry.push_log(
                    LogLevel::Info,
                    COMPONENT_ENGINE,
                    format!("Protection stays paused until {deadline} (Unix ms)"),
                );
                self.schedule_resume(deadline);
            }
        }
    }

    fn start_after_restart(&self) {
        // Read before the attempt: a user action during it must cancel the retries.
        let generation = self.protection.retry_generation.load(Ordering::SeqCst);
        if matches!(self.start_if_wanted(generation, None), AutoStart::Failed) {
            self.schedule_auto_start_retries(generation);
        }
    }

    /// The one path of every automatic start. The whole of it runs under the start gate: check
    /// that protection is wanted now, start, check again, and stop if it no longer is.
    /// `retry` is the attempt number and the number of retries.
    fn start_if_wanted(&self, generation: u64, retry: Option<(usize, usize)>) -> AutoStart {
        let _gate = self.protection.start_gate.lock();
        if self.protection.shutting_down.load(Ordering::SeqCst)
            || self.protection.retry_generation.load(Ordering::SeqCst) != generation
            || !self.protection_wanted_now()
            || self.is_running()
        {
            return AutoStart::Skipped;
        }
        let context = match retry {
            None => "Automatic protection start failed".to_string(),
            Some((attempt, total)) => {
                self.telemetry.push_log(
                    LogLevel::Info,
                    COMPONENT_ENGINE,
                    format!("Retrying the automatic protection start ({attempt}/{total})"),
                );
                format!("Automatic protection start retry {attempt}/{total} failed")
            }
        };
        let result = self.start_protection_gated();
        // The user may have stopped or paused protection while it was starting.
        if !self.protection_wanted_now() {
            self.stop_engine();
            return AutoStart::Skipped;
        }
        match result {
            Ok(()) => {
                self.log_protection_restored();
                AutoStart::Restored
            }
            Err(err) => {
                self.record_auto_start_failure(&err, &context);
                AutoStart::Failed
            }
        }
    }

    fn log_protection_restored(&self) {
        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_ENGINE,
            "Protection restored automatically".to_string(),
        );
    }

    fn record_auto_start_failure(&self, err: &RouteWardError, context: &str) {
        self.telemetry.push_log(
            LogLevel::Error,
            COMPONENT_ENGINE,
            format!("{context}: {err}"),
        );
        *self.protection.auto_start_error_key.lock() = Some(err.i18n_key().to_string());
    }

    /// True while the persisted choice asks for a running engine now.
    fn protection_wanted_now(&self) -> bool {
        let state = self.protection.state.lock();
        state.protection_enabled && state.paused_until_epoch_ms.is_none()
    }

    fn schedule_auto_start_retries(&self, generation: u64) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let delays = self.constants.ipc.auto_start_retry_delays_ms.clone();
        let controller = self.clone();
        let handle = tokio::spawn(async move {
            let total = delays.len();
            for (index, delay_ms) in delays.into_iter().enumerate() {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                let attempt = controller.clone();
                let retry_again = tokio::task::spawn_blocking(move || {
                    attempt.retry_auto_start(generation, index + 1, total)
                })
                .await;
                if !matches!(retry_again, Ok(true)) {
                    return;
                }
            }
            controller.telemetry.push_log(
                LogLevel::Error,
                COMPONENT_ENGINE,
                format!("Automatic protection start given up after {total} retries"),
            );
        });
        if let Some(previous) = self.protection.retry_task.lock().replace(handle) {
            previous.abort();
        }
    }

    /// One retry of a failed automatic start. Returns true when another retry is due.
    fn retry_auto_start(&self, generation: u64, attempt: usize, total: usize) -> bool {
        matches!(
            self.start_if_wanted(generation, Some((attempt, total))),
            AutoStart::Failed
        )
    }

    fn schedule_resume(&self, deadline: u64) {
        if tokio::runtime::Handle::try_current().is_err() {
            self.telemetry.push_log(
                LogLevel::Error,
                COMPONENT_ENGINE,
                "No async runtime: the pause end cannot be scheduled".to_string(),
            );
            return;
        }
        let controller = self.clone();
        // The wall clock can be moved backwards: the pause also ends on the monotonic clock,
        // and never lasts longer than the maximum pause.
        let planned = planned_pause_duration(now_epoch_ms(), deadline);
        let started = std::time::Instant::now();
        let handle = tokio::spawn(async move {
            loop {
                let now = now_epoch_ms();
                if pause_is_over(now, deadline, started.elapsed(), planned) {
                    break;
                }
                let remaining = Duration::from_millis(deadline.saturating_sub(now))
                    .min(planned.saturating_sub(started.elapsed()));
                tokio::time::sleep(remaining.min(Duration::from_millis(PAUSE_TIMER_POLL_MS))).await;
            }
            // The resume starts the backend (subprocesses, fsync): keep it off the async
            // workers. Aborting the pause task no longer cancels an in-flight resume; that is
            // safe because the pause state is re-checked under its lock.
            let _ =
                tokio::task::spawn_blocking(move || controller.resume_after_pause(deadline)).await;
        });
        if let Some(previous) = self.protection.pause_task.lock().replace(handle) {
            previous.abort();
        }
    }

    /// Ends the pause that expires at `deadline`, unless it was cancelled or replaced.
    fn resume_after_pause(&self, deadline: u64) {
        {
            let mut state = self.protection.state.lock();
            if state.paused_until_epoch_ms != Some(deadline) || !state.protection_enabled {
                return;
            }
            state.paused_until_epoch_ms = None;
            self.save_protection_state(&state);
        }
        self.protection.pause_task.lock().take();
        self.start_after_restart();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ProfileConfig, SystemConstants};
    use crate::interceptor::backend::Interceptor;
    use crate::system::protection_state::{state_path_for_profile, MAX_PAUSE_SECS};
    use std::sync::Arc;
    use uuid::Uuid;

    fn relay_controller(dir: &std::path::Path) -> RouteWardController {
        let mut profile = ProfileConfig::load_embedded_default().expect("default profile");
        profile.interception_mode = InterceptionMode::Relay;
        let constants = SystemConstants::load_embedded().expect("constants");
        RouteWardController::new_with_log_dir(constants, profile, "en", dir.join("logs"))
            .with_protection_state_path(state_path_for_profile(&dir.join("active_profile.json")))
    }

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!("routeward_protection_{}", Uuid::new_v4()))
    }

    #[tokio::test]
    async fn pause_rejects_zero_and_over_limit() {
        let dir = temp_dir();
        let controller = relay_controller(&dir);
        for secs in [0, MAX_PAUSE_SECS + 1] {
            let err = controller.pause_protection(secs).expect_err("rejected");
            assert_eq!(err.i18n_key(), ERR_KEY_DAEMON_INVALID_PAUSE);
        }
        assert!(controller.paused_until_epoch_ms().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn pause_is_refused_when_protection_is_off() {
        let dir = temp_dir();
        let controller = relay_controller(&dir);
        let err = controller.pause_protection(600).expect_err("refused");
        assert_eq!(err.i18n_key(), ERR_KEY_DAEMON_PAUSE_NOT_ACTIVE);
        assert!(controller.paused_until_epoch_ms().is_none());
        assert!(
            !ProtectionState::load_or_default(&state_path_for_profile(
                &dir.join("active_profile.json")
            ))
            .protection_enabled
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pause_ends_on_the_monotonic_clock_when_the_wall_clock_goes_backwards() {
        let planned = planned_pause_duration(1_000, 61_000);
        assert_eq!(planned, Duration::from_secs(60));
        // Wall clock moved back: still before the deadline, but the planned time has elapsed.
        assert!(!pause_is_over(
            1_000,
            61_000,
            Duration::from_secs(59),
            planned
        ));
        assert!(pause_is_over(0, 61_000, Duration::from_secs(60), planned));
        assert!(pause_is_over(61_000, 61_000, Duration::ZERO, planned));
        // A deadline far in the future is capped at the maximum pause.
        assert_eq!(
            planned_pause_duration(0, u64::MAX),
            Duration::from_secs(MAX_PAUSE_SECS)
        );
    }

    #[tokio::test]
    async fn pause_persists_deadline_and_choice_cancels_it() {
        let dir = temp_dir();
        let controller = relay_controller(&dir);
        controller.record_protection_choice(true);
        let path = state_path_for_profile(&dir.join("active_profile.json"));

        let deadline = controller.pause_protection(600).expect("pause");
        assert_eq!(controller.paused_until_epoch_ms(), Some(deadline));
        assert!(!controller.is_running());
        let stored = ProtectionState::load_or_default(&path);
        assert!(stored.protection_enabled);
        assert_eq!(stored.paused_until_epoch_ms, Some(deadline));

        controller.record_protection_choice(true);
        assert!(controller.paused_until_epoch_ms().is_none());
        let stored = ProtectionState::load_or_default(&path);
        assert!(stored.protection_enabled && stored.paused_until_epoch_ms.is_none());

        controller.record_protection_choice(false);
        assert!(!ProtectionState::load_or_default(&path).protection_enabled);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn startup_with_disabled_or_missing_state_stays_stopped() {
        let dir = temp_dir();
        let controller = relay_controller(&dir);
        controller.apply_persisted_protection();
        assert!(!controller.is_running());
        assert!(controller.auto_start_error_key().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn startup_with_future_pause_stays_stopped_and_reports_it() {
        let dir = temp_dir();
        let path = state_path_for_profile(&dir.join("active_profile.json"));
        let deadline = now_epoch_ms() + 600_000;
        ProtectionState {
            protection_enabled: true,
            paused_until_epoch_ms: Some(deadline),
        }
        .save_to_path(&path, false)
        .expect("seed state");
        let controller = relay_controller(&dir);
        controller.apply_persisted_protection();
        assert!(!controller.is_running());
        assert_eq!(controller.paused_until_epoch_ms(), Some(deadline));
        controller.record_protection_choice(false);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn startup_failure_is_reported_in_diagnostics_not_raised() {
        let dir = temp_dir();
        let path = state_path_for_profile(&dir.join("active_profile.json"));
        ProtectionState {
            protection_enabled: true,
            paused_until_epoch_ms: None,
        }
        .save_to_path(&path, false)
        .expect("seed state");
        let controller = relay_controller(&dir);
        // Occupy the relay port so that the automatic start cannot bind it.
        let relay = format!(
            "{}:{}",
            controller.constants.network.local_bind_host,
            controller.constants.network.default_relay_tcp_port
        );
        // If the bind fails, another process already holds the port, which blocks the start too.
        let _blocker = std::net::TcpListener::bind(&relay);
        controller.apply_persisted_protection();
        assert!(!controller.is_running());
        assert!(controller.auto_start_error_key().is_some());
        assert_eq!(
            controller.diagnostics().auto_start_error_key,
            controller.auto_start_error_key()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A relay-only daemon controller whose automatic start fails while the returned listener
    /// holds its relay port, with protection recorded as wanted and short retry delays.
    fn blocked_controller(
        dir: &std::path::Path,
        delays_ms: &[u64],
    ) -> (RouteWardController, std::net::TcpListener) {
        let mut profile = ProfileConfig::load_embedded_default().expect("default profile");
        profile.interception_mode = InterceptionMode::Relay;
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").expect("blocker");
        let mut constants = SystemConstants::load_embedded().expect("constants");
        constants.network.default_relay_tcp_port = blocker.local_addr().expect("addr").port();
        constants.network.default_relay_http_port = 0;
        constants.network.default_transparent_tcp_port = 0;
        constants.network.default_dns_listen_port = 0;
        constants.network.default_local_name_inspect_port = 0;
        constants.ipc.auto_start_retry_delays_ms = delays_ms.to_vec();
        let state_path = state_path_for_profile(&dir.join("active_profile.json"));
        ProtectionState {
            protection_enabled: true,
            paused_until_epoch_ms: None,
        }
        .save_to_path(&state_path, false)
        .expect("seed state");
        let controller =
            RouteWardController::new_with_log_dir(constants, profile, "en", dir.join("logs"))
                .with_protection_state_path(state_path);
        (controller, blocker)
    }

    fn log_count(controller: &RouteWardController, needle: &str) -> usize {
        controller
            .telemetry
            .list_logs()
            .iter()
            .filter(|entry| entry.message.contains(needle))
            .count()
    }

    async fn wait_until(what: &str, condition: impl Fn() -> bool) {
        for _ in 0..PATIENCE_POLLS {
            if condition() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("timed out waiting for {what}");
    }

    /// Polls of 10 ms: generous, for a loaded machine.
    const PATIENCE_POLLS: u32 = 3_000;
    /// Retries that never come by themselves during a test.
    const NEVER_DELAYS_MS: [u64; 1] = [3_600_000];

    #[test]
    fn retry_delays_come_from_the_constants() {
        let constants = SystemConstants::load_embedded().expect("constants");
        assert_eq!(
            constants.ipc.auto_start_retry_delays_ms,
            vec![2_000, 5_000, 15_000, 30_000, 60_000]
        );
    }

    #[tokio::test]
    async fn a_port_freed_later_ends_in_a_running_engine() {
        let dir = temp_dir();
        let (controller, blocker) = blocked_controller(&dir, &[100; 300]);
        controller.apply_persisted_protection();
        assert!(!controller.is_running());
        assert!(controller.auto_start_error_key().is_some());
        drop(blocker);
        wait_until("the retry to start the engine", || controller.is_running()).await;
        wait_until("the error to clear", || {
            controller.auto_start_error_key().is_none()
        })
        .await;
        controller.stop_protection();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Asserts that the retry scheduled under `generation` is cancelled, and that running it
    /// anyway, as an attempt already in flight would, starts nothing.
    fn assert_retry_cancelled(controller: &RouteWardController, generation: u64) {
        assert!(controller.protection.retry_task.lock().is_none());
        assert!(!controller.retry_auto_start(generation, 1, 1));
        assert!(!controller.is_running());
        assert_eq!(log_count(controller, "Retrying"), 0);
    }

    fn pending_generation(controller: &RouteWardController) -> u64 {
        assert!(controller.protection.retry_task.lock().is_some());
        controller
            .protection
            .retry_generation
            .load(Ordering::SeqCst)
    }

    #[tokio::test]
    async fn a_stop_during_the_retries_wins() {
        let dir = temp_dir();
        let (controller, blocker) = blocked_controller(&dir, &NEVER_DELAYS_MS);
        controller.apply_persisted_protection();
        let generation = pending_generation(&controller);
        controller.stop_protection();
        drop(blocker);
        assert_retry_cancelled(&controller, generation);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_pause_cancels_the_retries() {
        let dir = temp_dir();
        let (controller, blocker) = blocked_controller(&dir, &NEVER_DELAYS_MS);
        controller.apply_persisted_protection();
        let generation = pending_generation(&controller);
        controller.pause_protection(600).expect("pause");
        drop(blocker);
        assert_retry_cancelled(&controller, generation);
        controller.stop_protection();
        let _ = std::fs::remove_dir_all(&dir);
    }

    type StartHook = Box<dyn FnOnce(&RouteWardController) + Send>;

    /// Interceptor without a driver, running a hook while its start is in flight.
    #[derive(Default)]
    struct FakeBackend {
        active: AtomicBool,
        fail_next_start: AtomicBool,
        during_start: Mutex<Option<StartHook>>,
    }

    impl Interceptor for FakeBackend {
        fn name(&self) -> &'static str {
            "Fake"
        }

        fn start(&self, controller: RouteWardController) -> RouteWardResult<()> {
            if self.fail_next_start.swap(false, Ordering::SeqCst) {
                return Err(RouteWardError::DaemonError {
                    key: ERR_KEY_DAEMON_INVALID_PAUSE,
                    detail: "fake start failure".to_string(),
                });
            }
            let hook = self.during_start.lock().take();
            if let Some(hook) = hook {
                hook(&controller);
            }
            // The start completes after whatever the hook did.
            self.active.store(true, Ordering::SeqCst);
            Ok(())
        }

        fn stop(&self) {
            self.active.store(false, Ordering::SeqCst);
        }

        fn is_active(&self) -> bool {
            self.active.load(Ordering::SeqCst)
        }
    }

    fn intercepting_controller(dir: &std::path::Path) -> (RouteWardController, Arc<FakeBackend>) {
        let mut profile = ProfileConfig::load_embedded_default().expect("default profile");
        profile.interception_mode = InterceptionMode::Hybrid;
        let mut constants = SystemConstants::load_embedded().expect("constants");
        constants.network.default_relay_tcp_port = 0;
        constants.network.default_relay_http_port = 0;
        constants.network.default_transparent_tcp_port = 0;
        constants.network.default_dns_listen_port = 0;
        constants.network.default_local_name_inspect_port = 0;
        constants.ipc.auto_start_retry_delays_ms = NEVER_DELAYS_MS.to_vec();
        let mut controller =
            RouteWardController::new_with_log_dir(constants, profile, "en", dir.join("logs"))
                .with_protection_state_path(state_path_for_profile(
                    &dir.join("active_profile.json"),
                ));
        let backend = Arc::new(FakeBackend::default());
        controller.interceptor_backend = backend.clone();
        (controller, backend)
    }

    #[derive(Debug, Clone, Copy)]
    enum Interruption {
        Stop,
        Pause,
    }

    const INTERRUPTIONS: [Interruption; 2] = [Interruption::Stop, Interruption::Pause];

    fn interrupt_next_start(backend: &FakeBackend, interruption: Interruption) {
        *backend.during_start.lock() = Some(Box::new(move |controller| match interruption {
            Interruption::Stop => controller.stop_protection(),
            Interruption::Pause => {
                controller.pause_protection(600).expect("pause");
            }
        }));
    }

    fn assert_interruption_won(
        controller: &RouteWardController,
        backend: &FakeBackend,
        dir: &std::path::Path,
        interruption: Interruption,
    ) {
        assert!(backend.during_start.lock().is_none(), "the start ran");
        assert!(!controller.is_running(), "{interruption:?}");
        assert!(!backend.is_active(), "{interruption:?}");
        let stored = ProtectionState::load_or_default(&state_path_for_profile(
            &dir.join("active_profile.json"),
        ));
        match interruption {
            Interruption::Stop => assert!(!stored.protection_enabled),
            Interruption::Pause => assert!(stored.paused_until_epoch_ms.is_some()),
        }
    }

    #[tokio::test]
    async fn a_stop_or_pause_during_a_user_start_wins() {
        for interruption in INTERRUPTIONS {
            let dir = temp_dir();
            let (controller, backend) = intercepting_controller(&dir);
            interrupt_next_start(&backend, interruption);
            controller.start_protection_for_user().expect("start reply");
            assert_interruption_won(&controller, &backend, &dir, interruption);
            controller.stop_protection();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn a_stop_or_pause_during_the_end_of_a_pause_wins() {
        for interruption in INTERRUPTIONS {
            let dir = temp_dir();
            let (controller, backend) = intercepting_controller(&dir);
            controller.record_protection_choice(true);
            let deadline = controller.pause_protection(600).expect("pause");
            interrupt_next_start(&backend, interruption);
            controller.resume_after_pause(deadline);
            assert_interruption_won(&controller, &backend, &dir, interruption);
            assert!(controller.auto_start_error_key().is_none());
            controller.stop_protection();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn a_stop_or_pause_during_a_retry_wins() {
        for interruption in INTERRUPTIONS {
            let dir = temp_dir();
            let (controller, backend) = intercepting_controller(&dir);
            controller.record_protection_choice(true);
            backend.fail_next_start.store(true, Ordering::SeqCst);
            controller.start_after_restart();
            assert!(!controller.is_running());
            let generation = pending_generation(&controller);
            interrupt_next_start(&backend, interruption);
            assert!(!controller.retry_auto_start(generation, 1, 1));
            assert_interruption_won(&controller, &backend, &dir, interruption);
            controller.stop_protection();
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[tokio::test]
    async fn a_stop_then_a_start_during_a_retry_leaves_protection_on() {
        let dir = temp_dir();
        let (controller, backend) = intercepting_controller(&dir);
        controller.record_protection_choice(true);
        backend.fail_next_start.store(true, Ordering::SeqCst);
        controller.start_after_restart();
        let generation = pending_generation(&controller);

        let user_start = Arc::new(Mutex::new(None));
        let started = user_start.clone();
        let runtime = tokio::runtime::Handle::current();
        *backend.during_start.lock() = Some(Box::new(move |controller| {
            controller.stop_protection();
            let controller = controller.clone();
            // Waits on the start gate held by the retry.
            *started.lock() = Some(std::thread::spawn(move || {
                let _runtime = runtime.enter();
                controller.start_protection_for_user()
            }));
        }));
        assert!(!controller.retry_auto_start(generation, 1, 1));
        let thread = user_start.lock().take().expect("the retry started");
        thread.join().expect("join").expect("user start");

        assert!(controller.is_running() && backend.is_active());
        let stored = ProtectionState::load_or_default(&state_path_for_profile(
            &dir.join("active_profile.json"),
        ));
        assert!(stored.protection_enabled);
        controller.stop_protection();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_user_start_records_the_choice_and_shutdown_blocks_automatic_starts() {
        let dir = temp_dir();
        let (controller, backend) = intercepting_controller(&dir);
        controller.start_protection_for_user().expect("start");
        assert!(controller.is_running() && backend.is_active());
        assert!(controller.protection_wanted_now());
        controller.shutdown_auto_start();
        controller.stop_engine();
        controller.start_after_restart();
        assert!(!controller.is_running());
        // A user start queued behind the final stop of the daemon.
        assert!(controller.start_protection_for_user().is_err());
        assert!(!controller.is_running() && !backend.is_active());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn the_retries_are_bounded() {
        let dir = temp_dir();
        let (controller, blocker) = blocked_controller(&dir, &[20, 20, 20]);
        controller.apply_persisted_protection();
        wait_until("the retries to be given up", || {
            log_count(&controller, "given up after 3 retries") == 1
        })
        .await;
        assert_eq!(log_count(&controller, "Retrying"), 3);
        drop(blocker);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!controller.is_running());
        assert!(controller.auto_start_error_key().is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn stop_records_the_choice_before_stopping_the_engine() {
        let dir = temp_dir();
        let controller = relay_controller(&dir);
        controller.record_protection_choice(true);
        let path = state_path_for_profile(&dir.join("active_profile.json"));
        // Holding the lifecycle lock keeps `stop_engine` waiting.
        let lifecycle = controller.engine_lifecycle.lock();
        let stopping = controller.clone();
        let stop = std::thread::spawn(move || stopping.stop_protection());
        let mut recorded = false;
        for _ in 0..PATIENCE_POLLS {
            if !ProtectionState::load_or_default(&path).protection_enabled {
                recorded = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            recorded,
            "the choice must be recorded while the stop is pending"
        );
        assert!(!stop.is_finished());
        drop(lifecycle);
        stop.join().expect("stop thread");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
