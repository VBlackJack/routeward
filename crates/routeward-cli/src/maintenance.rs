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

#[cfg(not(windows))]
use routeward_core::config::ProfileConfig;
use routeward_core::config::SystemConstants;
use routeward_core::error::{
    RouteWardError, RouteWardResult, ERR_KEY_CLEANUP_DAEMON_ACTIVE, ERR_KEY_DAEMON_NOT_ELEVATED,
};
use routeward_core::i18n::I18nRegistry;
use routeward_core::interceptor::RouteWardController;
use routeward_core::ipc::protocol::IpcCommand;
use routeward_core::ipc::transport::is_daemon_ipc_active;
use routeward_core::ipc::IpcClient;
use routeward_core::system::upgrade_migration::{consume_upgrade_marker, migrate_upgrade_state};
use routeward_core::system::user_state::{AllUsersCleanupReport, UserCleanupReport};
use routeward_core::system::{local_pac_url, SystemProxyManager};
use std::io::IsTerminal;
use std::time::Duration;

/// Reads the persisted daemon profile and returns its kill switch setting; any read or parse
/// failure counts as "off" so that an unreadable profile never blocks the host.
#[cfg(not(windows))]
fn persisted_kill_switch_enabled(controller: &RouteWardController) -> bool {
    let Ok(path) = controller.constants.ipc.resolve_daemon_profile_path() else {
        return false;
    };
    ProfileConfig::load_from_path(path)
        .map(|profile| profile.security_policy.kill_switch_enabled)
        .unwrap_or(false)
}

/// Runs `routeward cleanup`. With `fail_closed_on_crash` (Linux systemd hook) a crashed service
/// with the kill switch enabled gets the block table instead of a full removal; otherwise every
/// RouteWard rule is removed, including a leftover block table.
pub(crate) fn run_cleanup(
    controller: &RouteWardController,
    force: bool,
    fail_closed_on_crash: bool,
) -> RouteWardResult<()> {
    #[cfg(not(windows))]
    {
        use routeward_core::interceptor::nftables::TproxyRoutingSpec;
        use routeward_core::interceptor::nftables::{
            decide_crash_cleanup_action, CrashCleanupAction, NftablesInterceptor,
        };

        let net = &controller.constants.network;
        if fail_closed_on_crash {
            let service_result = std::env::var("SERVICE_RESULT").ok();
            let action = decide_crash_cleanup_action(
                service_result.as_deref(),
                persisted_kill_switch_enabled(controller),
                NftablesInterceptor::interception_was_active(
                    &net.linux_nft_binary,
                    &net.linux_nft_table_name,
                ),
            );
            if action == CrashCleanupAction::InstallFailClosed {
                controller.check_cleanup_allowed(force)?;
                NftablesInterceptor::install_fail_closed_table(
                    &net.linux_nft_binary,
                    &net.linux_nft_table_name,
                    &controller.telemetry,
                )?;
                NftablesInterceptor::delete_tproxy_routing(
                    &net.linux_ip_binary,
                    TproxyRoutingSpec {
                        fwmark: net.linux_tproxy_fwmark,
                        route_table: net.linux_tproxy_route_table,
                        rule_priority: net.linux_tproxy_rule_priority,
                        tproxy_port: net.default_local_name_inspect_port,
                    },
                    &controller.telemetry,
                );
                controller.telemetry.flush_file_logger();
                return Ok(());
            }
        }
        controller.cleanup_orphaned_rules(force)?;
        NftablesInterceptor::delete_fail_closed_table(
            &net.linux_nft_binary,
            &net.linux_nft_table_name,
            &controller.telemetry,
        );
        controller.telemetry.flush_file_logger();
        Ok(())
    }
    #[cfg(windows)]
    {
        let _ = fail_closed_on_crash;
        controller.cleanup_orphaned_rules(force)
    }
}

/// Runs `routeward cleanup --user`: gives back the per-user settings RouteWard changed.
pub(crate) fn run_cleanup_user(constants: &SystemConstants) -> RouteWardResult<UserCleanupReport> {
    let net = &constants.network;
    let socks_endpoint = format!("{}:{}", net.local_bind_host, net.default_relay_tcp_port);
    let pac_url = local_pac_url(&net.local_bind_host, net.default_pac_port);
    let report = SystemProxyManager::cleanup_current_user(&socks_endpoint, &pac_url)?;
    tracing::info!(
        proxy_restored = report.proxy_restored,
        pac_restored = report.pac_restored,
        autostart_removed = report.autostart_removed,
        "per-user settings cleanup finished"
    );
    Ok(report)
}

/// Gives back only the proxy and PAC settings that are still RouteWard's. Unlike
/// `cleanup --user`, it keeps the sign-in autostart entry: recovering the Internet must not
/// make the protection disappear at the next sign-in.
fn run_restore_owned_settings(constants: &SystemConstants) -> RouteWardResult<UserCleanupReport> {
    let net = &constants.network;
    let socks_endpoint = format!("{}:{}", net.local_bind_host, net.default_relay_tcp_port);
    let pac_url = local_pac_url(&net.local_bind_host, net.default_pac_port);
    let report = SystemProxyManager::restore_owned_settings(&socks_endpoint, &pac_url)?;
    tracing::info!(
        proxy_restored = report.proxy_restored,
        pac_restored = report.pac_restored,
        "owned proxy settings restored by recover"
    );
    Ok(report)
}

/// What the background protection answered to the "turn protection off" request of `recover`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoverDaemonOutcome {
    Stopped,
    Unreachable,
    Refused,
}

/// Locale keys of the lines `routeward recover` prints, in order. Restoring the proxy settings
/// decides the success: an unreachable background service never makes the command fail.
fn recover_message_keys(daemon: RecoverDaemonOutcome, restored: bool) -> Vec<&'static str> {
    let mut keys = vec![match daemon {
        RecoverDaemonOutcome::Stopped => "cli.recover.engine_stopped",
        RecoverDaemonOutcome::Unreachable => "cli.recover.daemon_unreachable",
        RecoverDaemonOutcome::Refused => "cli.recover.engine_stop_failed",
    }];
    if restored {
        keys.push("cli.recover.internet_restored");
        keys.push("cli.recover.next_step");
    } else {
        keys.push("cli.recover.failed");
    }
    keys
}

/// Runs `routeward recover`: best-effort turn-off of the background protection, then the same
/// restore of the proxy settings RouteWard owns (the autostart entry stays). Needs no elevation.
pub(crate) async fn run_recover(
    constants: SystemConstants,
    locale: &str,
    pause_at_end: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let i18n = I18nRegistry::new(locale);
    println!("{}", i18n.t("cli.recover.title"));

    let client = IpcClient::new(constants.ipc.clone());
    let daemon = match client
        .call_raw(IpcCommand::ToggleEngine { start: false })
        .await
    {
        Ok(resp) if resp.ok => RecoverDaemonOutcome::Stopped,
        Ok(_) => RecoverDaemonOutcome::Refused,
        Err(_) => RecoverDaemonOutcome::Unreachable,
    };
    let restore = run_restore_owned_settings(&constants);
    let restored = restore.is_ok();

    for key in recover_message_keys(daemon, restored) {
        if key == "cli.recover.failed" {
            eprintln!("{}", i18n.t(key));
        } else {
            println!("{}", i18n.t(key));
        }
    }
    if pause_at_end && std::io::stdout().is_terminal() {
        println!("{}", i18n.t("cli.recover.press_enter"));
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }
    restore.map(|_| ()).map_err(Into::into)
}

/// Runs `routeward cleanup --all-users`: gives back the per-user settings of every user whose
/// hive is loaded. A failure for one user does not stop the others; the first one is returned
/// once every user has been processed.
pub(crate) fn run_cleanup_all_users(
    constants: &SystemConstants,
    i18n: &I18nRegistry,
) -> RouteWardResult<AllUsersCleanupReport> {
    if !RouteWardController::detect_admin_or_system() {
        return Err(RouteWardError::DaemonError {
            key: ERR_KEY_DAEMON_NOT_ELEVATED,
            detail: i18n.t(ERR_KEY_DAEMON_NOT_ELEVATED),
        });
    }
    let net = &constants.network;
    let socks_endpoint = format!("{}:{}", net.local_bind_host, net.default_relay_tcp_port);
    let pac_url = local_pac_url(&net.local_bind_host, net.default_pac_port);
    let mut report = SystemProxyManager::cleanup_all_users(&socks_endpoint, &pac_url)?;
    tracing::info!(
        users_processed = report.users_processed,
        users_changed = report.users_changed,
        users_skipped = report.users_skipped,
        users_failed = report.failures.len(),
        "all-users settings cleanup finished"
    );
    for (sid, err) in &report.failures {
        tracing::warn!(sid = %sid, error = %err, "settings cleanup failed for a user");
    }
    if report.failures.is_empty() {
        Ok(report)
    } else {
        Err(report.failures.remove(0).1)
    }
}

/// Runs `routeward purge-data`: removes `%ProgramData%\RouteWard` (Windows only). Requires an
/// elevated process and no active daemon (there is no `--force`: a running daemon holds its logs
/// and profile open).
pub(crate) fn run_purge_data(
    constants: &SystemConstants,
    i18n: &I18nRegistry,
) -> RouteWardResult<()> {
    if !RouteWardController::detect_admin_or_system() {
        return Err(RouteWardError::DaemonError {
            key: ERR_KEY_DAEMON_NOT_ELEVATED,
            detail: i18n.t(ERR_KEY_DAEMON_NOT_ELEVATED),
        });
    }
    if is_daemon_ipc_active(&constants.ipc) {
        return Err(RouteWardError::DaemonError {
            key: ERR_KEY_CLEANUP_DAEMON_ACTIVE,
            detail: i18n.t(ERR_KEY_CLEANUP_DAEMON_ACTIVE),
        });
    }
    #[cfg(windows)]
    {
        routeward_core::system::purge::purge_data_dir(
            &routeward_core::system::purge::program_data_dir()?,
        )
    }
    #[cfg(not(windows))]
    {
        Err(RouteWardError::SystemError {
            key: routeward_core::error::ERR_KEY_SYSTEM_PURGE_UNSUPPORTED,
            detail: "purge-data is only implemented on Windows".to_string(),
        })
    }
}

/// Attempts to ask the new daemon to start protection during the upgrade migration. The service
/// may still be coming up when the installer commits, so a refused connection is retried a few
/// times before giving up.
const MIGRATE_DAEMON_ATTEMPTS: u32 = 5;
/// Pause between two attempts to reach the new daemon, in milliseconds.
const MIGRATE_DAEMON_RETRY_DELAY_MS: u64 = 1_000;

/// Calls `call` up to `attempts` times, sleeping `delay` between two attempts. `Ok(true)` is a
/// success, `Ok(false)` is a definitive refusal (no retry), `Err` is a connection failure that is
/// retried. Returns whether the daemon accepted the request.
async fn call_daemon_with_retry<F, Fut, E>(mut call: F, attempts: u32, delay: Duration) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<bool, E>>,
{
    for attempt in 0..attempts {
        if attempt > 0 {
            tokio::time::sleep(delay).await;
        }
        if let Ok(accepted) = call().await {
            return accepted;
        }
    }
    false
}

/// Runs `routeward migrate-upgrade-state --user-sid <SID>` (hidden, run by the installer as
/// SYSTEM): reads and consumes the registry marker the installer left in that user's hive, then,
/// when the old daemon was running and no state file exists yet, turns protection on through the
/// new daemon, or persists the enabled state directly when the daemon is unreachable. Every outcome
/// is logged and the command never fails, so it can never break an upgrade.
pub(crate) async fn run_migrate_upgrade_state(constants: &SystemConstants, user_sid: &str) {
    let protection_was_running = consume_upgrade_marker(user_sid);
    let profile_path = match constants.ipc.resolve_daemon_profile_path() {
        Ok(path) => path,
        Err(err) => {
            tracing::warn!(error = %err, "cannot resolve the daemon profile path, nothing migrated");
            return;
        }
    };
    let state_path =
        routeward_core::system::protection_state::state_path_for_profile(&profile_path);
    let client = IpcClient::new(constants.ipc.clone());
    let outcome = migrate_upgrade_state(&state_path, protection_was_running, || {
        call_daemon_with_retry(
            || async {
                client
                    .call_raw(IpcCommand::ToggleEngine { start: true })
                    .await
                    .map(|resp| resp.ok)
            },
            MIGRATE_DAEMON_ATTEMPTS,
            Duration::from_millis(MIGRATE_DAEMON_RETRY_DELAY_MS),
        )
    })
    .await;
    tracing::info!(outcome = ?outcome, "upgrade protection state migration finished");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recover_succeeds_when_the_service_is_unreachable_as_long_as_the_proxy_is_restored() {
        let ok = recover_message_keys(RecoverDaemonOutcome::Unreachable, true);
        assert_eq!(
            ok,
            vec![
                "cli.recover.daemon_unreachable",
                "cli.recover.internet_restored",
                "cli.recover.next_step"
            ]
        );
        let stopped = recover_message_keys(RecoverDaemonOutcome::Stopped, true);
        assert_eq!(stopped[0], "cli.recover.engine_stopped");
        let refused = recover_message_keys(RecoverDaemonOutcome::Refused, false);
        assert_eq!(
            refused,
            vec!["cli.recover.engine_stop_failed", "cli.recover.failed"]
        );
    }

    #[test]
    fn recover_messages_exist_in_both_locales_without_jargon() {
        for locale in ["en", "fr"] {
            let i18n = I18nRegistry::new(locale);
            for key in [
                "cli.recover.title",
                "cli.recover.engine_stopped",
                "cli.recover.daemon_unreachable",
                "cli.recover.engine_stop_failed",
                "cli.recover.internet_restored",
                "cli.recover.next_step",
                "cli.recover.failed",
                "cli.recover.press_enter",
            ] {
                let text = i18n.t(key);
                assert_ne!(text, key, "{locale}: missing {key}");
                let lower = text.to_lowercase();
                for jargon in ["daemon", "ipc", "démon", "windivert"] {
                    assert!(!lower.contains(jargon), "{locale}:{key} mentions {jargon}");
                }
            }
        }
    }

    #[test]
    fn recover_failure_texts_do_not_mislead() {
        for locale in ["en", "fr"] {
            let i18n = I18nRegistry::new(locale);
            let failed = i18n.t("cli.recover.failed").to_lowercase();
            for advice in ["restart your computer", "redémarrez votre ordinateur"] {
                assert!(!failed.contains(advice), "{locale}: advises a restart");
            }
            let unreachable = i18n.t("cli.recover.daemon_unreachable").to_lowercase();
            for claim in ["was not running", "n'était pas actif"] {
                assert!(!unreachable.contains(claim), "{locale}: claims not running");
            }
        }
    }

    #[tokio::test]
    async fn daemon_call_succeeds_on_the_third_attempt() {
        let calls = std::cell::Cell::new(0u32);
        let accepted = call_daemon_with_retry(
            || {
                calls.set(calls.get() + 1);
                let n = calls.get();
                async move {
                    if n < 3 {
                        Err(())
                    } else {
                        Ok(true)
                    }
                }
            },
            MIGRATE_DAEMON_ATTEMPTS,
            Duration::ZERO,
        )
        .await;
        assert!(accepted);
        assert_eq!(calls.get(), 3);
    }

    #[tokio::test]
    async fn daemon_call_refusal_is_not_retried() {
        let calls = std::cell::Cell::new(0u32);
        let accepted = call_daemon_with_retry(
            || {
                calls.set(calls.get() + 1);
                async { Ok::<bool, ()>(false) }
            },
            MIGRATE_DAEMON_ATTEMPTS,
            Duration::ZERO,
        )
        .await;
        assert!(!accepted);
        assert_eq!(calls.get(), 1);
    }

    #[tokio::test]
    async fn all_failed_attempts_fall_back_to_writing_the_enabled_state() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "routeward_cli_migrate_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let state = root.join("protection_state.json");
        let calls = std::cell::Cell::new(0u32);
        let outcome = migrate_upgrade_state(&state, true, || {
            call_daemon_with_retry(
                || {
                    calls.set(calls.get() + 1);
                    async { Err::<bool, ()>(()) }
                },
                MIGRATE_DAEMON_ATTEMPTS,
                Duration::ZERO,
            )
        })
        .await;
        assert_eq!(calls.get(), MIGRATE_DAEMON_ATTEMPTS);
        assert_eq!(
            outcome,
            routeward_core::system::upgrade_migration::MigrationOutcome::WrittenDirectly
        );
        assert!(state.exists());
        let _ = std::fs::remove_dir_all(&root);
    }
}
