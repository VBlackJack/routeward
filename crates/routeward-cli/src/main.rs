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

mod cli_args;
mod ctl;
mod ctl_reports;
mod daemon_host;
mod maintenance;

use crate::cli_args::{CliArgs, Commands};
use crate::ctl::{execute_ctl_action, print_ctl_result, CtlRender};
use crate::daemon_host::{
    command_line_host_kind, handle_service_command, run_daemon_host, ShutdownSignals,
};
use crate::maintenance::{
    run_cleanup, run_cleanup_all_users, run_cleanup_user, run_migrate_upgrade_state,
    run_purge_data, run_recover,
};
use clap::Parser;
use routeward_core::config::{
    ProfileConfig, SystemConstants, TelemetryConstants, TransportProtocol,
};
use routeward_core::error::RouteWardError;
use routeward_core::i18n::I18nRegistry;
use routeward_core::interceptor::RouteWardController;
use routeward_core::ipc::{IpcCallError, IpcClient};
use routeward_core::logger::FileLogger;
use routeward_core::rules::ConnectionRequest;
use std::io::IsTerminal;
use std::time::Duration;

/// System detail carried by a `RouteWardError`, when it has one that adds to the localized text.
fn route_ward_error_detail(err: &RouteWardError) -> Option<String> {
    match err {
        RouteWardError::ConfigError { detail, .. }
        | RouteWardError::InterceptorError { detail, .. }
        | RouteWardError::DaemonError { detail, .. }
        | RouteWardError::SystemError { detail, .. }
        | RouteWardError::ProtocolHandshake { detail, .. } => Some(detail.clone()),
        RouteWardError::ProxyNotFound { proxy_id, .. }
        | RouteWardError::UdpAssociateUnsupported { proxy_id, .. } => Some(proxy_id.clone()),
        RouteWardError::InvalidProxyUri { uri, .. } => Some(uri.clone()),
        RouteWardError::BlockedByPolicy { rule_name, .. } => Some(rule_name.clone()),
        RouteWardError::Io(io_err) => Some(io_err.to_string()),
        RouteWardError::EmptyProxyChain { .. }
        | RouteWardError::ConnectionTimeout { .. }
        | RouteWardError::AuthenticationRejected { .. } => None,
    }
}

/// Renders the single line `main` prints for a failed command: the localized message, followed
/// by the system detail when it is non-empty and not just the localized message again. Commands
/// never print their own error, so each failure appears once on stderr.
fn render_cli_error(i18n: &I18nRegistry, err: &(dyn std::error::Error + 'static)) -> String {
    if let Some(rw) = err.downcast_ref::<RouteWardError>() {
        let message = i18n.t(rw.i18n_key());
        return match route_ward_error_detail(rw) {
            Some(detail) if !detail.is_empty() && detail != message => {
                format!("{message}: {detail}")
            }
            _ => message,
        };
    }
    if let Some(IpcCallError::Transport(_)) = err.downcast_ref::<IpcCallError>() {
        return i18n.t(routeward_core::error::ERR_KEY_DAEMON_DISCONNECTED);
    }
    err.to_string()
}

/// Initializes logging once the arguments are known. The MSI custom actions (`purge-data` and
/// `cleanup --all-users`) run as SYSTEM and their log is the only diagnostic, so they default to
/// INFO when `RUST_LOG` is unset; every other command keeps the stock behaviour.
fn init_logging(command: &Commands) {
    let verbose_default = matches!(
        command,
        Commands::PurgeData
            | Commands::MigrateUpgradeState { .. }
            | Commands::Cleanup {
                all_users: true,
                ..
            }
    );
    let builder = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::stderr().is_terminal());
    if verbose_default {
        let filter = tracing_subscriber::EnvFilter::builder()
            .with_default_directive(tracing::level_filters::LevelFilter::INFO.into())
            .from_env_lossy();
        builder.with_env_filter(filter).init();
    } else {
        let filter = tracing_subscriber::EnvFilter::builder()
            .with_default_directive(tracing::level_filters::LevelFilter::ERROR.into())
            .from_env_lossy();
        builder.with_env_filter(filter).init();
    }
}

fn run_cli(args: CliArgs, locale: String) -> Result<(), Box<dyn std::error::Error>> {
    init_logging(&args.command);

    if let Commands::Service { action } = args.command {
        return handle_service_command(action, &locale);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(async_main(args))
}

fn main() -> std::process::ExitCode {
    let args = CliArgs::parse();
    let locale = args.resolved_locale();
    let i18n = I18nRegistry::new(&locale);
    match run_cli(args, locale) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{}", render_cli_error(&i18n, err.as_ref()));
            let code = err
                .downcast_ref::<RouteWardError>()
                .map_or(routeward_core::error::DAEMON_EXIT_GENERAL_ERROR, |rw| {
                    rw.daemon_exit_code()
                });
            std::process::ExitCode::from(code)
        }
    }
}

/// The per-user CLI log, pruned like every other log (`logRetentionDays`).
fn open_user_logger(log_dir: std::path::PathBuf, telemetry: &TelemetryConstants) -> FileLogger {
    let logger = FileLogger::new(log_dir, &telemetry.log_app_name, true);
    logger.set_retention_days(telemetry.log_retention_days);
    logger
}

async fn async_main(args: CliArgs) -> Result<(), Box<dyn std::error::Error>> {
    let locale = args.resolved_locale();
    let constants = SystemConstants::load_embedded()?;

    if let Commands::Ctl { action } = args.command {
        let user_logger = open_user_logger(
            constants.telemetry.resolve_user_log_dir(),
            &constants.telemetry,
        );
        let client = IpcClient::new(constants.ipc);
        let i18n = I18nRegistry::new(&locale);
        let render = CtlRender::for_action(&action);
        if let CtlRender::Export {
            output,
            force: false,
        } = &render
        {
            // Refuse before asking the daemon for a bundle that could not be saved.
            if output.exists() {
                return Err(ctl_reports::export_exists_message(&i18n, output).into());
            }
        }
        let response = execute_ctl_action(&client, &user_logger, &i18n, action).await?;
        if !response.ok {
            println!("{}", serde_json::to_string_pretty(&response)?);
            let err_msg = response
                .error
                .unwrap_or_else(|| "Daemon returned error".to_string());
            return Err(err_msg.into());
        }
        if matches!(render, CtlRender::Raw) {
            println!("{}", serde_json::to_string_pretty(&response)?);
            return Ok(());
        }
        let Some(result) = response.result else {
            return Err(ctl_reports::empty_result_message(&i18n).into());
        };
        return print_ctl_result(render, result, &i18n);
    }

    if let Commands::Daemon {
        duration_secs,
        allow_sid,
    } = args.command
    {
        return run_daemon_host(
            constants,
            &locale,
            duration_secs,
            &allow_sid,
            None,
            command_line_host_kind(),
        )
        .await;
    }

    if let Commands::Recover { pause_at_end } = args.command {
        return run_recover(constants, &locale, pause_at_end).await;
    }

    if let Commands::MigrateUpgradeState { user_sid } = &args.command {
        run_migrate_upgrade_state(&constants, user_sid).await;
        return Ok(());
    }

    if matches!(args.command, Commands::PurgeData) {
        let i18n = I18nRegistry::new(&locale);
        run_purge_data(&constants, &i18n)?;
        println!("{}", i18n.t("cli.engine.purge.completed"));
        return Ok(());
    }

    if matches!(
        args.command,
        Commands::Cleanup {
            all_users: true,
            ..
        }
    ) {
        let i18n = I18nRegistry::new(&locale);
        run_cleanup_all_users(&constants, &i18n)?;
        println!("{}", i18n.t("cli.engine.cleanup.all_users_completed"));
        return Ok(());
    }

    if matches!(args.command, Commands::Cleanup { user: true, .. }) {
        let i18n = I18nRegistry::new(&locale);
        run_cleanup_user(&constants)?;
        println!("{}", i18n.t("cli.engine.cleanup.user_completed"));
        return Ok(());
    }

    if matches!(args.command, Commands::Run { .. })
        && !RouteWardController::detect_admin_or_system()
    {
        let i18n = I18nRegistry::new(&locale);
        let msg = i18n.t(routeward_core::error::ERR_KEY_INTERCEPTOR_NOT_ROOT);
        return Err(RouteWardError::DaemonError {
            key: routeward_core::error::ERR_KEY_INTERCEPTOR_NOT_ROOT,
            detail: msg,
        }
        .into());
    }

    let profile = match &args.profile {
        Some(path) => ProfileConfig::load_from_path(path)?,
        None => ProfileConfig::load_embedded_default()?,
    };

    let controller = match args.command {
        Commands::Run { .. } | Commands::Cleanup { .. } => {
            RouteWardController::new(constants, profile, &locale)
        }
        _ => RouteWardController::new_user_cli(constants, profile, &locale),
    };

    match args.command {
        Commands::Run { duration_secs } => {
            let shutdown_signals = ShutdownSignals::register();
            println!("=== {} ===", controller.i18n.t("cli.engine.startup.banner"));
            controller.start_engine()?;
            let diag = controller.diagnostics();
            println!(
                "{}: {}",
                controller.i18n.t("cli.engine.startup.listening_socks"),
                diag.relay_tcp_endpoint
            );
            println!(
                "{}: {}:{}",
                controller
                    .i18n
                    .t("cli.engine.startup.listening_transparent"),
                controller.constants.network.transparent_bind_host,
                controller.constants.network.default_transparent_tcp_port
            );

            match controller.start_transparent_interceptor() {
                Ok(backend) => {
                    println!(
                        "{}: {backend}",
                        controller.i18n.t("cli.engine.startup.interception_active")
                    );
                }
                Err(err) => {
                    controller.stop_engine();
                    return Err(err.into());
                }
            }

            if let Some(secs) = duration_secs {
                println!(
                    "{}: {secs}s",
                    controller.i18n.t("cli.engine.startup.duration_limit")
                );
            }
            println!("{}", controller.i18n.t("cli.engine.startup.ready"));

            if let Some(secs) = duration_secs {
                tokio::select! {
                    _ = shutdown_signals.wait() => {},
                    _ = tokio::time::sleep(Duration::from_secs(secs)) => {},
                }
            } else {
                shutdown_signals.wait().await;
            }

            controller.stop_engine();
        }
        Commands::Check { proxy_id } => {
            println!("{}...", controller.i18n.t("cli.engine.check.testing"));
            if let Some(id) = proxy_id {
                let report = controller.test_proxy(&id).await?;
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let reports = controller.test_all_proxies().await;
                println!("{}", serde_json::to_string_pretty(&reports)?);
            }
        }
        Commands::Eval {
            process,
            host,
            port,
        } => {
            let result = controller.evaluate_rule(&ConnectionRequest {
                process_name: process,
                process_path: None,
                target_host: host,
                target_ip: None,
                target_port: port,
                protocol: TransportProtocol::Tcp,
            });
            println!(
                "{}:\n{}",
                controller.i18n.t("cli.engine.rule_eval.matched"),
                serde_json::to_string_pretty(&result)?
            );
        }
        Commands::FakeIp { domain } => {
            let allocated = controller.allocate_fake_ip(&domain);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "domain": domain,
                    "fakeIp": allocated,
                    "entries": controller.dns.list_entries()
                }))?
            );
        }
        Commands::Cleanup {
            force,
            fail_closed_on_crash,
            user: _,
            all_users: _,
        } => {
            run_cleanup(&controller, force, fail_closed_on_crash)?;
            println!("{}", controller.i18n.t("cli.engine.cleanup.completed"));
        }
        Commands::Daemon { .. }
        | Commands::Ctl { .. }
        | Commands::Service { .. }
        | Commands::Recover { .. }
        | Commands::PurgeData
        | Commands::MigrateUpgradeState { .. } => unreachable!(),
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use routeward_core::error::ERR_KEY_CLEANUP_DAEMON_ACTIVE;
    use routeward_core::ipc::DaemonIpcService;

    #[test]
    fn render_cli_error_localizes_once_and_appends_distinct_detail() {
        use routeward_core::error::{
            RouteWardError, ERR_KEY_CONFIG_LOAD, ERR_KEY_DAEMON_DISCONNECTED,
            ERR_KEY_DAEMON_NOT_ELEVATED,
        };
        use routeward_core::i18n::I18nRegistry;
        use routeward_core::ipc::IpcCallError;

        let i18n = I18nRegistry::new("en");

        // Detail equal to the localized text is not repeated.
        let same = RouteWardError::DaemonError {
            key: ERR_KEY_DAEMON_NOT_ELEVATED,
            detail: i18n.t(ERR_KEY_DAEMON_NOT_ELEVATED),
        };
        assert_eq!(
            super::render_cli_error(&i18n, &same),
            i18n.t(ERR_KEY_DAEMON_NOT_ELEVATED)
        );

        // A distinct detail follows the localized text; no "Error:" prefix, no raw key.
        let distinct = RouteWardError::ConfigError {
            key: ERR_KEY_CONFIG_LOAD,
            detail: "disk on fire".to_string(),
        };
        let rendered = super::render_cli_error(&i18n, &distinct);
        assert_eq!(
            rendered,
            format!("{}: disk on fire", i18n.t(ERR_KEY_CONFIG_LOAD))
        );
        assert!(!rendered.starts_with("Error:"));

        // An empty detail leaves the localized text alone.
        let empty = RouteWardError::ConfigError {
            key: ERR_KEY_CONFIG_LOAD,
            detail: String::new(),
        };
        assert_eq!(
            super::render_cli_error(&i18n, &empty),
            i18n.t(ERR_KEY_CONFIG_LOAD)
        );

        // A transport failure shows the disconnected text, not the raw OS detail.
        let transport = IpcCallError::Transport("os error 2".to_string());
        assert_eq!(
            super::render_cli_error(&i18n, &transport),
            i18n.t(ERR_KEY_DAEMON_DISCONNECTED)
        );

        // Anything else is shown as is.
        let remote = IpcCallError::Protocol("bad reply".to_string());
        assert_eq!(super::render_cli_error(&i18n, &remote), "bad reply");
    }

    #[test]
    fn the_user_cli_log_prunes_files_past_the_retention() {
        let dir = std::env::temp_dir().join(format!(
            "routeward_cli_retention_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let constants = SystemConstants::load_embedded().expect("constants");
        let old = dir.join(routeward_core::logger::log_file_name(
            &constants.telemetry.log_app_name,
            "20200101",
        ));
        std::fs::write(&old, "old").expect("old log");
        let logger = open_user_logger(dir.clone(), &constants.telemetry);
        logger.log(routeward_core::telemetry::LogLevel::Info, "Test", "today");
        assert!(!old.exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn cleanup_refused_when_test_daemon_listens_and_accepted_with_force() {
        let mut constants = SystemConstants::load_embedded().expect("SystemConstants");
        let unique_id = routeward_core::ipc::generate_ephemeral_token();
        constants.ipc.windows_pipe_name = format!(r"\\.\pipe\routeward-cleanup-test-{unique_id}");
        let temp_sock = std::env::temp_dir().join(format!("routeward-cleanup-{unique_id}.sock"));
        constants.ipc.unix_socket_path = temp_sock.to_string_lossy().into_owned();
        constants.network.default_transparent_tcp_port = 59998;
        constants.network.linux_nft_binary = "true".to_string();

        let mut profile = ProfileConfig::load_embedded_default().expect("Default profile");
        profile.enable_logging = false;

        let daemon_ctrl = RouteWardController::new(constants.clone(), profile.clone(), "en");
        let service =
            DaemonIpcService::bind_for_test(daemon_ctrl.clone()).expect("bind test daemon");
        let daemon_task = tokio::spawn(async move {
            let _ = service.run_accept_loop().await;
        });

        let cleanup_ctrl = RouteWardController::new(constants.clone(), profile, "en");

        // 1. Without --force, cleanup must be refused while the daemon is listening
        let refused = cleanup_ctrl.cleanup_orphaned_rules(false);
        match refused {
            Err(RouteWardError::DaemonError { key, .. }) => {
                assert_eq!(key, ERR_KEY_CLEANUP_DAEMON_ACTIVE);
            }
            other => panic!("Expected ERR_KEY_CLEANUP_DAEMON_ACTIVE, got {other:?}"),
        }

        // 2. With --force (force = true), cleanup must be accepted
        cleanup_ctrl
            .cleanup_orphaned_rules(true)
            .expect("cleanup with --force should succeed while daemon is active");

        daemon_task.abort();
    }
}
