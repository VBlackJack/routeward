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

use crate::cli_args::ServiceCommands;
use routeward_core::config::security::load_or_init_secure_daemon_profile;
use routeward_core::config::SystemConstants;
use routeward_core::error::{RouteWardError, ERR_KEY_DAEMON_NOT_ELEVATED};
use routeward_core::i18n::I18nRegistry;
use routeward_core::interceptor::{DaemonHostKind, RouteWardController};
use routeward_core::ipc::{wait_for_shutdown_signal, DaemonIpcService};
use routeward_core::pac::PacGenerator;
use routeward_core::system::windows_service::{
    install_windows_service, query_windows_service_status, restore_windows_service,
    run_windows_service_dispatcher, start_windows_service, stop_windows_service,
    uninstall_windows_service,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Set by systemd in the environment of the processes it starts.
const SYSTEMD_INVOCATION_ENV: &str = "INVOCATION_ID";

/// Kind of a daemon started by the `daemon` command; the Windows service has its own entry.
pub(crate) fn command_line_host_kind() -> DaemonHostKind {
    host_kind_for(
        cfg!(target_os = "linux"),
        std::env::var_os(SYSTEMD_INVOCATION_ENV).is_some(),
    )
}

fn host_kind_for(linux: bool, started_by_systemd: bool) -> DaemonHostKind {
    if linux && started_by_systemd {
        DaemonHostKind::Service
    } else {
        DaemonHostKind::Process
    }
}

pub(crate) struct ShutdownSignals {
    #[cfg(unix)]
    sigterm: Option<tokio::signal::unix::Signal>,
    #[cfg(unix)]
    sigint: Option<tokio::signal::unix::Signal>,
}

impl ShutdownSignals {
    pub(crate) fn register() -> Self {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            Self {
                sigterm: signal(SignalKind::terminate()).ok(),
                sigint: signal(SignalKind::interrupt()).ok(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    pub(crate) async fn wait(#[cfg_attr(not(unix), allow(unused_mut))] mut self) {
        #[cfg(unix)]
        {
            match (&mut self.sigterm, &mut self.sigint) {
                (Some(term), Some(intr)) => {
                    tokio::select! {
                        _ = term.recv() => {},
                        _ = intr.recv() => {},
                    }
                    return;
                }
                (Some(term), None) => {
                    let _ = term.recv().await;
                    return;
                }
                _ => {}
            }
        }
        let _ = tokio::signal::ctrl_c().await;
    }
}

pub(crate) async fn run_daemon_host(
    constants: SystemConstants,
    locale: &str,
    duration_secs: Option<u64>,
    allowed_sids: &[String],
    mut external_shutdown: Option<watch::Receiver<bool>>,
    host_kind: DaemonHostKind,
) -> Result<(), Box<dyn std::error::Error>> {
    let i18n = I18nRegistry::new(locale);
    if !RouteWardController::detect_admin_or_system() {
        return Err(RouteWardError::DaemonError {
            key: ERR_KEY_DAEMON_NOT_ELEVATED,
            detail: i18n.t(ERR_KEY_DAEMON_NOT_ELEVATED),
        }
        .into());
    }

    let fixed_profile_path = constants.ipc.resolve_daemon_profile_path()?;
    let profile = match load_or_init_secure_daemon_profile(&fixed_profile_path) {
        Ok(prof) => prof,
        Err(err) => return Err(err.into()),
    };

    let controller =
        RouteWardController::new_daemon(constants, profile, locale).with_daemon_host(host_kind);

    let service = match DaemonIpcService::bind_with_allowed_sids(controller.clone(), allowed_sids) {
        Ok(svc) => svc,
        Err(err) => return Err(err.into()),
    };

    let _ = controller.cleanup_orphaned_rules(true);
    println!("=== {} ===", controller.i18n.t("cli.engine.daemon.banner"));
    println!("{}", controller.i18n.t("cli.engine.cleanup.completed"));
    #[cfg(unix)]
    let ipc_endpoint = controller.constants.ipc.unix_socket_path.clone();
    #[cfg(windows)]
    let ipc_endpoint = controller.constants.ipc.windows_pipe_name.clone();
    println!(
        "{}: {ipc_endpoint}",
        controller.i18n.t("cli.engine.daemon.listening_ipc")
    );

    let (local_shutdown_tx, accept_shutdown) = watch::channel(false);
    // Re-applies the protection the user left on (or a pause that is still running). A failure
    // is logged and shown in the diagnostics; it never stops the daemon.
    controller.apply_persisted_protection();
    let pac_shutdown = local_shutdown_tx.subscribe();
    let mut accept_handle = tokio::spawn(async move {
        let _ = service.run_accept_loop_until(accept_shutdown).await;
    });
    let mut pac_handle =
        PacGenerator::spawn_pac_http_server(Arc::new(controller.clone()), pac_shutdown);

    let wait_signals = ShutdownSignals::register();
    let external_wait = async {
        match external_shutdown.as_mut() {
            Some(rx) => wait_for_shutdown_signal(rx).await,
            None => std::future::pending::<()>().await,
        }
    };
    if let Some(secs) = duration_secs {
        tokio::select! {
            _ = wait_signals.wait() => {},
            _ = external_wait => {},
            _ = tokio::time::sleep(Duration::from_secs(secs)) => {},
        }
    } else {
        tokio::select! {
            _ = wait_signals.wait() => {},
            _ = external_wait => {},
        }
    }

    let _ = local_shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), &mut accept_handle).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), &mut pac_handle).await;
    // No retry of the automatic start may bring the engine back after this stop.
    controller.shutdown_auto_start();
    if controller.is_running() {
        controller.stop_engine();
    }
    Ok(())
}

pub(crate) fn handle_service_command(
    action: ServiceCommands,
    locale: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let i18n = I18nRegistry::new(locale);
    match action {
        ServiceCommands::Run { allow_sid } => {
            run_windows_service_dispatcher(
                locale.to_string(),
                allow_sid,
                Box::new(|svc_locale, sids, shutdown_notify| {
                    let rt = tokio::runtime::Builder::new_multi_thread()
                        .enable_all()
                        .build()
                        .map_err(|err| RouteWardError::DaemonError {
                            key: routeward_core::error::ERR_KEY_DAEMON_IPC_ERROR,
                            detail: format!(
                                "Failed to construct Tokio runtime for SCM service: {err}"
                            ),
                        })?;
                    let constants = SystemConstants::load_embedded()?;
                    rt.block_on(async move {
                        run_daemon_host(
                            constants,
                            &svc_locale,
                            None,
                            &sids,
                            Some(shutdown_notify),
                            DaemonHostKind::Service,
                        )
                        .await
                        .map_err(|err| RouteWardError::DaemonError {
                            key: routeward_core::error::ERR_KEY_DAEMON_IPC_ERROR,
                            detail: err.to_string(),
                        })
                    })
                }),
            )?;
            Ok(())
        }
        ServiceCommands::Install {
            bin_path,
            #[cfg_attr(not(windows), allow(unused_mut))]
            mut allow_sid,
            allow_current_user,
            demand_start,
            start,
        } => {
            if allow_current_user {
                #[cfg(windows)]
                {
                    let current_sid = routeward_core::ipc::transport::current_user_sid_string()?;
                    allow_sid.push(current_sid);
                }
            }
            let exe_str = bin_path.as_ref().map(|p| p.to_string_lossy().into_owned());
            let mut status =
                install_windows_service(exe_str.as_deref(), &allow_sid, !demand_start)?;
            eprintln!("{}", i18n.t("cli.engine.service.installed"));
            if start {
                status = start_windows_service()?;
                eprintln!("{}", i18n.t("cli.engine.service.started"));
            }
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        ServiceCommands::Restore {
            start,
            demand_start,
            image_path,
        } => {
            let status = restore_windows_service(&image_path, demand_start, start)?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            eprintln!("{}", i18n.t("cli.engine.service.installed"));
            Ok(())
        }
        ServiceCommands::Uninstall => {
            uninstall_windows_service()?;
            let status = query_windows_service_status()?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            eprintln!("{}", i18n.t("cli.engine.service.uninstalled"));
            Ok(())
        }
        ServiceCommands::Start => {
            let status = start_windows_service()?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            eprintln!("{}", i18n.t("cli.engine.service.started"));
            Ok(())
        }
        ServiceCommands::Stop => {
            let status = stop_windows_service()?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            eprintln!("{}", i18n.t("cli.engine.service.stopped"));
            Ok(())
        }
        ServiceCommands::Status => {
            let status = query_windows_service_status()?;
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_systemd_start_on_linux_counts_as_a_service() {
        assert_eq!(host_kind_for(true, true), DaemonHostKind::Service);
        assert_eq!(host_kind_for(true, false), DaemonHostKind::Process);
        assert_eq!(host_kind_for(false, true), DaemonHostKind::Process);
    }
}
