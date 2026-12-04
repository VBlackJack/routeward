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

use crate::cli_args::CtlCommands;
use crate::ctl_reports;
use routeward_core::config::{ProfileConfig, ProxyNode, RoutingRule, SystemConstants};
use routeward_core::diagnostics::logs::LogQuerySource;
use routeward_core::error::{
    RouteWardError, RouteWardResult, ERR_KEY_CONFIG_JSON, ERR_KEY_CONFIG_LOAD,
};
use routeward_core::i18n::I18nRegistry;
use routeward_core::ipc::protocol::IpcCommand;
use routeward_core::ipc::IpcClient;
use routeward_core::logger::FileLogger;
use routeward_core::telemetry::LogLevel;
use std::path::PathBuf;

const COMPONENT_CLI_CTL: &str = "CliCtl";

fn parse_json_payload<T: serde::de::DeserializeOwned>(
    entity_label: &str,
    json: Option<String>,
    json_file: Option<PathBuf>,
) -> RouteWardResult<T> {
    if let Some(path) = json_file {
        let raw_content =
            std::fs::read_to_string(&path).map_err(|err| RouteWardError::ConfigError {
                key: ERR_KEY_CONFIG_LOAD,
                detail: format!(
                    "Cannot read {entity_label} JSON file '{}': {err}",
                    path.display()
                ),
            })?;
        let without_bom = raw_content.strip_prefix('\u{feff}').unwrap_or(&raw_content);
        serde_json::from_str::<T>(without_bom).map_err(|err| RouteWardError::ConfigError {
            key: ERR_KEY_CONFIG_JSON,
            detail: format!(
                "Invalid {entity_label} JSON in file '{}': {err}",
                path.display()
            ),
        })
    } else if let Some(raw_inline) = json {
        let without_bom = raw_inline.strip_prefix('\u{feff}').unwrap_or(&raw_inline);
        serde_json::from_str::<T>(without_bom).map_err(|err| RouteWardError::ConfigError {
            key: ERR_KEY_CONFIG_JSON,
            detail: format!("Invalid inline {entity_label} JSON: {err}"),
        })
    } else {
        Err(RouteWardError::ConfigError {
            key: ERR_KEY_CONFIG_JSON,
            detail: "Either --json or --json-file must be provided".to_string(),
        })
    }
}

fn ctl_action_label(action: &CtlCommands) -> &'static str {
    match action {
        CtlCommands::Status => "status",
        CtlCommands::State => "state",
        CtlCommands::Start => "start",
        CtlCommands::Stop => "stop",
        CtlCommands::Pause { .. } => "pause",
        CtlCommands::Connections => "connections",
        CtlCommands::Logs { .. } => "logs",
        CtlCommands::Blocked { .. } => "blocked",
        CtlCommands::Diagnose { .. } => "diagnose",
        CtlCommands::ExportDiagnostics { .. } => "export-diagnostics",
        CtlCommands::FakeIps => "fake-ips",
        CtlCommands::FlushFakeIps => "flush-fake-ips",
        CtlCommands::UpsertRule { .. } => "upsert-rule",
        CtlCommands::RemoveRule { .. } => "remove-rule",
        CtlCommands::UpsertProxy { .. } => "upsert-proxy",
        CtlCommands::RemoveProxy { .. } => "remove-proxy",
        CtlCommands::TerminateConnection { .. } => "terminate-connection",
        CtlCommands::ReplaceProfile { .. } => "replace-profile",
    }
}

/// Milliseconds since the Unix epoch.
fn epoch_ms_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// How the answer of a ctl command is printed.
pub(crate) enum CtlRender {
    /// The daemon answer as pretty JSON.
    Raw,
    Logs,
    Blocked,
    Diagnose,
    Export {
        output: PathBuf,
        force: bool,
    },
}

impl CtlRender {
    pub(crate) fn for_action(action: &CtlCommands) -> Self {
        match action {
            CtlCommands::Logs {
                level: None,
                component,
                grep: None,
                pid: None,
                since: None,
                file: None,
                limit: None,
            } if component.is_empty() => Self::Raw,
            CtlCommands::Logs { .. } => Self::Logs,
            CtlCommands::Blocked { json: false, .. } => Self::Blocked,
            CtlCommands::Diagnose { json: false } => Self::Diagnose,
            CtlCommands::ExportDiagnostics { output, force, .. } => Self::Export {
                output: output.clone(),
                force: *force,
            },
            _ => Self::Raw,
        }
    }
}

/// Prints the answer of a successful ctl command; the export is written to its file.
pub(crate) fn print_ctl_result(
    render: CtlRender,
    result: serde_json::Value,
    i18n: &I18nRegistry,
) -> Result<(), Box<dyn std::error::Error>> {
    match render {
        CtlRender::Raw => {}
        CtlRender::Logs => {
            let response = serde_json::from_value(result)?;
            print!("{}", ctl_reports::format_logs(i18n, &response));
        }
        CtlRender::Blocked => {
            let response = serde_json::from_value(result)?;
            print!("{}", ctl_reports::format_blocked(i18n, &response));
        }
        CtlRender::Diagnose => {
            let response = serde_json::from_value(result)?;
            print!("{}", ctl_reports::format_findings(i18n, &response));
        }
        CtlRender::Export { output, force } => {
            match ctl_reports::write_export(&output, &result, force) {
                Ok(()) => print!("{}", ctl_reports::export_summary(i18n, &output, &result)),
                Err(ctl_reports::ExportError::Exists) => {
                    return Err(ctl_reports::export_exists_message(i18n, &output).into());
                }
                Err(ctl_reports::ExportError::Io(err)) => return Err(err.into()),
            }
        }
    }
    Ok(())
}

fn ctl_action_into_ipc(
    action: CtlCommands,
    i18n: &I18nRegistry,
) -> Result<(&'static str, IpcCommand), Box<dyn std::error::Error>> {
    let label = ctl_action_label(&action);
    let ipc_cmd = match action {
        CtlCommands::Status => IpcCommand::GetDiagnostics,
        CtlCommands::State => IpcCommand::GetState,
        CtlCommands::Start => IpcCommand::ToggleEngine { start: true },
        CtlCommands::Stop => IpcCommand::ToggleEngine { start: false },
        CtlCommands::Pause { seconds } => IpcCommand::PauseEngine {
            duration_secs: seconds,
        },
        CtlCommands::Connections => IpcCommand::ListConnections,
        CtlCommands::Logs {
            level,
            component,
            grep,
            pid,
            since,
            file,
            limit,
        } => {
            let unfiltered = level.is_none()
                && component.is_empty()
                && grep.is_none()
                && pid.is_none()
                && since.is_none()
                && file.is_none()
                && limit.is_none();
            if unfiltered {
                IpcCommand::ListLogs
            } else {
                let min_level = level
                    .as_deref()
                    .map(|raw| ctl_reports::parse_level(i18n, raw))
                    .transpose()?;
                let age = since
                    .as_deref()
                    .map(|raw| ctl_reports::parse_since(i18n, raw))
                    .transpose()?;
                IpcCommand::QueryLogs {
                    source: match file {
                        Some(date) => LogQuerySource::DaemonFile { date },
                        None => LogQuerySource::Memory,
                    },
                    min_level,
                    components: component,
                    text: grep,
                    pid,
                    connection_id: None,
                    since: age.map(|age| epoch_ms_now().saturating_sub(age.as_millis() as i64)),
                    until: None,
                    limit: limit.unwrap_or(ctl_reports::DEFAULT_LOG_LIMIT),
                    cursor: None,
                }
            }
        }
        CtlCommands::Blocked { limit, .. } => IpcCommand::ListBlocked { since: None, limit },
        CtlCommands::Diagnose { .. } => IpcCommand::Analyze,
        CtlCommands::ExportDiagnostics {
            no_logs,
            no_profile,
            no_connections,
            mask_domains,
            log_days,
            ..
        } => IpcCommand::CollectDiagnostics {
            log_days: if no_logs {
                0
            } else {
                match log_days {
                    Some(days) => days,
                    None => {
                        SystemConstants::load_embedded()?
                            .telemetry
                            .diagnostics_default_log_days
                    }
                }
            },
            include_connections: !no_connections,
            include_profile: !no_profile,
            mask_domains,
        },
        CtlCommands::FakeIps => IpcCommand::ListFakeIps,
        CtlCommands::FlushFakeIps => IpcCommand::FlushFakeIps,
        CtlCommands::UpsertRule { json, json_file } => {
            let rule = parse_json_payload::<RoutingRule>("rule", json, json_file)?;
            IpcCommand::UpsertRule { rule }
        }
        CtlCommands::RemoveRule { id } => IpcCommand::RemoveRule { rule_id: id },
        CtlCommands::UpsertProxy { json, json_file } => {
            let node = parse_json_payload::<ProxyNode>("proxy", json, json_file)?;
            IpcCommand::UpsertProxy { node }
        }
        CtlCommands::RemoveProxy { id } => IpcCommand::RemoveProxy { proxy_id: id },
        CtlCommands::TerminateConnection { id } => {
            IpcCommand::TerminateConnection { connection_id: id }
        }
        CtlCommands::ReplaceProfile { json, json_file } => {
            let profile = parse_json_payload::<ProfileConfig>("profile", json, json_file)?;
            IpcCommand::ReplaceProfile { profile }
        }
    };
    Ok((label, ipc_cmd))
}

pub(crate) async fn execute_ctl_action(
    client: &IpcClient,
    user_logger: &FileLogger,
    i18n: &I18nRegistry,
    action: CtlCommands,
) -> Result<routeward_core::ipc::protocol::IpcResponse, Box<dyn std::error::Error>> {
    let expected_label = ctl_action_label(&action);
    let (cmd_label, ipc_cmd) = match ctl_action_into_ipc(action, i18n) {
        Ok(pair) => pair,
        Err(err) => {
            user_logger.log(
                LogLevel::Info,
                COMPONENT_CLI_CTL,
                &format!("Executed ctl command '{expected_label}': outcome=invalid_input ({err})"),
            );
            return Err(err);
        }
    };

    let response = match client.call_raw(ipc_cmd).await {
        Ok(resp) => resp,
        Err(err) => {
            user_logger.log(
                LogLevel::Info,
                COMPONENT_CLI_CTL,
                &format!("Executed ctl command '{cmd_label}': outcome=ipc_error ({err})"),
            );
            return Err(err.into());
        }
    };

    if response.ok {
        user_logger.log(
            LogLevel::Info,
            COMPONENT_CLI_CTL,
            &format!("Executed ctl command '{cmd_label}': outcome=success"),
        );
    } else {
        let err_msg = response
            .error
            .clone()
            .unwrap_or_else(|| "Daemon returned error".to_string());
        user_logger.log(
            LogLevel::Info,
            COMPONENT_CLI_CTL,
            &format!("Executed ctl command '{cmd_label}': outcome=daemon_error ({err_msg})"),
        );
    }

    Ok(response)
}

#[cfg(test)]
mod tests;
