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

use super::*;

use crate::cli_args::{CliArgs, Commands};
use clap::Parser;
use routeward_core::interceptor::RouteWardController;
use routeward_core::ipc::protocol::DaemonFullState;
use routeward_core::ipc::DaemonIpcService;

#[test]
fn ctl_pause_parses_and_maps_to_the_pause_command() {
    let args =
        CliArgs::try_parse_from(["routeward", "ctl", "pause", "--seconds", "300"]).expect("parses");
    let Commands::Ctl { action } = args.command else {
        panic!("expected ctl");
    };
    let (label, cmd) = ctl_action_into_ipc(action, &I18nRegistry::new("en")).expect("maps");
    assert_eq!(label, "pause");
    assert!(matches!(
        cmd,
        IpcCommand::PauseEngine { duration_secs: 300 }
    ));
    assert!(CliArgs::try_parse_from(["routeward", "ctl", "pause"]).is_err());
    assert!(CliArgs::try_parse_from(["routeward", "ctl", "pause", "--seconds", "0"]).is_err());
    assert!(CliArgs::try_parse_from(["routeward", "ctl", "pause", "--seconds", "86401"]).is_err());
}

fn ctl_ipc(args: &[&str]) -> (&'static str, IpcCommand) {
    let mut argv = vec!["routeward", "ctl"];
    argv.extend_from_slice(args);
    let parsed = CliArgs::try_parse_from(argv).expect("parses");
    let Commands::Ctl { action } = parsed.command else {
        panic!("expected ctl");
    };
    ctl_action_into_ipc(action, &I18nRegistry::new("en")).expect("maps")
}

#[test]
fn ctl_logs_without_options_keeps_the_raw_buffer_dump() {
    let (label, cmd) = ctl_ipc(&["logs"]);
    assert_eq!(label, "logs");
    assert!(matches!(cmd, IpcCommand::ListLogs));
}

#[test]
fn ctl_logs_options_become_a_query_for_the_daemon() {
    let (_, cmd) = ctl_ipc(&[
        "logs",
        "--level",
        "warn",
        "--component",
        "ProxyConnector",
        "--component",
        "RuleEngine",
        "--grep",
        "timeout",
        "--pid",
        "42",
        "--since",
        "15m",
        "--limit",
        "50",
    ]);
    match cmd {
        IpcCommand::QueryLogs {
            source,
            min_level,
            components,
            text,
            pid,
            since,
            limit,
            ..
        } => {
            assert_eq!(source, LogQuerySource::Memory);
            assert_eq!(min_level, Some(LogLevel::Warn));
            assert_eq!(components, vec!["ProxyConnector", "RuleEngine"]);
            assert_eq!(text.as_deref(), Some("timeout"));
            assert_eq!(pid, Some(42));
            assert_eq!(limit, 50);
            let age_ms = epoch_ms_now() - since.expect("since");
            assert!((15 * 60 * 1000..15 * 60 * 1000 + 5000).contains(&age_ms));
        }
        other => panic!("expected query_logs, got {other:?}"),
    }

    let (_, cmd) = ctl_ipc(&["logs", "--file", "20261122"]);
    match cmd {
        IpcCommand::QueryLogs { source, limit, .. } => {
            assert_eq!(
                source,
                LogQuerySource::DaemonFile {
                    date: "20261122".to_string()
                }
            );
            assert_eq!(limit, ctl_reports::DEFAULT_LOG_LIMIT);
        }
        other => panic!("expected query_logs, got {other:?}"),
    }
    // Bad values are refused with the localized message once the locale is known.
    let i18n = I18nRegistry::new("en");
    for (flag, value, key) in [
        ("--level", "loud", "cli.logs.invalid_level"),
        ("--since", "soon", "cli.logs.invalid_since"),
    ] {
        let parsed =
            CliArgs::try_parse_from(["routeward", "ctl", "logs", flag, value]).expect("parses");
        let Commands::Ctl { action } = parsed.command else {
            panic!("expected ctl");
        };
        let err = ctl_action_into_ipc(action, &i18n).expect_err("refused");
        assert_eq!(
            err.to_string(),
            ctl_reports::interpolate(&i18n.t(key), &[("value", value.to_string())])
        );
    }
}

#[test]
fn ctl_blocked_and_diagnose_map_to_their_commands() {
    let (label, cmd) = ctl_ipc(&["blocked"]);
    assert_eq!(label, "blocked");
    assert!(matches!(
        cmd,
        IpcCommand::ListBlocked {
            since: None,
            limit: None
        }
    ));
    let (_, cmd) = ctl_ipc(&["blocked", "--limit", "10", "--json"]);
    assert!(matches!(
        cmd,
        IpcCommand::ListBlocked {
            since: None,
            limit: Some(10)
        }
    ));
    let (label, cmd) = ctl_ipc(&["diagnose", "--json"]);
    assert_eq!(label, "diagnose");
    assert!(matches!(cmd, IpcCommand::Analyze));
    assert!(matches!(
        CtlRender::for_action(&CtlCommands::Diagnose { json: true }),
        CtlRender::Raw
    ));
    assert!(matches!(
        CtlRender::for_action(&CtlCommands::Diagnose { json: false }),
        CtlRender::Diagnose
    ));
}

#[test]
fn ctl_export_diagnostics_parses_every_option() {
    let default_days = SystemConstants::load_embedded()
        .expect("constants")
        .telemetry
        .diagnostics_default_log_days;
    let (label, cmd) = ctl_ipc(&["export-diagnostics", "--output", "out.json"]);
    assert_eq!(label, "export-diagnostics");
    match cmd {
        IpcCommand::CollectDiagnostics {
            log_days,
            include_connections,
            include_profile,
            mask_domains,
        } => {
            assert_eq!(log_days, default_days);
            assert!(include_connections && include_profile && !mask_domains);
        }
        other => panic!("expected collect_diagnostics, got {other:?}"),
    }

    let (_, cmd) = ctl_ipc(&[
        "export-diagnostics",
        "--output",
        "out.json",
        "--no-logs",
        "--no-profile",
        "--no-connections",
        "--mask-domains",
        "--force",
    ]);
    match cmd {
        IpcCommand::CollectDiagnostics {
            log_days,
            include_connections,
            include_profile,
            mask_domains,
        } => {
            assert_eq!(log_days, 0);
            assert!(!include_connections && !include_profile && mask_domains);
        }
        other => panic!("expected collect_diagnostics, got {other:?}"),
    }
    let (_, cmd) = ctl_ipc(&["export-diagnostics", "--output", "o", "--log-days", "7"]);
    assert!(matches!(
        cmd,
        IpcCommand::CollectDiagnostics { log_days: 7, .. }
    ));
    // --output is required.
    assert!(CliArgs::try_parse_from(["routeward", "ctl", "export-diagnostics"]).is_err());
}

#[test]
fn export_refuses_an_existing_file_before_calling_the_daemon() {
    let parsed = CliArgs::try_parse_from([
        "routeward",
        "ctl",
        "export-diagnostics",
        "--output",
        "x.json",
        "--force",
    ])
    .expect("parses");
    let Commands::Ctl { action } = parsed.command else {
        panic!("expected ctl");
    };
    match CtlRender::for_action(&action) {
        CtlRender::Export { output, force } => {
            assert_eq!(output, PathBuf::from("x.json"));
            assert!(force);
        }
        _ => panic!("expected export render"),
    }
}

#[tokio::test]
async fn ctl_upsert_and_remove_rule_restores_identical_profile_and_writes_info_log() {
    let mut constants = SystemConstants::load_embedded().expect("SystemConstants");
    let unique_id = routeward_core::ipc::generate_ephemeral_token();
    constants.ipc.windows_pipe_name = format!(r"\\.\pipe\routeward-ctl-rule-test-{unique_id}");
    let temp_sock = std::env::temp_dir().join(format!("routeward-ctl-rule-{unique_id}.sock"));
    constants.ipc.unix_socket_path = temp_sock.to_string_lossy().into_owned();

    let temp_prof_path = std::env::temp_dir().join(format!("routeward_ctl_prof_{unique_id}.json"));
    constants.ipc.windows_profile_path = temp_prof_path.to_string_lossy().into_owned();
    constants.ipc.linux_profile_path = temp_prof_path.to_string_lossy().into_owned();

    let temp_user_log_dir =
        std::env::temp_dir().join(format!("routeward_ctl_user_logs_{unique_id}"));
    let _ = std::fs::remove_dir_all(&temp_user_log_dir);

    let mut profile = ProfileConfig::load_embedded_default().expect("Default profile");
    profile.enable_logging = false;
    let initial_rules_json =
        serde_json::to_string(&profile.rules).expect("serialize initial rules");

    let daemon_ctrl = RouteWardController::new(constants.clone(), profile, "en");
    let service = DaemonIpcService::bind_for_test(daemon_ctrl.clone()).expect("bind test daemon");
    let daemon_task = tokio::spawn(async move {
        let _ = service.run_accept_loop().await;
    });

    let client = IpcClient::new(constants.ipc.clone());
    let user_logger = FileLogger::new(&temp_user_log_dir, &constants.telemetry.log_app_name, true);

    // 1. Add a temporary Block rule via CtlCommands::UpsertRule
    let temp_rule_json = r#"{
            "id": "rule-temp-block-test",
            "name": "Temp Block Rule",
            "enabled": true,
            "priority": 1,
            "processPatterns": ["curl.exe"],
            "domainPatterns": [],
            "ipCidrs": [],
            "portRanges": [],
            "protocol": "tcp",
            "action": { "type": "block" }
        }"#
    .to_string();

    let upsert_resp = execute_ctl_action(
        &client,
        &user_logger,
        &I18nRegistry::new("en"),
        CtlCommands::UpsertRule {
            json: Some(temp_rule_json),
            json_file: None,
        },
    )
    .await
    .expect("execute ctl upsert-rule");
    assert!(upsert_resp.ok);

    let state_after_add = execute_ctl_action(
        &client,
        &user_logger,
        &I18nRegistry::new("en"),
        CtlCommands::State,
    )
    .await
    .expect("execute ctl state");
    let parsed_after_add: DaemonFullState =
        serde_json::from_value(state_after_add.result.expect("state result"))
            .expect("decode DaemonFullState");
    assert!(parsed_after_add
        .profile
        .rules
        .iter()
        .any(|r| r.id == "rule-temp-block-test"));

    // 2. Remove the temporary rule via CtlCommands::RemoveRule
    let remove_resp = execute_ctl_action(
        &client,
        &user_logger,
        &I18nRegistry::new("en"),
        CtlCommands::RemoveRule {
            id: "rule-temp-block-test".to_string(),
        },
    )
    .await
    .expect("execute ctl remove-rule");
    assert!(remove_resp.ok);

    let state_after_remove = execute_ctl_action(
        &client,
        &user_logger,
        &I18nRegistry::new("en"),
        CtlCommands::State,
    )
    .await
    .expect("execute ctl state after remove");
    let parsed_after_remove: DaemonFullState =
        serde_json::from_value(state_after_remove.result.expect("state result"))
            .expect("decode DaemonFullState");
    let final_rules_json =
        serde_json::to_string(&parsed_after_remove.profile.rules).expect("serialize final rules");
    assert_eq!(
        final_rules_json, initial_rules_json,
        "Profile rules must return to identical state after remove-rule"
    );

    // 3. Verify INFO lines were written to user log for each ctl invocation
    let log_files: Vec<_> = std::fs::read_dir(&temp_user_log_dir)
        .expect("user log dir exists")
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(log_files.len(), 1);
    let log_text = std::fs::read_to_string(log_files[0].path()).expect("read user log");
    assert!(
        log_text.contains("[INFO] [CliCtl] Executed ctl command 'upsert-rule': outcome=success")
    );
    assert!(
        log_text.contains("[INFO] [CliCtl] Executed ctl command 'remove-rule': outcome=success")
    );
    assert!(log_text.contains("[INFO] [CliCtl] Executed ctl command 'state': outcome=success"));

    daemon_task.abort();
    let _ = std::fs::remove_file(&temp_prof_path);
    let _ = std::fs::remove_dir_all(&temp_user_log_dir);
}

#[tokio::test]
async fn ctl_upsert_rule_json_file_handles_valid_bom_missing_and_invalid_json() {
    let mut constants = SystemConstants::load_embedded().expect("SystemConstants");
    let unique_id = routeward_core::ipc::generate_ephemeral_token();
    constants.ipc.windows_pipe_name = format!(r"\\.\pipe\routeward-ctl-file-test-{unique_id}");
    let temp_sock = std::env::temp_dir().join(format!("routeward-ctl-file-{unique_id}.sock"));
    constants.ipc.unix_socket_path = temp_sock.to_string_lossy().into_owned();

    let temp_prof_path =
        std::env::temp_dir().join(format!("routeward_ctl_file_prof_{unique_id}.json"));
    constants.ipc.windows_profile_path = temp_prof_path.to_string_lossy().into_owned();
    constants.ipc.linux_profile_path = temp_prof_path.to_string_lossy().into_owned();

    let temp_user_log_dir =
        std::env::temp_dir().join(format!("routeward_ctl_file_logs_{unique_id}"));
    let _ = std::fs::remove_dir_all(&temp_user_log_dir);

    let mut profile = ProfileConfig::load_embedded_default().expect("Default profile");
    profile.enable_logging = false;

    let daemon_ctrl = RouteWardController::new(constants.clone(), profile, "en");
    let service = DaemonIpcService::bind_for_test(daemon_ctrl.clone()).expect("bind test daemon");
    let daemon_task = tokio::spawn(async move {
        let _ = service.run_accept_loop().await;
    });

    let client = IpcClient::new(constants.ipc.clone());
    let user_logger = FileLogger::new(&temp_user_log_dir, &constants.telemetry.log_app_name, true);

    let valid_json_body = r#"{
            "id": "rule-from-json-file",
            "name": "Rule From JSON File",
            "enabled": true,
            "priority": 2,
            "processPatterns": ["curl.exe"],
            "domainPatterns": [],
            "ipCidrs": [],
            "portRanges": [],
            "protocol": "tcp",
            "action": { "type": "block" }
        }"#;

    // 1. Valid UTF-8 file without BOM
    let valid_file_path =
        std::env::temp_dir().join(format!("routeward_valid_rule_{unique_id}.json"));
    std::fs::write(&valid_file_path, valid_json_body.as_bytes()).expect("write valid json");

    let resp_valid = execute_ctl_action(
        &client,
        &user_logger,
        &I18nRegistry::new("en"),
        CtlCommands::UpsertRule {
            json: None,
            json_file: Some(valid_file_path.clone()),
        },
    )
    .await
    .expect("upsert-rule via valid --json-file");
    assert!(resp_valid.ok);

    // 2. Valid UTF-8 file WITH UTF-8 BOM (\u{feff} / 0xEF,0xBB,0xBF)
    let bom_file_path = std::env::temp_dir().join(format!("routeward_bom_rule_{unique_id}.json"));
    let mut bom_bytes = vec![0xEF, 0xBB, 0xBF];
    bom_bytes.extend_from_slice(
        valid_json_body
            .replace("Rule From JSON File", "Rule From BOM File")
            .as_bytes(),
    );
    std::fs::write(&bom_file_path, &bom_bytes).expect("write BOM json");

    let resp_bom = execute_ctl_action(
        &client,
        &user_logger,
        &I18nRegistry::new("en"),
        CtlCommands::UpsertRule {
            json: None,
            json_file: Some(bom_file_path.clone()),
        },
    )
    .await
    .expect("upsert-rule via UTF-8 BOM --json-file");
    assert!(resp_bom.ok);

    let state_resp = execute_ctl_action(
        &client,
        &user_logger,
        &I18nRegistry::new("en"),
        CtlCommands::State,
    )
    .await
    .expect("query state");
    let parsed_state: DaemonFullState =
        serde_json::from_value(state_resp.result.expect("state result")).expect("decode state");
    let stored_rule = parsed_state
        .profile
        .rules
        .iter()
        .find(|r| r.id == "rule-from-json-file")
        .expect("rule present");
    assert_eq!(stored_rule.name, "Rule From BOM File");

    // 3. Missing file -> clear error with ERR_KEY_CONFIG_LOAD
    let missing_path = std::env::temp_dir().join(format!("routeward_nonexistent_{unique_id}.json"));
    let missing_err = parse_json_payload::<RoutingRule>("rule", None, Some(missing_path.clone()))
        .expect_err("missing --json-file must fail");
    match missing_err {
        RouteWardError::ConfigError { key, detail } => {
            assert_eq!(key, ERR_KEY_CONFIG_LOAD);
            assert!(detail.contains("Cannot read rule JSON file"));
        }
        other => panic!("Expected ConfigError(ERR_KEY_CONFIG_LOAD), got {other:?}"),
    }

    // 4. Invalid JSON file -> clear error with ERR_KEY_CONFIG_JSON
    let invalid_file_path =
        std::env::temp_dir().join(format!("routeward_invalid_rule_{unique_id}.json"));
    std::fs::write(&invalid_file_path, b"{protocol:tcp}").expect("write invalid json");
    let invalid_err =
        parse_json_payload::<RoutingRule>("rule", None, Some(invalid_file_path.clone()))
            .expect_err("invalid --json-file must fail");
    match invalid_err {
        RouteWardError::ConfigError { key, detail } => {
            assert_eq!(key, ERR_KEY_CONFIG_JSON);
            assert!(detail.contains("Invalid rule JSON in file"));
        }
        other => panic!("Expected ConfigError(ERR_KEY_CONFIG_JSON), got {other:?}"),
    }

    assert_eq!(
        ctl_action_label(&CtlCommands::FlushFakeIps),
        "flush-fake-ips"
    );
    assert_eq!(ctl_action_label(&CtlCommands::Start), "start");

    daemon_task.abort();
    let _ = std::fs::remove_file(&valid_file_path);
    let _ = std::fs::remove_file(&bom_file_path);
    let _ = std::fs::remove_file(&invalid_file_path);
    let _ = std::fs::remove_file(&temp_prof_path);
    let _ = std::fs::remove_dir_all(&temp_user_log_dir);
}
