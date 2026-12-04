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

#[test]
fn locale_resolution_prefers_the_explicit_value_over_the_os() {
    assert_eq!(super::resolve_locale(Some("en"), || "fr"), "en");
    assert_eq!(super::resolve_locale(None, || "fr"), "fr");
}

#[test]
fn locale_resolution_normalises_os_style_and_blank_values() {
    assert_eq!(super::resolve_locale(Some("fr_FR.UTF-8"), || "en"), "fr");
    assert_eq!(super::resolve_locale(Some(" fr-CA "), || "en"), "fr");
    assert_eq!(super::resolve_locale(Some("de"), || "fr"), "en");
    assert_eq!(super::resolve_locale(Some(""), || "fr"), "fr");
    assert_eq!(super::resolve_locale(Some("   "), || "fr"), "fr");
}

#[test]
fn locale_flag_is_parsed_from_the_command_line() {
    let flag = CliArgs::try_parse_from(["routeward", "--locale", "fr", "ctl", "status"])
        .expect("parse --locale");
    assert_eq!(flag.locale.as_deref(), Some("fr"));
    // The flag is parsed ahead of its env fallback, so it also wins when the variable is set.
    let flag_over_env =
        CliArgs::try_parse_from(["routeward", "-l", "en", "ctl", "status"]).expect("parse -l");
    assert_eq!(flag_over_env.locale.as_deref(), Some("en"));
}

#[test]
fn cleanup_accepts_fail_closed_on_crash_flag() {
    let args =
        CliArgs::try_parse_from(["routeward", "cleanup", "--force", "--fail-closed-on-crash"])
            .expect("flag parses");
    match args.command {
        Commands::Cleanup {
            force,
            fail_closed_on_crash,
            ..
        } => assert!(force && fail_closed_on_crash),
        _ => panic!("expected cleanup"),
    }
    let plain = CliArgs::try_parse_from(["routeward", "cleanup"]).expect("plain parses");
    match plain.command {
        Commands::Cleanup {
            force,
            fail_closed_on_crash,
            user,
            all_users,
        } => assert!(!force && !fail_closed_on_crash && !user && !all_users),
        _ => panic!("expected cleanup"),
    }
}

#[test]
fn cleanup_user_flag_parses_and_excludes_the_machine_wide_flags() {
    let args = CliArgs::try_parse_from(["routeward", "cleanup", "--user"]).expect("parses");
    assert!(matches!(args.command, Commands::Cleanup { user: true, .. }));
    assert!(CliArgs::try_parse_from(["routeward", "cleanup", "--user", "--force"]).is_err());
    assert!(
        CliArgs::try_parse_from(["routeward", "cleanup", "--user", "--fail-closed-on-crash"])
            .is_err()
    );
}

#[test]
fn cleanup_all_users_flag_parses_and_excludes_the_other_modes() {
    let args = CliArgs::try_parse_from(["routeward", "cleanup", "--all-users"]).expect("parses");
    assert!(matches!(
        args.command,
        Commands::Cleanup {
            all_users: true,
            ..
        }
    ));
    for other in ["--user", "--force", "--fail-closed-on-crash"] {
        assert!(
            CliArgs::try_parse_from(["routeward", "cleanup", "--all-users", other]).is_err(),
            "--all-users must conflict with {other}"
        );
    }
}

#[test]
fn recover_parses_with_and_without_pause_at_end() {
    let plain = CliArgs::try_parse_from(["routeward", "recover"]).expect("parses");
    assert!(matches!(
        plain.command,
        Commands::Recover {
            pause_at_end: false
        }
    ));
    let paused =
        CliArgs::try_parse_from(["routeward", "recover", "--pause-at-end"]).expect("parses");
    assert!(matches!(
        paused.command,
        Commands::Recover { pause_at_end: true }
    ));
}

#[test]
fn purge_data_subcommand_parses() {
    let args = CliArgs::try_parse_from(["routeward", "purge-data"]).expect("parses");
    assert!(matches!(args.command, Commands::PurgeData));
}

#[test]
fn migrate_upgrade_state_subcommand_parses_and_is_hidden() {
    use clap::CommandFactory;
    let args = CliArgs::try_parse_from([
        "routeward",
        "migrate-upgrade-state",
        "--user-sid",
        "S-1-5-18",
    ])
    .expect("parses");
    assert!(
        matches!(&args.command, Commands::MigrateUpgradeState { user_sid } if user_sid == "S-1-5-18")
    );
    assert!(CliArgs::try_parse_from(["routeward", "migrate-upgrade-state"]).is_err());
    let cmd = CliArgs::command();
    let sub = cmd
        .find_subcommand("migrate-upgrade-state")
        .expect("registered");
    assert!(sub.is_hide_set(), "must not appear in help");
    assert!(!cmd
        .clone()
        .render_help()
        .to_string()
        .contains("migrate-upgrade-state"));
}

#[test]
fn parses_service_and_daemon_allow_sid_cli_arguments() {
    let install = CliArgs::try_parse_from([
        "routeward",
        "service",
        "install",
        "--allow-sid",
        "S-1-5-21-1-2-3-1000",
        "--demand-start",
    ])
    .expect("parse service install");
    match install.command {
        Commands::Service {
            action:
                ServiceCommands::Install {
                    bin_path,
                    allow_sid,
                    allow_current_user,
                    demand_start,
                    start,
                },
        } => {
            assert!(bin_path.is_none());
            assert_eq!(allow_sid, vec!["S-1-5-21-1-2-3-1000".to_string()]);
            assert!(!allow_current_user);
            assert!(demand_start);
            assert!(!start, "install must not start the service unless asked");
        }
        _ => panic!("unexpected parsed command"),
    }

    let install_start = CliArgs::try_parse_from([
        "routeward",
        "service",
        "install",
        "--allow-sid",
        "S-1-5-21-1-2-3-1000",
        "--start",
    ])
    .expect("parse service install --start");
    match install_start.command {
        Commands::Service {
            action:
                ServiceCommands::Install {
                    allow_sid,
                    demand_start,
                    start,
                    ..
                },
        } => {
            assert_eq!(allow_sid, vec!["S-1-5-21-1-2-3-1000".to_string()]);
            assert!(!demand_start);
            assert!(start);
        }
        _ => panic!("unexpected parsed command"),
    }

    let status =
        CliArgs::try_parse_from(["routeward", "service", "status"]).expect("parse service status");
    assert!(matches!(
        status.command,
        Commands::Service {
            action: ServiceCommands::Status
        }
    ));

    let run = CliArgs::try_parse_from([
        "routeward",
        "service",
        "run",
        "--allow-sid",
        "S-1-5-21-1-2-3-1001",
    ])
    .expect("parse service run");
    match run.command {
        Commands::Service {
            action: ServiceCommands::Run { allow_sid },
        } => {
            assert_eq!(allow_sid, vec!["S-1-5-21-1-2-3-1001".to_string()]);
        }
        _ => panic!("unexpected parsed command"),
    }

    let restore = CliArgs::try_parse_from([
        "routeward",
        "service",
        "restore",
        "--start",
        "--",
        r"C:\Program Files\RouteWard\routeward.exe",
        "service",
        "run",
        "--allow-sid",
        "S-1-5-21-1-2-3-1001",
    ])
    .expect("parse service restore");
    match restore.command {
        Commands::Service {
            action:
                ServiceCommands::Restore {
                    start,
                    demand_start,
                    image_path,
                },
        } => {
            assert!(start);
            assert!(!demand_start);
            assert_eq!(
                image_path,
                vec![
                    r"C:\Program Files\RouteWard\routeward.exe".to_string(),
                    "service".to_string(),
                    "run".to_string(),
                    "--allow-sid".to_string(),
                    "S-1-5-21-1-2-3-1001".to_string(),
                ]
            );
        }
        _ => panic!("unexpected parsed command"),
    }
    assert!(
        CliArgs::try_parse_from(["routeward", "service", "restore", "--start"]).is_err(),
        "restore without image path args must be rejected"
    );

    let daemon = CliArgs::try_parse_from([
        "routeward",
        "daemon",
        "--locale",
        "en",
        "--allow-sid",
        "S-1-5-21-1-2-3-1002",
    ])
    .expect("parse daemon --locale --allow-sid");
    assert_eq!(daemon.locale.as_deref(), Some("en"));
    match daemon.command {
        Commands::Daemon {
            duration_secs,
            allow_sid,
        } => {
            assert!(duration_secs.is_none());
            assert_eq!(allow_sid, vec!["S-1-5-21-1-2-3-1002".to_string()]);
        }
        _ => panic!("unexpected parsed command"),
    }
}
