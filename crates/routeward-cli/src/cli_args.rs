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

use clap::{Parser, Subcommand};
use routeward_core::i18n::{locale_from_os_name, os_default_locale};
use routeward_core::system::protection_state::MAX_PAUSE_SECS;
use std::path::PathBuf;

const DEFAULT_EVAL_PORT: u16 = 443;

/// Explicit locale (flag or `ROUTEWARD_LOCALE`) wins; otherwise the operating system language.
fn resolve_locale(explicit: Option<&str>, os_default: impl FnOnce() -> &'static str) -> String {
    explicit
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| locale_from_os_name(value).to_string())
        .unwrap_or_else(|| os_default().to_string())
}

#[derive(Parser)]
#[command(name = "routeward", version, about)]
pub(crate) struct CliArgs {
    #[arg(short, long, env = "ROUTEWARD_CONFIG_PATH")]
    pub(crate) profile: Option<PathBuf>,

    #[arg(short, long, global = true, env = "ROUTEWARD_LOCALE")]
    pub(crate) locale: Option<String>,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Start the transparent relay and OS packet interceptor engine in standalone foreground mode
    Run {
        /// Optional safety timeout in seconds before automatic fail-open shutdown
        #[arg(long)]
        duration_secs: Option<u64>,
    },
    /// Run the privileged RouteWard daemon listening on the restricted local OS IPC channel
    Daemon {
        /// Optional safety timeout in seconds before automatic fail-open shutdown
        #[arg(long)]
        duration_secs: Option<u64>,
        /// Additional allowed Windows user SID for restricted Named Pipe IPC access (repeatable)
        #[arg(long = "allow-sid", value_name = "SID")]
        allow_sid: Vec<String>,
    },
    /// Manage or host the Windows Service Control Manager (SCM) daemon
    Service {
        #[command(subcommand)]
        action: ServiceCommands,
    },
    /// Control and query the running RouteWard daemon over the local OS IPC channel
    Ctl {
        #[command(subcommand)]
        action: CtlCommands,
    },
    /// Probe all configured upstream proxies for latency, exit IP, and UDP support
    Check {
        #[arg(short, long)]
        proxy_id: Option<String>,
    },
    /// Evaluate routing rules for a candidate process and destination
    Eval {
        #[arg(long)]
        process: String,
        #[arg(long)]
        host: String,
        #[arg(long, default_value_t = DEFAULT_EVAL_PORT)]
        port: u16,
    },
    /// Allocate and inspect a Fake-IP entry for a domain
    FakeIp {
        #[arg(long)]
        domain: String,
    },
    /// Remove orphaned OS interception rules (Linux nftables table or Windows firewall rule)
    Cleanup {
        /// Force removal even if a RouteWard daemon instance appears active
        #[arg(long)]
        force: bool,
        /// Linux service hook: when the service did not stop cleanly ($SERVICE_RESULT is not
        /// "success") and the persisted profile has the kill switch enabled, install the
        /// fail-closed block table instead of removing every rule
        #[arg(long = "fail-closed-on-crash")]
        fail_closed_on_crash: bool,
        /// Restore only the RouteWard-owned settings of the current user (system proxy, PAC URL,
        /// autostart entry); needs no elevation and does not touch the OS interception rules
        #[arg(long, conflicts_with_all = ["force", "fail_closed_on_crash"])]
        user: bool,
        /// Restore the RouteWard-owned settings of every user whose registry hive is currently
        /// loaded (Windows; run elevated or as SYSTEM, used by the uninstaller). Users who are
        /// not logged on keep their values
        #[arg(long = "all-users", conflicts_with_all = ["force", "fail_closed_on_crash", "user"])]
        all_users: bool,
    },
    /// Delete the RouteWard data directory (profile and logs) of this machine; run by the
    /// uninstaller. Needs elevation and refuses while a RouteWard daemon is active
    PurgeData,
    /// Keep protection on across an upgrade from a version that did not persist it; run by the
    /// installer once the upgrade is committed. Never starts the service and always exits 0
    #[command(hide = true)]
    MigrateUpgradeState {
        /// SID of the installing user, whose registry hive holds the marker left by the installer
        #[arg(long)]
        user_sid: String,
    },
    /// Restore the normal Internet connection of the current user: turn protection off in the
    /// background (when reachable), then give back the system proxy settings. Needs no
    /// elevation and never fails because the background service is unreachable
    Recover {
        /// Wait for Enter before returning, so a shortcut window stays readable
        #[arg(long = "pause-at-end")]
        pause_at_end: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum ServiceCommands {
    /// Install or reconfigure the RouteWard Windows Service
    Install {
        /// Explicit path to routeward.exe (defaults to the current executable path)
        #[arg(long = "bin-path", value_name = "PATH")]
        bin_path: Option<PathBuf>,
        /// Additional allowed Windows user SID for restricted Named Pipe IPC access (repeatable)
        #[arg(long = "allow-sid", value_name = "SID")]
        allow_sid: Vec<String>,
        /// Include the current invoking account SID in the pipe ACL (for interactive admin desktop use)
        #[arg(long)]
        allow_current_user: bool,
        /// Configure manual start instead of automatic start on boot
        #[arg(long)]
        demand_start: bool,
        /// Start the service once it is installed, in the same elevated invocation
        #[arg(long)]
        start: bool,
    },
    /// Re-register the service after an MSI upgrade from the captured old ImagePath
    Restore {
        /// Start the service once it is registered
        #[arg(long)]
        start: bool,
        /// Configure manual start instead of automatic start on boot
        #[arg(long)]
        demand_start: bool,
        /// Captured old service command line (after `--`): executable token, `service run`, allow-sid flags
        #[arg(
            last = true,
            required = true,
            allow_hyphen_values = true,
            value_name = "IMAGE_PATH_ARGS"
        )]
        image_path: Vec<String>,
    },
    /// Stop and remove the RouteWard Windows Service
    Uninstall,
    /// Start the installed RouteWard Windows Service via SCM
    Start,
    /// Stop the running RouteWard Windows Service via SCM
    Stop,
    /// Query RouteWard Windows Service installation and runtime state as JSON
    Status,
    /// Run inside Windows Service Control Manager (invoked by services.exe)
    Run {
        /// Additional allowed Windows user SID for restricted Named Pipe IPC access (repeatable)
        #[arg(long = "allow-sid", value_name = "SID")]
        allow_sid: Vec<String>,
    },
}

#[derive(Subcommand)]
pub(crate) enum CtlCommands {
    /// Query daemon diagnostics and interception engine status
    Status,
    /// Query full daemon state (diagnostics, profile, telemetry, connections, logs)
    State,
    /// Start the relay and transparent OS packet interceptor on the daemon
    Start,
    /// Stop the relay and transparent OS packet interceptor on the daemon
    Stop,
    /// Pause protection for a while: the daemon stops the engine and starts it again by itself
    Pause {
        /// Pause length in seconds (1 to 86400)
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..=MAX_PAUSE_SECS))]
        seconds: u64,
    },
    /// List tracked connections from the daemon
    Connections,
    /// List recent log entries from the daemon. Without any option the raw log buffer is
    /// printed as JSON; with an option the entries are filtered by the daemon and printed as lines
    Logs {
        /// Lowest level to show: debug, info, warn or error
        #[arg(long)]
        level: Option<String>,
        /// Only this component (repeatable)
        #[arg(long)]
        component: Vec<String>,
        /// Only lines containing this text (case-insensitive)
        #[arg(long)]
        grep: Option<String>,
        /// Only lines about this process id
        #[arg(long)]
        pid: Option<u32>,
        /// Only lines newer than this age, for example 15m, 2h or 1d
        #[arg(long, value_name = "AGE")]
        since: Option<String>,
        /// Read the daemon log file of this day (yyyyMMdd) instead of the live buffer
        #[arg(long, value_name = "YYYYMMDD")]
        file: Option<String>,
        /// Most lines to show
        #[arg(long)]
        limit: Option<usize>,
    },
    /// List the connections the daemon blocked, grouped by application, destination and reason
    Blocked {
        /// Print the daemon answer as JSON
        #[arg(long)]
        json: bool,
        /// Most entries to show
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Run the check-up: what is wrong and what to do about it
    Diagnose {
        /// Print the findings as JSON
        #[arg(long)]
        json: bool,
    },
    /// Write a redacted diagnostic file (settings without passwords, blocked list, recent logs)
    ExportDiagnostics {
        /// File to write
        #[arg(long, value_name = "PATH")]
        output: PathBuf,
        /// Leave the logs out
        #[arg(long = "no-logs")]
        no_logs: bool,
        /// Leave the settings out
        #[arg(long = "no-profile")]
        no_profile: bool,
        /// Leave the recent connections out
        #[arg(long = "no-connections")]
        no_connections: bool,
        /// Replace every website name by a short code
        #[arg(long = "mask-domains")]
        mask_domains: bool,
        /// Replace the file when it already exists
        #[arg(long)]
        force: bool,
        /// Days of logs to include (default from the system constants)
        #[arg(long = "log-days", value_name = "N")]
        log_days: Option<u32>,
    },
    /// List active Fake-IP allocations from the daemon
    FakeIps,
    /// Flush all Fake-IP allocations on the daemon
    FlushFakeIps,
    /// Insert or update a routing rule (via inline JSON string or UTF-8 JSON file) on the daemon
    UpsertRule {
        /// Inline JSON string describing the routing rule
        #[arg(
            long,
            required_unless_present = "json_file",
            conflicts_with = "json_file"
        )]
        json: Option<String>,
        /// Path to a UTF-8 JSON file describing the routing rule (recommended on Windows PowerShell 5.1)
        #[arg(
            long = "json-file",
            value_name = "PATH",
            required_unless_present = "json",
            conflicts_with = "json"
        )]
        json_file: Option<PathBuf>,
    },
    /// Remove a routing rule by its identifier on the daemon
    RemoveRule {
        #[arg(long)]
        id: String,
    },
    /// Insert or update a proxy node (via inline JSON string or UTF-8 JSON file) on the daemon
    UpsertProxy {
        /// Inline JSON string describing the proxy node
        #[arg(
            long,
            required_unless_present = "json_file",
            conflicts_with = "json_file"
        )]
        json: Option<String>,
        /// Path to a UTF-8 JSON file describing the proxy node
        #[arg(
            long = "json-file",
            value_name = "PATH",
            required_unless_present = "json",
            conflicts_with = "json"
        )]
        json_file: Option<PathBuf>,
    },
    /// Remove a proxy node by its identifier on the daemon
    RemoveProxy {
        #[arg(long)]
        id: String,
    },
    /// Actively terminate an open connection by its identifier
    TerminateConnection {
        #[arg(long)]
        id: String,
    },
    /// Replace the active daemon profile live (via inline JSON string or UTF-8 JSON file)
    ReplaceProfile {
        /// Inline JSON string describing the full profile configuration
        #[arg(
            long,
            required_unless_present = "json_file",
            conflicts_with = "json_file"
        )]
        json: Option<String>,
        /// Path to a UTF-8 JSON file describing the full profile configuration
        #[arg(
            long = "json-file",
            value_name = "PATH",
            required_unless_present = "json",
            conflicts_with = "json"
        )]
        json_file: Option<PathBuf>,
    },
}

impl CliArgs {
    pub(crate) fn resolved_locale(&self) -> String {
        resolve_locale(self.locale.as_deref(), os_default_locale)
    }
}

#[cfg(test)]
mod tests;
