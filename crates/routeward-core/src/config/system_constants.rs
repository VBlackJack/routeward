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

#[cfg(windows)]
use super::security;
use crate::error::{RouteWardError, RouteWardResult, ERR_KEY_CONFIG_JSON, ERR_KEY_CONFIG_LOAD};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub(super) const EMBEDDED_SYSTEM_CONSTANTS: &str =
    include_str!("../../../../configs/system_constants.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemConstants {
    pub network: NetworkConstants,
    pub dns: DnsConstants,
    pub checker: CheckerConstants,
    pub telemetry: TelemetryConstants,
    pub ipc: IpcConstants,
    pub protocols: ProtocolConstants,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcConstants {
    pub unix_socket_path: String,
    pub unix_socket_group: String,
    pub unix_socket_mode: u32,
    pub unix_socket_dir_mode: u32,
    pub windows_pipe_name: String,
    pub windows_profile_path: String,
    pub linux_profile_path: String,
    pub max_line_bytes: usize,
    pub idle_timeout_ms: u64,
    pub reconnect_interval_ms: u64,
    /// How often the daemon sweeps expired temporary rules, whatever the engine state.
    #[serde(default = "default_rule_expiry_sweep_interval_ms")]
    pub rule_expiry_sweep_interval_ms: u64,
    /// Delays before each retry of a failed automatic protection start; one retry per entry.
    #[serde(default = "default_auto_start_retry_delays_ms")]
    pub auto_start_retry_delays_ms: Vec<u64>,
    /// How often the desktop reads the diagnostics for its tray while the event stream is open.
    #[serde(default = "default_tray_poll_interval_ms")]
    pub tray_poll_interval_ms: u64,
    /// Longest wait for one such read: events are not read meanwhile.
    #[serde(default = "default_tray_poll_timeout_ms")]
    pub tray_poll_timeout_ms: u64,
}

fn default_tray_poll_timeout_ms() -> u64 {
    2_000
}

fn default_tray_poll_interval_ms() -> u64 {
    10_000
}

fn default_rule_expiry_sweep_interval_ms() -> u64 {
    1000
}

fn default_auto_start_retry_delays_ms() -> Vec<u64> {
    vec![2_000, 5_000, 15_000, 30_000, 60_000]
}

impl IpcConstants {
    pub fn resolve_daemon_profile_path(&self) -> RouteWardResult<std::path::PathBuf> {
        #[cfg(windows)]
        {
            let program_data = security::resolve_windows_program_data_dir()?;
            let program_data_str = program_data.to_string_lossy();
            let expanded = self
                .windows_profile_path
                .replace("%ProgramData%", &program_data_str);
            Ok(std::path::PathBuf::from(expanded))
        }
        #[cfg(not(windows))]
        {
            Ok(std::path::PathBuf::from(&self.linux_profile_path))
        }
    }

    pub fn resolve_daemon_profiles_dir(&self) -> RouteWardResult<std::path::PathBuf> {
        let primary = self.resolve_daemon_profile_path()?;
        let parent = primary
            .parent()
            .ok_or_else(|| RouteWardError::ConfigError {
                key: ERR_KEY_CONFIG_LOAD,
                detail: "Invalid daemon profile path".to_string(),
            })?;
        Ok(parent.join("profiles"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkConstants {
    pub local_bind_host: String,
    pub transparent_bind_host: String,
    pub default_relay_tcp_port: u16,
    pub default_relay_http_port: u16,
    pub default_transparent_tcp_port: u16,
    #[serde(default = "default_pac_port")]
    pub default_pac_port: u16,
    pub default_dns_listen_port: u16,
    #[serde(default = "default_local_name_inspect_port")]
    pub default_local_name_inspect_port: u16,
    #[serde(default = "default_quic_default_port")]
    pub quic_default_port: u16,
    #[serde(default = "default_mdns_standard_port")]
    pub mdns_standard_port: u16,
    #[serde(default = "default_llmnr_standard_port")]
    pub llmnr_standard_port: u16,
    #[serde(default = "default_netbios_ns_standard_port")]
    pub netbios_ns_standard_port: u16,
    pub tcp_connect_timeout_ms: u64,
    pub proxy_handshake_timeout_ms: u64,
    pub udp_association_timeout_ms: u64,
    #[serde(default = "default_udp_association_idle_timeout_secs")]
    pub udp_association_idle_timeout_secs: u64,
    #[serde(default = "default_max_udp_associations")]
    pub max_udp_associations: usize,
    #[serde(default = "default_udp_capability_cache_secs")]
    pub udp_capability_cache_secs: u64,
    #[serde(default = "default_udp_warn_rate_limit_secs")]
    pub udp_warn_rate_limit_secs: u64,
    pub relay_buffer_size_bytes: usize,
    pub max_concurrent_connections: usize,
    pub pid_fallback_retries: u32,
    pub pid_fallback_delay_ms: u64,
    pub pending_syn_timeout_ms: u64,
    #[serde(default = "default_pending_udp_timeout_ms")]
    pub pending_udp_timeout_ms: u64,
    #[serde(default = "default_max_pending_udp_packets")]
    pub max_pending_udp_packets: usize,
    /// Capacity of the pending outbound SYN queue; the oldest SYN is dropped when it is full.
    #[serde(default = "default_max_pending_syn_packets")]
    pub max_pending_syn_packets: usize,
    /// Lifetime of a socket-to-PID cache entry (protocol, family, local port) in milliseconds.
    #[serde(default = "default_socket_pid_cache_ttl_ms")]
    pub socket_pid_cache_ttl_ms: u64,
    /// Age after which a NAT session never accepted by the local relay is removed.
    #[serde(default = "default_nat_half_open_session_ttl_secs")]
    pub nat_half_open_session_ttl_secs: u64,
    /// Interval between sweeps of expired NAT sessions and cache entries, in milliseconds.
    #[serde(default = "default_nat_session_sweep_interval_ms")]
    pub nat_session_sweep_interval_ms: u64,
    /// How long the verdict of a fragmented UDP datagram is remembered for its later fragments.
    #[serde(default = "default_udp_fragment_verdict_ttl_ms")]
    pub udp_fragment_verdict_ttl_ms: u64,
    /// Maximum number of remembered fragmented UDP datagram verdicts.
    #[serde(default = "default_max_udp_fragment_verdicts")]
    pub max_udp_fragment_verdicts: usize,
    /// How long a finished transparent TCP relay session stays in the NAT table, so the final
    /// FIN/RST and the client's trailing ACK/FIN are still reflected, in milliseconds.
    #[serde(default = "default_session_close_grace_ms")]
    pub session_close_grace_ms: u64,
    /// Polling interval while peeking the first bytes of a TCP stream for SNI / Host, in milliseconds.
    #[serde(default = "default_peek_poll_interval_ms")]
    pub peek_poll_interval_ms: u64,
    /// Maximum number of idle direct-UDP sockets kept for reuse, per address family.
    #[serde(default = "default_direct_udp_socket_pool_size")]
    pub direct_udp_socket_pool_size: usize,
    /// Lower bound of the receive timeout of a direct UDP datagram exchange, in milliseconds.
    #[serde(default = "default_udp_direct_timeout_min_ms")]
    pub udp_direct_timeout_min_ms: u64,
    /// Upper bound of the receive timeout of a direct UDP datagram exchange, in milliseconds.
    #[serde(default = "default_udp_direct_timeout_max_ms")]
    pub udp_direct_timeout_max_ms: u64,
    /// Timeout of a direct LLMNR / mDNS query fallback, in milliseconds.
    #[serde(default = "default_local_name_query_timeout_ms")]
    pub local_name_query_timeout_ms: u64,
    /// How long a parsed conntrack table snapshot is served without re-reading the kernel table.
    #[serde(default = "default_conntrack_cache_ttl_ms")]
    pub conntrack_cache_ttl_ms: u64,
    /// Minimum age of the conntrack snapshot before a lookup miss may trigger a refresh.
    #[serde(default = "default_conntrack_min_refresh_interval_ms")]
    pub conntrack_min_refresh_interval_ms: u64,
    pub windivert_priority: i16,
    pub windivert_dll_paths: Vec<String>,
    #[serde(default = "default_linux_fwmark")]
    pub linux_fwmark: u32,
    #[serde(default = "default_linux_tproxy_fwmark")]
    pub linux_tproxy_fwmark: u32,
    #[serde(default = "default_linux_tproxy_route_table")]
    pub linux_tproxy_route_table: u32,
    #[serde(default = "default_linux_tproxy_rule_priority")]
    pub linux_tproxy_rule_priority: u32,
    #[serde(default = "default_linux_ip_binary")]
    pub linux_ip_binary: String,
    #[serde(default = "default_linux_nft_binary")]
    pub linux_nft_binary: String,
    #[serde(default = "default_linux_nft_table_name")]
    pub linux_nft_table_name: String,
    #[serde(default = "default_linux_nft_chain_name")]
    pub linux_nft_chain_name: String,
    #[serde(default = "default_tls_sni_default_port")]
    pub tls_sni_default_port: u16,
    #[serde(default = "default_tls_sni_peek_timeout_ms")]
    pub tls_sni_peek_timeout_ms: u64,
    #[serde(default = "default_tls_sni_max_bytes")]
    pub tls_sni_max_bytes: usize,
    #[serde(default = "default_http_host_inspect_ports")]
    pub http_host_inspect_ports: Vec<u16>,
    #[serde(default = "default_http_host_peek_timeout_ms")]
    pub http_host_peek_timeout_ms: u64,
    #[serde(default = "default_http_host_max_bytes")]
    pub http_host_max_bytes: usize,
}

fn default_pac_port() -> u16 {
    10811
}

fn default_http_host_inspect_ports() -> Vec<u16> {
    vec![80, 8080, 8000, 8888]
}

fn default_http_host_peek_timeout_ms() -> u64 {
    200
}

fn default_http_host_max_bytes() -> usize {
    4096
}

fn default_linux_fwmark() -> u32 {
    0x5257
}

fn default_local_name_inspect_port() -> u16 {
    10854
}

fn default_quic_default_port() -> u16 {
    443
}

fn default_mdns_standard_port() -> u16 {
    5353
}

fn default_llmnr_standard_port() -> u16 {
    5355
}

fn default_netbios_ns_standard_port() -> u16 {
    137
}

fn default_udp_association_idle_timeout_secs() -> u64 {
    60
}

fn default_max_udp_associations() -> usize {
    512
}

fn default_udp_capability_cache_secs() -> u64 {
    300
}

fn default_udp_warn_rate_limit_secs() -> u64 {
    30
}

fn default_linux_tproxy_fwmark() -> u32 {
    21080
}

fn default_linux_tproxy_route_table() -> u32 {
    100
}

fn default_linux_tproxy_rule_priority() -> u32 {
    10810
}

fn default_pending_udp_timeout_ms() -> u64 {
    40
}

fn default_max_pending_udp_packets() -> usize {
    256
}

fn default_max_pending_syn_packets() -> usize {
    1024
}

fn default_socket_pid_cache_ttl_ms() -> u64 {
    5000
}

fn default_nat_half_open_session_ttl_secs() -> u64 {
    60
}

fn default_nat_session_sweep_interval_ms() -> u64 {
    5000
}

fn default_udp_fragment_verdict_ttl_ms() -> u64 {
    10000
}

fn default_max_udp_fragment_verdicts() -> usize {
    4096
}

fn default_session_close_grace_ms() -> u64 {
    250
}

fn default_peek_poll_interval_ms() -> u64 {
    5
}

fn default_direct_udp_socket_pool_size() -> usize {
    16
}

fn default_udp_direct_timeout_min_ms() -> u64 {
    300
}

fn default_udp_direct_timeout_max_ms() -> u64 {
    1500
}

fn default_local_name_query_timeout_ms() -> u64 {
    300
}

fn default_conntrack_cache_ttl_ms() -> u64 {
    1000
}

fn default_conntrack_min_refresh_interval_ms() -> u64 {
    100
}

fn default_linux_ip_binary() -> String {
    "ip".to_string()
}

fn default_linux_nft_binary() -> String {
    "nft".to_string()
}

fn default_linux_nft_table_name() -> String {
    "routeward".to_string()
}

fn default_linux_nft_chain_name() -> String {
    "output".to_string()
}

fn default_tls_sni_default_port() -> u16 {
    443
}

fn default_tls_sni_peek_timeout_ms() -> u64 {
    200
}

fn default_tls_sni_max_bytes() -> usize {
    4096
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsConstants {
    pub fake_ip_cidr: String,
    pub default_ttl_seconds: u64,
    #[serde(default = "default_os_response_ttl_seconds")]
    pub os_response_ttl_seconds: u32,
    pub max_cache_entries: usize,
    pub upstream_dns_server: String,
    pub fallback_dns_server: String,
    pub dns_query_packet_max_bytes: usize,
    #[serde(default = "default_dns_standard_port")]
    pub dns_standard_port: u16,
    #[serde(default = "default_dns_over_tls_port")]
    pub dns_over_tls_port: u16,
    #[serde(default = "default_linux_resolv_conf_path")]
    pub linux_resolv_conf_path: String,
    #[serde(default = "default_linux_systemd_resolv_conf_path")]
    pub linux_systemd_resolv_conf_path: String,
    #[serde(default = "default_doh_canary_domains")]
    pub doh_canary_domains: Vec<String>,
    #[serde(default = "default_bypass_suffixes")]
    pub default_bypass_suffixes: Vec<String>,
    #[serde(default = "default_private_reverse_zones")]
    pub default_private_reverse_zones: Vec<String>,
    /// Lower bound of the timeout of a direct DNS query to a resolver, in milliseconds.
    #[serde(default = "default_direct_query_timeout_min_ms")]
    pub direct_query_timeout_min_ms: u64,
    /// Upper bound of the timeout of a direct DNS query to a resolver, in milliseconds.
    #[serde(default = "default_direct_query_timeout_max_ms")]
    pub direct_query_timeout_max_ms: u64,
    /// Size of the receive buffer of a direct UDP DNS reply, in bytes.
    #[serde(default = "default_udp_response_buffer_bytes")]
    pub udp_response_buffer_bytes: usize,
    /// How long a domain-to-real-IPv4 resolution done for Direct UDP traffic is reused, in seconds.
    #[serde(default = "default_fake_ip_real_resolution_ttl_secs")]
    pub fake_ip_real_resolution_ttl_secs: u64,
    /// Maximum number of cached domain-to-real-IPv4 resolutions.
    #[serde(default = "default_fake_ip_real_resolution_max_entries")]
    pub fake_ip_real_resolution_max_entries: usize,
    /// How long the detected system DNS resolver list is reused, in milliseconds.
    #[serde(default = "default_system_resolvers_cache_ttl_ms")]
    pub system_resolvers_cache_ttl_ms: u64,
    /// Process images of DNS server software that always get real DNS answers (no Fake-IP).
    /// Entries are a full path (`%SystemRoot%` is expanded) or a basename; on Linux a basename
    /// only matches an executable that lives in a root-owned system directory.
    #[serde(default = "default_dns_server_processes")]
    pub default_dns_server_processes: Vec<String>,
    /// How often the set of running DNS server processes is rescanned, in milliseconds.
    #[serde(default = "default_dns_server_process_scan_interval_ms")]
    pub dns_server_process_scan_interval_ms: u64,
}

fn default_dns_server_processes() -> Vec<String> {
    vec![
        r"%SystemRoot%\System32\dns.exe".to_string(),
        "named".to_string(),
        "unbound".to_string(),
        "dnsmasq".to_string(),
        "pihole-FTL".to_string(),
        "pdns_recursor".to_string(),
        "kresd".to_string(),
        "dnsdist".to_string(),
        "coredns".to_string(),
    ]
}

fn default_dns_server_process_scan_interval_ms() -> u64 {
    5000
}

fn default_direct_query_timeout_min_ms() -> u64 {
    500
}

fn default_direct_query_timeout_max_ms() -> u64 {
    2500
}

fn default_udp_response_buffer_bytes() -> usize {
    4096
}

fn default_fake_ip_real_resolution_ttl_secs() -> u64 {
    30
}

fn default_fake_ip_real_resolution_max_entries() -> usize {
    1024
}

fn default_system_resolvers_cache_ttl_ms() -> u64 {
    5000
}

fn default_os_response_ttl_seconds() -> u32 {
    5
}

fn default_dns_standard_port() -> u16 {
    53
}

fn default_dns_over_tls_port() -> u16 {
    853
}

fn default_linux_resolv_conf_path() -> String {
    "/etc/resolv.conf".to_string()
}

fn default_linux_systemd_resolv_conf_path() -> String {
    "/run/systemd/resolve/resolv.conf".to_string()
}

fn default_doh_canary_domains() -> Vec<String> {
    vec!["use-application-dns.net".to_string()]
}

fn default_bypass_suffixes() -> Vec<String> {
    vec![
        "localhost".to_string(),
        ".localhost".to_string(),
        ".local".to_string(),
        ".home.arpa".to_string(),
    ]
}

fn default_private_reverse_zones() -> Vec<String> {
    let mut zones = vec![
        "10.in-addr.arpa".to_string(),
        "168.192.in-addr.arpa".to_string(),
        "127.in-addr.arpa".to_string(),
        "254.169.in-addr.arpa".to_string(),
        "c.f.ip6.arpa".to_string(),
        "d.f.ip6.arpa".to_string(),
        "8.e.f.ip6.arpa".to_string(),
        "9.e.f.ip6.arpa".to_string(),
        "a.e.f.ip6.arpa".to_string(),
        "b.e.f.ip6.arpa".to_string(),
    ];
    for octet in 16..=31 {
        zones.push(format!("{octet}.172.in-addr.arpa"));
    }
    zones
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckerConstants {
    pub probe_target_host: String,
    pub probe_target_port: u16,
    pub http_ip_echo_host: String,
    pub http_ip_echo_port: u16,
    pub http_ip_echo_path: String,
    pub udp_probe_dns_host: String,
    pub udp_probe_dns_port: u16,
    pub probe_timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TelemetryConstants {
    pub max_log_ring_buffer_entries: usize,
    #[serde(default = "default_max_connection_history_entries")]
    pub max_connection_history_entries: usize,
    pub max_bandwidth_history_samples: usize,
    pub sampling_interval_ms: u64,
    pub process_cache_ttl_ms: u64,
    pub log_directory: String,
    #[serde(default = "default_windows_daemon_log_dir")]
    pub windows_daemon_log_dir: String,
    #[serde(default = "default_linux_daemon_log_dir")]
    pub linux_daemon_log_dir: String,
    #[serde(default = "default_windows_user_log_dir")]
    pub windows_user_log_dir: String,
    #[serde(default = "default_linux_user_log_dir")]
    pub linux_user_log_dir: String,
    #[serde(default = "default_linux_user_fallback_log_dir")]
    pub linux_user_fallback_log_dir: String,
    #[serde(default = "default_windows_user_webview_dir")]
    pub windows_user_webview_dir: String,
    #[serde(default = "default_linux_user_webview_dir")]
    pub linux_user_webview_dir: String,
    #[serde(default = "default_linux_user_fallback_webview_dir")]
    pub linux_user_fallback_webview_dir: String,
    pub log_app_name: String,
    pub log_flush_interval_ms: u64,
    #[serde(default = "default_event_broadcast_capacity")]
    pub event_broadcast_capacity: usize,
    /// A UDP flow with no datagram for this long is marked closed in telemetry.
    #[serde(default = "default_udp_flow_idle_timeout_ms")]
    pub udp_flow_idle_timeout_ms: u64,
    /// Minimum delay between two `ConnectionUpdated` events for the same connection while its
    /// traffic counters grow; a final update is always emitted when the connection closes.
    #[serde(default = "default_telemetry_update_interval_ms")]
    pub telemetry_update_interval_ms: u64,
    /// Maximum number of aggregated entries kept in the blocked-connections summary; the entry
    /// with the oldest `lastSeen` is evicted first.
    #[serde(default = "default_max_blocked_summary_entries")]
    pub max_blocked_summary_entries: usize,
    /// Daily log files older than this many days are deleted from the log directory.
    #[serde(default = "default_log_retention_days")]
    pub log_retention_days: u32,
    /// Most bytes one log query reads from a daemon log file.
    #[serde(default = "default_log_query_max_read_bytes")]
    pub log_query_max_read_bytes: usize,
    /// Most entries one log query returns, whatever limit the client asks for.
    #[serde(default = "default_log_query_max_entries")]
    pub log_query_max_entries: usize,
    /// Most days of daemon log files a diagnostic bundle includes.
    #[serde(default = "default_diagnostics_max_log_days")]
    pub diagnostics_max_log_days: u32,
    /// Days of logs a diagnostic export includes when the caller does not choose.
    #[serde(default = "default_diagnostics_default_log_days")]
    pub diagnostics_default_log_days: u32,
    /// Most bytes of log text a diagnostic bundle includes.
    #[serde(default = "default_diagnostics_logs_max_bytes")]
    pub diagnostics_logs_max_bytes: usize,
    /// Most bytes a whole diagnostic bundle may reach (it must fit in one IPC line).
    #[serde(default = "default_diagnostics_bundle_max_bytes")]
    pub diagnostics_bundle_max_bytes: usize,
    /// Dropped unattributed packets from which the check-up reports them.
    #[serde(default = "default_analyzer_unattributed_drops_threshold")]
    pub analyzer_unattributed_drops_threshold: u64,
    /// Log directory size (bytes) from which the check-up reports it as large.
    #[serde(default = "default_analyzer_log_folder_large_bytes")]
    pub analyzer_log_folder_large_bytes: u64,
}

fn default_log_retention_days() -> u32 {
    14
}

fn default_log_query_max_read_bytes() -> usize {
    2_097_152
}

fn default_log_query_max_entries() -> usize {
    1000
}

fn default_diagnostics_max_log_days() -> u32 {
    14
}

fn default_diagnostics_default_log_days() -> u32 {
    3
}

fn default_diagnostics_logs_max_bytes() -> usize {
    3_145_728
}

fn default_diagnostics_bundle_max_bytes() -> usize {
    6_291_456
}

fn default_analyzer_unattributed_drops_threshold() -> u64 {
    20
}

fn default_analyzer_log_folder_large_bytes() -> u64 {
    268_435_456
}

fn default_max_blocked_summary_entries() -> usize {
    500
}

fn default_udp_flow_idle_timeout_ms() -> u64 {
    30000
}

fn default_telemetry_update_interval_ms() -> u64 {
    250
}

fn default_max_connection_history_entries() -> usize {
    500
}

fn default_windows_daemon_log_dir() -> String {
    r"%ProgramData%\RouteWard\logs".to_string()
}

fn default_linux_daemon_log_dir() -> String {
    "/var/log/routeward".to_string()
}

fn default_windows_user_log_dir() -> String {
    r"%LOCALAPPDATA%\RouteWard\logs".to_string()
}

fn default_linux_user_log_dir() -> String {
    "$XDG_STATE_HOME/routeward/logs".to_string()
}

fn default_linux_user_fallback_log_dir() -> String {
    ".local/state/routeward/logs".to_string()
}

fn default_windows_user_webview_dir() -> String {
    r"%LOCALAPPDATA%\RouteWard\WebView2".to_string()
}

fn default_linux_user_webview_dir() -> String {
    "$XDG_DATA_HOME/routeward/webview".to_string()
}

fn default_linux_user_fallback_webview_dir() -> String {
    ".local/share/routeward/webview".to_string()
}

impl TelemetryConstants {
    /// Resolves the absolute log directory for the privileged daemon (`%ProgramData%\RouteWard\logs`
    /// on Windows via `SHGetKnownFolderPath(FOLDERID_ProgramData)`, `/var/log/routeward` on Linux).
    pub fn resolve_daemon_log_dir(&self) -> std::path::PathBuf {
        #[cfg(windows)]
        {
            if let Ok(program_data) = security::resolve_windows_program_data_dir() {
                let program_data_str = program_data.to_string_lossy();
                return std::path::PathBuf::from(
                    self.windows_daemon_log_dir
                        .replace("%ProgramData%", &program_data_str),
                );
            }
            std::path::PathBuf::from(&self.windows_daemon_log_dir)
        }
        #[cfg(not(windows))]
        {
            std::path::PathBuf::from(&self.linux_daemon_log_dir)
        }
    }

    fn resolve_user_template_dir(
        win_template: &str,
        linux_template: &str,
        linux_env_var: &str,
        linux_fallback_rel: &str,
    ) -> std::path::PathBuf {
        #[cfg(windows)]
        {
            let _ = (linux_template, linux_env_var, linux_fallback_rel);
            if let Ok(local_app_data) = security::resolve_windows_local_app_data_dir() {
                let local_str = local_app_data.to_string_lossy();
                return std::path::PathBuf::from(
                    win_template.replace("%LOCALAPPDATA%", &local_str),
                );
            }
            if let Ok(env_local) = std::env::var("LOCALAPPDATA") {
                let trimmed = env_local.trim();
                if !trimmed.is_empty() {
                    return std::path::PathBuf::from(
                        win_template.replace("%LOCALAPPDATA%", trimmed),
                    );
                }
            }
            std::path::PathBuf::from(win_template)
        }
        #[cfg(not(windows))]
        {
            let _ = win_template;
            if let Ok(xdg_dir) = std::env::var(linux_env_var) {
                let trimmed = xdg_dir.trim();
                if !trimmed.is_empty() {
                    return std::path::PathBuf::from(
                        linux_template.replace(&format!("${linux_env_var}"), trimmed),
                    );
                }
            }
            let home_dir = std::env::var("HOME")
                .ok()
                .filter(|h| !h.trim().is_empty())
                .map(std::path::PathBuf::from)
                .or_else(resolve_unix_passwd_home)
                .unwrap_or_else(|| std::path::PathBuf::from("/tmp"));
            home_dir.join(linux_fallback_rel)
        }
    }

    /// Resolves the absolute log directory for the desktop UI and unprivileged CLI
    /// (`%LOCALAPPDATA%\RouteWard\logs` on Windows via `SHGetKnownFolderPath(FOLDERID_LocalAppData)`,
    /// `$XDG_STATE_HOME/routeward/logs` or `~/.local/state/routeward/logs` on Linux).
    pub fn resolve_user_log_dir(&self) -> std::path::PathBuf {
        Self::resolve_user_template_dir(
            &self.windows_user_log_dir,
            &self.linux_user_log_dir,
            "XDG_STATE_HOME",
            &self.linux_user_fallback_log_dir,
        )
    }

    /// Resolves the writable per-user WebView data directory (`%LOCALAPPDATA%\RouteWard\WebView2`
    /// on Windows, `$XDG_DATA_HOME/routeward/webview` or `~/.local/share/routeward/webview` on Linux)
    /// so per-machine installs under `Program Files` never attempt to write WebView2 state into a
    /// read-only installation folder.
    pub fn resolve_user_webview_dir(&self) -> std::path::PathBuf {
        Self::resolve_user_template_dir(
            &self.windows_user_webview_dir,
            &self.linux_user_webview_dir,
            "XDG_DATA_HOME",
            &self.linux_user_fallback_webview_dir,
        )
    }

    /// Resolves the appropriate log directory for the current process privilege level.
    pub fn resolve_process_log_dir(&self) -> std::path::PathBuf {
        if crate::interceptor::RouteWardController::detect_elevated_privileges() {
            self.resolve_daemon_log_dir()
        } else {
            self.resolve_user_log_dir()
        }
    }
}

#[cfg(not(windows))]
fn resolve_unix_passwd_home() -> Option<std::path::PathBuf> {
    use std::ffi::CStr;
    // SAFETY: `geteuid` and `getpwuid` are standard POSIX calls; the returned pointer is checked for null.
    unsafe {
        let pwd = libc::getpwuid(libc::geteuid());
        if pwd.is_null() || (*pwd).pw_dir.is_null() {
            return None;
        }
        let dir_str = CStr::from_ptr((*pwd).pw_dir).to_str().ok()?;
        if dir_str.trim().is_empty() {
            None
        } else {
            Some(std::path::PathBuf::from(dir_str))
        }
    }
}

fn default_event_broadcast_capacity() -> usize {
    256
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolConstants {
    pub socks5_version: u8,
    pub socks5_auth_none: u8,
    pub socks5_auth_password: u8,
    pub socks5_auth_no_acceptable: u8,
    pub socks5_password_auth_version: u8,
    pub socks5_cmd_connect: u8,
    pub socks5_cmd_udp_associate: u8,
    pub socks5_atyp_ipv4: u8,
    pub socks5_atyp_domain: u8,
    pub socks5_atyp_ipv6: u8,
    pub socks5_reply_succeeded: u8,
    #[serde(default = "default_socks5_reply_general_failure")]
    pub socks5_reply_general_failure: u8,
    #[serde(default = "default_socks5_reply_command_not_supported")]
    pub socks5_reply_command_not_supported: u8,
    #[serde(default = "default_socks4_version")]
    pub socks4_version: u8,
    #[serde(default = "default_socks4_cmd_connect")]
    pub socks4_cmd_connect: u8,
    #[serde(default = "default_socks4_reply_version")]
    pub socks4_reply_version: u8,
    #[serde(default = "default_socks4_reply_granted")]
    pub socks4_reply_granted: u8,
    pub http_success_status_prefix: String,
    pub http_alt_success_status_prefix: String,
}

fn default_socks5_reply_general_failure() -> u8 {
    1
}

fn default_socks5_reply_command_not_supported() -> u8 {
    7
}

fn default_socks4_version() -> u8 {
    4
}

fn default_socks4_cmd_connect() -> u8 {
    1
}

fn default_socks4_reply_version() -> u8 {
    0
}

fn default_socks4_reply_granted() -> u8 {
    90
}

impl SystemConstants {
    pub fn load_embedded() -> RouteWardResult<Self> {
        serde_json::from_str(EMBEDDED_SYSTEM_CONSTANTS).map_err(|err| RouteWardError::ConfigError {
            key: ERR_KEY_CONFIG_JSON,
            detail: err.to_string(),
        })
    }

    pub fn load_from_path(path: impl AsRef<Path>) -> RouteWardResult<Self> {
        let content = fs::read_to_string(path).map_err(|err| RouteWardError::ConfigError {
            key: ERR_KEY_CONFIG_LOAD,
            detail: err.to_string(),
        })?;
        serde_json::from_str(&content).map_err(|err| RouteWardError::ConfigError {
            key: ERR_KEY_CONFIG_JSON,
            detail: err.to_string(),
        })
    }
}
