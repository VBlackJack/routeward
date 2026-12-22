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

use crate::error::{RouteWardError, RouteWardResult};
#[cfg(not(windows))]
use crate::interceptor::nftables::NftablesInterceptor;
#[cfg(target_os = "linux")]
use crate::interceptor::nftables::TproxyRoutingSpec;
use crate::interceptor::policy::PolicyPorts;
#[cfg(windows)]
use crate::interceptor::windivert::WinDivertInterceptor;
use crate::interceptor::{
    RouteWardController, SystemDiagnostics, COMPONENT_ENGINE, COMPONENT_TRANSPARENT,
};
use crate::telemetry::{LogContext, LogLevel, TrackedConnection, UnattributedDropCounters};
use std::sync::atomic::Ordering;

impl RouteWardController {
    /// Checks whether `cleanup` is allowed to run (refusing if a daemon is active unless `force` is true).
    pub fn check_cleanup_allowed(&self, force: bool) -> RouteWardResult<()> {
        if !force && crate::ipc::transport::is_daemon_ipc_active(&self.constants.ipc) {
            let msg = self
                .i18n
                .t(crate::error::ERR_KEY_CLEANUP_DAEMON_ACTIVE)
                .to_string();
            self.telemetry
                .push_log(LogLevel::Warn, COMPONENT_ENGINE, msg.clone());
            self.telemetry.flush_file_logger();
            return Err(RouteWardError::DaemonError {
                key: crate::error::ERR_KEY_CLEANUP_DAEMON_ACTIVE,
                detail: msg,
            });
        }
        Ok(())
    }

    /// Removes orphaned OS interception rules (Linux `nftables` table or Windows firewall rule).
    /// Refuses to run while a `routeward daemon` instance is active unless `force` is `true`.
    pub fn cleanup_orphaned_rules(&self, force: bool) -> RouteWardResult<()> {
        self.check_cleanup_allowed(force)?;

        #[cfg(windows)]
        {
            let rule_name = crate::interceptor::windivert::scoped_firewall_rule_name(
                self.constants.network.default_transparent_tcp_port,
            );
            WinDivertInterceptor::remove_scoped_firewall_rule(&rule_name, &self.telemetry);
        }
        #[cfg(not(windows))]
        {
            let net = &self.constants.network;
            let spec = TproxyRoutingSpec {
                fwmark: net.linux_tproxy_fwmark,
                route_table: net.linux_tproxy_route_table,
                rule_priority: net.linux_tproxy_rule_priority,
                tproxy_port: net.default_local_name_inspect_port,
            };
            NftablesInterceptor::delete_nft_table(
                &net.linux_nft_binary,
                &net.linux_nft_table_name,
                &self.telemetry,
            )?;
            NftablesInterceptor::delete_tproxy_routing(&net.linux_ip_binary, spec, &self.telemetry);
        }
        self.telemetry.flush_file_logger();
        Ok(())
    }

    pub fn diagnostics(&self) -> SystemDiagnostics {
        // Takes the profile lock itself: before the guard below.
        let proxy_status = self.proxy_status_snapshot();
        let host = self.daemon_host.as_deref();
        let prof = self.profile.read();
        let net = &self.constants.network;
        SystemDiagnostics {
            daemon_connected: true,
            running: self.is_running(),
            os_name: std::env::consts::OS.to_uppercase(),
            interception_mode: prof.interception_mode,
            elevated_privileges: Self::detect_elevated_privileges(),
            relay_tcp_endpoint: format!("{}:{}", net.local_bind_host, net.default_relay_tcp_port),
            relay_http_endpoint: format!("{}:{}", net.local_bind_host, net.default_relay_http_port),
            dns_endpoint: format!("{}:{}", net.local_bind_host, net.default_dns_listen_port),
            fake_ip_cidr: prof.dns_config.fake_ip_cidr.clone(),
            active_locale: self.i18n.get_locale(),
            paused_until_epoch_ms: self.paused_until_epoch_ms(),
            auto_start_error_key: self.auto_start_error_key(),
            interception_active: self
                .is_running()
                .then(|| self.interceptor_backend.is_active()),
            proxy_status: Some(proxy_status),
            daemon_host: host.map(|h| h.kind),
            daemon_pid: host.map(|h| h.pid),
            daemon_started_at_epoch_ms: host.map(|h| h.started_at_epoch_ms),
            daemon_version: host.map(|_| env!("CARGO_PKG_VERSION").to_string()),
        }
    }

    /// Ports the security policy reacts to, from the controller's constants.
    pub fn policy_ports(&self) -> PolicyPorts {
        PolicyPorts::from_constants(&self.constants)
    }

    /// Counters of SYN / UDP packets dropped under the kill switch without a connection row.
    pub fn unattributed_drop_counters(&self) -> UnattributedDropCounters {
        UnattributedDropCounters {
            dropped_unattributed_syn: self.nat_table.dropped_unattributed_syn_count(),
            dropped_unattributed_udp: self.nat_table.dropped_unattributed_udp_count(),
        }
    }

    /// Logs `message` at WARN with the blocked connection as context, then records it.
    pub(in crate::interceptor) fn log_and_record_blocked(
        &self,
        component: &str,
        message: String,
        conn: TrackedConnection,
    ) {
        self.telemetry.push_log_ctx(
            LogLevel::Warn,
            component,
            message,
            Some(LogContext::for_connection(&conn)),
        );
        self.telemetry.record_connection(conn, false);
    }

    /// Actively terminates an in-flight relayed connection by its identifier.
    pub fn terminate_connection(&self, connection_id: &str) -> bool {
        let terminated = self.telemetry.terminate_connection(connection_id);
        if terminated {
            self.telemetry.push_log(
                LogLevel::Warn,
                COMPONENT_TRANSPARENT,
                format!("Terminated active connection id={connection_id}"),
            );
        }
        terminated
    }

    /// Emits a rate-limited `WARN` log entry and returns the total hit count for `category_key`.
    pub fn push_rate_limited_warn(
        &self,
        category_key: &str,
        component: &str,
        message: impl Into<String>,
    ) -> u64 {
        let (should_log, count) = self.warn_rate_limiter.should_log(category_key);
        if should_log {
            self.telemetry.push_log(
                LogLevel::Warn,
                component,
                format!("{} [count=#{count}]", message.into()),
            );
        }
        count
    }

    /// Same as [`push_rate_limited_warn`](Self::push_rate_limited_warn) at INFO level, for
    /// repetitive informational events.
    pub fn push_rate_limited_info(
        &self,
        category_key: &str,
        component: &str,
        message: impl Into<String>,
    ) -> u64 {
        let (should_log, count) = self.warn_rate_limiter.should_log(category_key);
        if should_log {
            self.telemetry.push_log(
                LogLevel::Info,
                component,
                format!("{} [count=#{count}]", message.into()),
            );
        }
        count
    }

    /// Returns the total number of fragmented UDP datagrams dropped by the proxy fragmentation guard.
    pub fn fragmented_udp_drop_count(&self) -> u64 {
        self.fragmented_udp_drop_count.load(Ordering::SeqCst)
    }

    /// Returns the number of later UDP fragments dropped under the kill switch because the first
    /// fragment of their datagram was never seen (or its verdict had expired or been evicted).
    pub fn orphan_fragment_drop_count(&self) -> u64 {
        self.orphan_fragment_drop_count.load(Ordering::SeqCst)
    }
}
