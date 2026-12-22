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

mod dns_servers;
mod engine;
mod evaluation;
mod fake_ip;
mod listeners;
mod os_scan;
mod persistence;
mod profile;
mod proxies;
mod proxy_evidence;
mod status;

#[cfg(test)]
mod tests;

use crate::config::{ProfileConfig, SystemConstants};
use crate::dns::FakeIpEngine;
use crate::i18n::I18nRegistry;
use crate::interceptor::backend::Interceptor;
use crate::interceptor::dns_handler::RelayCaches;
use crate::interceptor::dns_server_exempt::DnsServerTracker;
use crate::interceptor::nat::TransparentNatTable;
#[cfg(not(windows))]
use crate::interceptor::nftables::NftablesInterceptor;
#[cfg(windows)]
use crate::interceptor::windivert::WinDivertInterceptor;
use crate::interceptor::{
    DaemonHostInfo, DaemonHostKind, RouteWardController, WarnRateLimiter, COMPONENT_ENGINE,
};
use crate::process::ProcessResolver;
use crate::proxy::udp::UdpAssociationManager;
use crate::rules::RuleEngine;
use crate::telemetry::{LogLevel, TelemetryHub};
use dashmap::DashMap;
use parking_lot::RwLock;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Capacity of the channel announcing removed expired rules.
const RULE_EXPIRY_CHANNEL_CAPACITY: usize = 16;

/// Upper bound of the wait, in `stop_engine`, for the listener tasks to drop their sockets.
const ENGINE_SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_millis(2000);

/// Receiving end of the per-start engine shutdown signal.
pub(super) type ShutdownSignal = watch::Receiver<bool>;

/// Shutdown signal and listener/ticker task handles of one `start_engine` call.
pub(crate) struct EngineRuntime {
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

/// Awaits `fut` unless the shutdown signal fires first, in which case `None` is returned and
/// `fut` is dropped. A dropped sender counts as a shutdown.
async fn or_shutdown<F: std::future::Future>(
    signal: &mut ShutdownSignal,
    fut: F,
) -> Option<F::Output> {
    tokio::select! {
        _ = signal.wait_for(|stopped| *stopped) => None,
        out = fut => Some(out),
    }
}

/// Listeners of the engine, bound before any task is spawned.
struct EngineListeners {
    relay: TcpListener,
    transparent: TcpListener,
    dns_udp: Arc<UdpSocket>,
    dns_tcp: TcpListener,
    local_name: Arc<UdpSocket>,
}

impl RouteWardController {
    pub fn new(constants: SystemConstants, profile: ProfileConfig, locale: &str) -> Self {
        let log_dir = constants.telemetry.resolve_process_log_dir();
        Self::new_with_log_dir(constants, profile, locale, log_dir)
    }

    pub fn new_daemon(constants: SystemConstants, profile: ProfileConfig, locale: &str) -> Self {
        let log_dir = constants.telemetry.resolve_daemon_log_dir();
        let state_path = constants
            .ipc
            .resolve_daemon_profile_path()
            .ok()
            .map(|path| crate::system::protection_state::state_path_for_profile(&path));
        let controller = Self::new_with_log_dir(constants, profile, locale, log_dir);
        match state_path {
            Some(path) => controller.with_protection_state_path(path),
            None => controller,
        }
    }

    /// Marks this controller as hosted by the daemon process. Must be called before the
    /// controller is cloned.
    pub fn with_daemon_host(mut self, kind: DaemonHostKind) -> Self {
        self.daemon_host = Some(Arc::new(DaemonHostInfo {
            kind,
            pid: std::process::id(),
            started_at_epoch_ms: crate::system::protection_state::now_epoch_ms(),
        }));
        self
    }

    pub fn new_user_cli(constants: SystemConstants, profile: ProfileConfig, locale: &str) -> Self {
        let log_dir = constants.telemetry.resolve_user_log_dir();
        Self::new_with_log_dir(constants, profile, locale, log_dir)
    }

    pub fn new_with_log_dir(
        constants: SystemConstants,
        profile: ProfileConfig,
        locale: &str,
        log_dir: std::path::PathBuf,
    ) -> Self {
        let mut profile = profile;
        RuleEngine::sort_rules(&mut profile.rules);
        let i18n = I18nRegistry::new(locale);
        let dns = FakeIpEngine::new(&profile.dns_config, &constants.dns);
        let process_resolver = ProcessResolver::new(constants.telemetry.process_cache_ttl_ms);
        let telemetry =
            TelemetryHub::new_with_log_dir(&constants.telemetry, log_dir, profile.enable_logging);

        let nat_table = TransparentNatTable::new(
            std::process::id(),
            constants.network.default_transparent_tcp_port,
            constants.network.default_relay_tcp_port,
            constants.network.default_relay_http_port,
        );
        let upstream_endpoints: Vec<(IpAddr, u16)> = profile
            .proxies
            .iter()
            .filter_map(|p| p.host.parse::<IpAddr>().ok().map(|ip| (ip, p.port)))
            .collect();
        nat_table.set_upstream_endpoints(upstream_endpoints);

        #[cfg(windows)]
        let interceptor_backend: Arc<dyn Interceptor> = Arc::new(WinDivertInterceptor::new());
        #[cfg(not(windows))]
        let interceptor_backend: Arc<dyn Interceptor> = Arc::new(NftablesInterceptor::new());

        let dns_server_tracker = DnsServerTracker::new(telemetry.clone());
        dns_server_tracker.configure(
            &constants.dns.default_dns_server_processes,
            &profile.dns_config.dns_server_processes,
        );

        let udp_manager = UdpAssociationManager::new(&constants);
        let warn_rate_limiter = WarnRateLimiter::new(Duration::from_secs(
            constants.network.udp_warn_rate_limit_secs.max(1),
        ));

        let controller = Self {
            constants: Arc::new(constants),
            profile: Arc::new(RwLock::new(profile)),
            i18n,
            dns,
            process_resolver,
            telemetry,
            nat_table,
            udp_manager,
            warn_rate_limiter,
            dns_server_tracker,
            fragmented_udp_drop_count: Arc::new(AtomicU64::new(0)),
            orphan_fragment_drop_count: Arc::new(AtomicU64::new(0)),
            last_seen_orig_resolver: Arc::new(RwLock::new(None)),
            system_resolvers_override: Arc::new(RwLock::new(None)),
            bootstrapped_proxy_endpoints: Arc::new(DashMap::new()),
            direct_udp_pool: Arc::new(parking_lot::Mutex::new(Vec::new())),
            direct_udp_v6_pool: Arc::new(parking_lot::Mutex::new(Vec::new())),
            relay_caches: Arc::new(RelayCaches::new()),
            interceptor_backend,
            running: Arc::new(AtomicBool::new(false)),
            engine_lifecycle: Arc::new(parking_lot::Mutex::new(())),
            profile_save_lock: Arc::new(parking_lot::Mutex::new(())),
            engine_runtime: Arc::new(parking_lot::Mutex::new(None)),
            protection: Arc::new(super::protection::ProtectionRuntime::new(None)),
            proxy_health: Arc::new(RwLock::new(std::collections::HashMap::new())),
            proxy_evidence: Arc::default(),
            daemon_host: None,
            rule_expiry_tx: tokio::sync::broadcast::channel(RULE_EXPIRY_CHANNEL_CAPACITY).0,
        };

        controller.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_ENGINE,
            controller
                .i18n
                .t_english("cli.engine.startup.loaded_profile"),
        );

        controller
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }
}
