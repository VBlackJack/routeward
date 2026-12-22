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

use super::{or_shutdown, EngineRuntime, ShutdownSignal, ENGINE_SHUTDOWN_JOIN_TIMEOUT};
use crate::error::{RouteWardError, RouteWardResult, ERR_KEY_DAEMON_IPC_ERROR};
use crate::interceptor::dns_handler::MAX_UDP_DATAGRAM_BYTES;
use crate::interceptor::dns_server_exempt::UidSets;
use crate::interceptor::nftables::NftablesInterceptor;
use crate::interceptor::{RouteWardController, COMPONENT_ENGINE, COMPONENT_TRANSPARENT};
use crate::proxy::ProxyConnector;
use crate::telemetry::LogLevel;
use chrono::Utc;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Pause after an `accept()` failure that is not about one client, so that a lasting one (no
/// file descriptor left) does not spin a core.
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(25);
const RELAY_ACCEPT_WARN_KEY: &str = "relay_accept_error";
const TRANSPARENT_ACCEPT_WARN_KEY: &str = "transparent_accept_error";
const DNS_TCP_ACCEPT_WARN_KEY: &str = "dns_tcp_accept_error";

impl RouteWardController {
    /// Handles a failed `accept()` of an engine listener. A reset or aborted connection concerns
    /// one client: nothing to do. Any other error is logged (rate limited) and followed by a
    /// pause. Returns false when the engine shuts down during the pause.
    async fn pause_after_accept_error(
        &self,
        warn_key: &str,
        err: &std::io::Error,
        signal: &mut ShutdownSignal,
    ) -> bool {
        if matches!(
            err.kind(),
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
        ) {
            return true;
        }
        self.push_rate_limited_warn(
            warn_key,
            COMPONENT_ENGINE,
            format!("Could not accept a connection ({warn_key}): {err}"),
        );
        or_shutdown(signal, tokio::time::sleep(ACCEPT_ERROR_BACKOFF))
            .await
            .is_some()
    }

    /// Starts the relay, transparent and DNS listeners. Returns `Ok(())` when the engine is
    /// running afterwards (including when it already was) and the bind error when a listener could
    /// not be bound, in which case the engine stays stopped.
    pub fn start_engine(&self) -> RouteWardResult<()> {
        // Serialises with `stop_engine` so a concurrent stop can never run between the start of
        // this call and the storage of the shutdown handle. Listener tasks never take this lock.
        let _lifecycle = self.engine_lifecycle.lock();
        if self
            .running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Ok(());
        }

        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_ENGINE,
            self.i18n.t_english("cli.engine.startup.banner"),
        );

        // Bind first, spawn after: a listener that cannot be bound would otherwise leave the
        // interceptor reflecting traffic toward a dead port.
        let listeners = match self.bind_engine_listeners() {
            Ok(listeners) => listeners,
            Err(err) => {
                self.telemetry.push_log(
                    LogLevel::Error,
                    COMPONENT_ENGINE,
                    format!("Engine startup aborted, no listener was started: {err}"),
                );
                self.running.store(false, Ordering::SeqCst);
                return Err(err);
            }
        };

        self.flush_os_dns_cache("startup");

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();

        let ticker_ctrl = self.clone();
        let mut ticker_signal = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let interval =
                Duration::from_millis(ticker_ctrl.constants.telemetry.sampling_interval_ms);
            while ticker_ctrl.is_running() {
                ticker_ctrl.telemetry.tick_bandwidth_sample();
                // Memory only: persisting the profile is the daemon's job (see ipc), so a
                // `run --profile X` engine never writes the daemon profile file.
                ticker_ctrl.sweep_expired_rules(Utc::now());
                if or_shutdown(&mut ticker_signal, tokio::time::sleep(interval))
                    .await
                    .is_none()
                {
                    break;
                }
            }
        }));

        // Read-only notice about connections opened before the engine started: they keep their
        // original route until the application reconnects. Runs once, off every packet path.
        #[cfg(windows)]
        {
            let notice_ctrl = self.clone();
            tasks.push(tokio::spawn(async move {
                let _ = tokio::task::spawn_blocking(move || {
                    notice_ctrl.report_preexisting_connections();
                })
                .await;
            }));
        }

        let dns_scan_ctrl = self.clone();
        let mut dns_scan_signal = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let interval = Duration::from_millis(
                dns_scan_ctrl
                    .constants
                    .dns
                    .dns_server_process_scan_interval_ms
                    .max(1),
            );
            while dns_scan_ctrl.is_running() {
                let scan_ctrl = dns_scan_ctrl.clone();
                let scan = tokio::task::spawn_blocking(move || {
                    scan_ctrl.refresh_dns_server_tracker();
                });
                if or_shutdown(&mut dns_scan_signal, scan).await.is_none() {
                    break;
                }
                if or_shutdown(&mut dns_scan_signal, tokio::time::sleep(interval))
                    .await
                    .is_none()
                {
                    break;
                }
            }
        }));

        let relay_ctrl = self.clone();
        let relay_listener = listeners.relay;
        let mut relay_signal = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            while relay_ctrl.is_running() {
                match or_shutdown(&mut relay_signal, relay_listener.accept()).await {
                    None => break,
                    Some(Ok((client_stream, peer_addr))) => {
                        let conn_ctrl = relay_ctrl.clone();
                        tokio::spawn(async move {
                            let _ = conn_ctrl
                                .handle_local_socks5_client(client_stream, peer_addr.port())
                                .await;
                        });
                    }
                    Some(Err(err)) => {
                        if !relay_ctrl
                            .pause_after_accept_error(
                                RELAY_ACCEPT_WARN_KEY,
                                &err,
                                &mut relay_signal,
                            )
                            .await
                        {
                            break;
                        }
                    }
                }
            }
        }));

        let trans_ctrl = self.clone();
        let trans_listener = listeners.transparent;
        let trans_signal = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            RouteWardController::accept_transparent_tcp_loop(
                trans_ctrl,
                trans_listener,
                trans_signal,
            )
            .await;
        }));

        if let Some(v6_ip) = Self::ipv6_counterpart(&self.constants.network.transparent_bind_host) {
            let port = self.constants.network.default_transparent_tcp_port;
            match Self::bind_tcp_v6_only(v6_ip, port) {
                Ok(listener) => {
                    self.telemetry.push_log(
                        LogLevel::Info,
                        COMPONENT_TRANSPARENT,
                        format!(
                            "{}: [{}]:{}",
                            self.i18n
                                .t_english("cli.engine.startup.listening_transparent"),
                            v6_ip,
                            port
                        ),
                    );
                    let trans_v6_ctrl = self.clone();
                    let trans_v6_signal = shutdown_rx.clone();
                    tasks.push(tokio::spawn(async move {
                        RouteWardController::accept_transparent_tcp_loop(
                            trans_v6_ctrl,
                            listener,
                            trans_v6_signal,
                        )
                        .await;
                    }));
                }
                Err(err) => {
                    self.telemetry.push_log(
                        LogLevel::Warn,
                        COMPONENT_TRANSPARENT,
                        format!(
                            "IPv6 transparent TCP listener disabled on [{v6_ip}]:{port}: {err}"
                        ),
                    );
                }
            }
        }

        let dns_udp_ctrl = self.clone();
        let dns_udp_socket = listeners.dns_udp;
        let mut dns_udp_signal = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; dns_udp_ctrl.constants.dns.udp_response_buffer_bytes];
            let mut join_set = tokio::task::JoinSet::new();
            while dns_udp_ctrl.is_running() {
                while join_set.try_join_next().is_some() {}
                let received = or_shutdown(
                    &mut dns_udp_signal,
                    NftablesInterceptor::recv_udp_with_local_ip(&dns_udp_socket, &mut buf),
                )
                .await;
                match received {
                    None => break,
                    Some(Ok((len, peer_addr, local_dst_ip))) => {
                        let query_bytes = buf[..len].to_vec();
                        let sock_reply = Arc::clone(&dns_udp_socket);
                        let ctrl_query = dns_udp_ctrl.clone();
                        join_set.spawn(async move {
                            let work = async {
                                let orig_resolver =
                                    ctrl_query.lookup_udp_orig_dns_resolver(peer_addr).await;
                                let resp = ctrl_query
                                    .resolve_dns_query_async(&query_bytes, orig_resolver, true)
                                    .await;
                                if !resp.is_empty() {
                                    let _ = NftablesInterceptor::send_udp_from_local_ip(
                                        &sock_reply,
                                        &resp,
                                        peer_addr,
                                        local_dst_ip,
                                    )
                                    .await;
                                }
                            };
                            work.await;
                        });
                    }
                    Some(Err(_)) => {}
                }
            }
            join_set.shutdown().await;
        }));

        if let Some(v6_ip) = Self::ipv6_counterpart(&self.constants.network.transparent_bind_host) {
            let port = self.constants.network.default_dns_listen_port;
            match Self::bind_udp_v6_only(v6_ip, port) {
                Ok(socket) => {
                    ProxyConnector::apply_platform_mark_udp(
                        &socket,
                        self.constants.network.linux_fwmark,
                    );
                    NftablesInterceptor::enable_ipv6_udp_pktinfo(&socket);
                    let socket = Arc::new(socket);
                    self.telemetry.push_log(
                        LogLevel::Info,
                        COMPONENT_ENGINE,
                        format!("Listening for IPv6 UDP DNS queries on [{v6_ip}]:{port}"),
                    );
                    let dns_udp_v6_ctrl = self.clone();
                    let mut dns_udp_v6_signal = shutdown_rx.clone();
                    tasks.push(tokio::spawn(async move {
                        let mut buf =
                            vec![0u8; dns_udp_v6_ctrl.constants.dns.udp_response_buffer_bytes];
                        let mut join_set = tokio::task::JoinSet::new();
                        while dns_udp_v6_ctrl.is_running() {
                            while join_set.try_join_next().is_some() {}
                            let received = or_shutdown(
                                &mut dns_udp_v6_signal,
                                NftablesInterceptor::recv_udp_v6_with_local_ip(&socket, &mut buf),
                            )
                            .await;
                            match received {
                                None => break,
                                Some(Ok((len, peer_addr, local_dst_ip))) => {
                                    let query_bytes = buf[..len].to_vec();
                                    let sock_reply = Arc::clone(&socket);
                                    let ctrl_query = dns_udp_v6_ctrl.clone();
                                    join_set.spawn(async move {
                                        let work = async {
                                            let orig_resolver = ctrl_query
                                                .lookup_udp_orig_dns_resolver(peer_addr)
                                                .await;
                                            let resp = ctrl_query
                                                .resolve_dns_query_async(
                                                    &query_bytes,
                                                    orig_resolver,
                                                    true,
                                                )
                                                .await;
                                            if !resp.is_empty() {
                                                let _ =
                                                    NftablesInterceptor::send_udp_v6_from_local_ip(
                                                        &sock_reply,
                                                        &resp,
                                                        peer_addr,
                                                        local_dst_ip,
                                                    )
                                                    .await;
                                            }
                                        };
                                        work.await;
                                    });
                                }
                                Some(Err(_)) => {}
                            }
                        }
                        join_set.shutdown().await;
                    }));
                }
                Err(err) => {
                    self.telemetry.push_log(
                        LogLevel::Warn,
                        COMPONENT_ENGINE,
                        format!("IPv6 UDP DNS listener disabled on [{v6_ip}]:{port}: {err}"),
                    );
                }
            }
        }

        let dns_tcp_ctrl = self.clone();
        let dns_tcp_listener = listeners.dns_tcp;
        let dns_tcp_signal = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let dns_port = dns_tcp_ctrl.constants.network.default_dns_listen_port;
            RouteWardController::accept_dns_tcp_loop(
                dns_tcp_ctrl,
                dns_tcp_listener,
                dns_port,
                dns_tcp_signal,
            )
            .await;
        }));

        if let Some(v6_ip) = Self::ipv6_counterpart(&self.constants.network.transparent_bind_host) {
            let dns_port = self.constants.network.default_dns_listen_port;
            match Self::bind_tcp_v6_only(v6_ip, dns_port) {
                Ok(listener) => {
                    self.telemetry.push_log(
                        LogLevel::Info,
                        COMPONENT_ENGINE,
                        format!("Listening for IPv6 TCP DNS queries on [{v6_ip}]:{dns_port}"),
                    );
                    let dns_tcp_v6_ctrl = self.clone();
                    let dns_tcp_v6_signal = shutdown_rx.clone();
                    tasks.push(tokio::spawn(async move {
                        RouteWardController::accept_dns_tcp_loop(
                            dns_tcp_v6_ctrl,
                            listener,
                            dns_port,
                            dns_tcp_v6_signal,
                        )
                        .await;
                    }));
                }
                Err(err) => {
                    self.telemetry.push_log(
                        LogLevel::Warn,
                        COMPONENT_ENGINE,
                        format!("IPv6 TCP DNS listener disabled on [{v6_ip}]:{dns_port}: {err}"),
                    );
                }
            }
        }

        let local_name_ctrl = self.clone();
        let local_name_socket = listeners.local_name;
        let mut local_name_signal = shutdown_rx.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
            let mut join_set = tokio::task::JoinSet::new();
            while local_name_ctrl.is_running() {
                while join_set.try_join_next().is_some() {}
                let received = or_shutdown(
                    &mut local_name_signal,
                    NftablesInterceptor::recv_udp_tproxy_orig_dst(&local_name_socket, &mut buf),
                )
                .await;
                match received {
                    None => break,
                    Some(Ok((len, client_addr, orig_dst))) => {
                        let pkt_bytes = buf[..len].to_vec();
                        let sock_reply = Arc::clone(&local_name_socket);
                        let ctrl_inspect = local_name_ctrl.clone();
                        join_set.spawn(async move {
                            let work = ctrl_inspect.handle_tproxy_udp_datagram(
                                &pkt_bytes,
                                SocketAddr::V4(client_addr),
                                orig_dst.map(SocketAddr::V4),
                                &sock_reply,
                            );
                            work.await;
                        });
                    }
                    Some(Err(_)) => {}
                }
            }
            join_set.shutdown().await;
        }));

        if let Some(v6_ip) = Self::ipv6_counterpart(&self.constants.network.transparent_bind_host) {
            let inspect_port = self.constants.network.default_local_name_inspect_port;
            match Self::bind_udp_v6_only(v6_ip, inspect_port) {
                Ok(socket) => {
                    ProxyConnector::apply_platform_mark_udp(
                        &socket,
                        self.constants.network.linux_fwmark,
                    );
                    if let Err(err) = NftablesInterceptor::enable_udp_tproxy_v6_options(&socket) {
                        self.telemetry.push_log(
                            LogLevel::Warn,
                            COMPONENT_ENGINE,
                            format!("Could not enable IPv6 TPROXY/IPV6_RECVORIGDSTADDR on [{v6_ip}]:{inspect_port}: {err}"),
                        );
                    }
                    let socket = Arc::new(socket);
                    self.telemetry.push_log(
                        LogLevel::Info,
                        COMPONENT_ENGINE,
                        format!(
                            "Listening for IPv6 TPROXY UDP inspection on [{v6_ip}]:{inspect_port}"
                        ),
                    );
                    let local_name_v6_ctrl = self.clone();
                    let mut local_name_v6_signal = shutdown_rx.clone();
                    tasks.push(tokio::spawn(async move {
                        let mut buf = vec![0u8; MAX_UDP_DATAGRAM_BYTES];
                        let mut join_set = tokio::task::JoinSet::new();
                        while local_name_v6_ctrl.is_running() {
                            while join_set.try_join_next().is_some() {}
                            let received = or_shutdown(
                                &mut local_name_v6_signal,
                                NftablesInterceptor::recv_udp_tproxy_v6_orig_dst(&socket, &mut buf),
                            )
                            .await;
                            match received {
                                None => break,
                                Some(Ok((len, client_addr, orig_dst))) => {
                                    let pkt_bytes = buf[..len].to_vec();
                                    let sock_reply = Arc::clone(&socket);
                                    let ctrl_inspect = local_name_v6_ctrl.clone();
                                    join_set.spawn(async move {
                                        let work = ctrl_inspect.handle_tproxy_udp_datagram(
                                            &pkt_bytes,
                                            SocketAddr::V6(client_addr),
                                            orig_dst.map(SocketAddr::V6),
                                            &sock_reply,
                                        );
                                        work.await;
                                    });
                                }
                                Some(Err(_)) => {}
                            }
                        }
                        join_set.shutdown().await;
                    }));
                }
                Err(err) => {
                    self.telemetry.push_log(
                        LogLevel::Warn,
                        COMPONENT_ENGINE,
                        format!(
                            "IPv6 TPROXY UDP listener disabled on [{v6_ip}]:{inspect_port}: {err}"
                        ),
                    );
                }
            }
        }

        let bootstrap_ctrl = self.clone();
        let mut bootstrap_signal = shutdown_rx;
        tasks.push(tokio::spawn(async move {
            let _ = or_shutdown(
                &mut bootstrap_signal,
                bootstrap_ctrl.bootstrap_resolve_proxy_hosts(),
            )
            .await;
        }));

        *self.engine_runtime.lock() = Some(EngineRuntime {
            shutdown: shutdown_tx,
            tasks,
        });
        // Defence in depth: should the engine have been flagged stopped meanwhile, do not leave
        // the freshly spawned tasks parked with an unfired signal.
        if !self.is_running() {
            self.shutdown_engine_tasks();
        }
        Ok(())
    }

    pub(in crate::interceptor) async fn accept_transparent_tcp_loop(
        ctrl: RouteWardController,
        listener: TcpListener,
        mut signal: ShutdownSignal,
    ) {
        while ctrl.is_running() {
            match or_shutdown(&mut signal, listener.accept()).await {
                None => break,
                Some(Ok((client_stream, peer_addr))) => {
                    let conn_ctrl = ctrl.clone();
                    tokio::spawn(async move {
                        let _ = conn_ctrl
                            .handle_transparent_tcp_client(client_stream, peer_addr)
                            .await;
                    });
                }
                Some(Err(err)) => {
                    if !ctrl
                        .pause_after_accept_error(TRANSPARENT_ACCEPT_WARN_KEY, &err, &mut signal)
                        .await
                    {
                        break;
                    }
                }
            }
        }
    }

    pub(in crate::interceptor) async fn accept_dns_tcp_loop(
        ctrl: RouteWardController,
        listener: TcpListener,
        dns_port: u16,
        mut signal: ShutdownSignal,
    ) {
        while ctrl.is_running() {
            match or_shutdown(&mut signal, listener.accept()).await {
                None => break,
                Some(Ok((stream, _peer_addr))) => {
                    let ctrl_query = ctrl.clone();
                    tokio::spawn(async move {
                        #[cfg(not(windows))]
                        let orig_resolver =
                            NftablesInterceptor::query_original_dst_any(&stream, dns_port);
                        #[cfg(windows)]
                        let orig_resolver: Option<SocketAddr> = {
                            let _ = dns_port;
                            None
                        };
                        let _ = ctrl_query
                            .handle_dns_tcp_stream(stream, orig_resolver)
                            .await;
                    });
                }
                Some(Err(err)) => {
                    if !ctrl
                        .pause_after_accept_error(DNS_TCP_ACCEPT_WARN_KEY, &err, &mut signal)
                        .await
                    {
                        break;
                    }
                }
            }
        }
    }

    /// Starts the OS-level transparent packet interceptor (`Interceptor` trait backend).
    ///
    /// Refuses to start when the engine is not running: its listeners are what the interceptor
    /// reflects traffic to, so a failed listener bind must never end with an active interceptor
    /// (and a kill switch) pointing at a dead port. A backend that fails halfway is stopped so
    /// no driver handle or firewall rule stays applied.
    pub fn start_transparent_interceptor(&self) -> RouteWardResult<&'static str> {
        let backend_name = self.interceptor_backend.name();
        if !self.is_running() {
            let detail = format!(
                "Refusing to start the {backend_name} interceptor: the engine listeners are not bound"
            );
            self.telemetry
                .push_log(LogLevel::Error, COMPONENT_ENGINE, detail.clone());
            return Err(RouteWardError::DaemonError {
                key: ERR_KEY_DAEMON_IPC_ERROR,
                detail,
            });
        }
        self.refresh_dns_server_tracker();
        if let Err(err) = self.interceptor_backend.start(self.clone()) {
            self.telemetry.push_log(
                LogLevel::Error,
                COMPONENT_ENGINE,
                format!("Failed to start the {backend_name} interceptor: {err}"),
            );
            self.interceptor_backend.stop();
            return Err(err);
        }
        {
            // A stop that arrived during the start found nothing to stop. The lifecycle lock
            // waits for one still in progress.
            let _lifecycle = self.engine_lifecycle.lock();
            if !self.is_running() {
                self.interceptor_backend.stop();
                return Err(RouteWardError::DaemonError {
                    key: ERR_KEY_DAEMON_IPC_ERROR,
                    detail: format!(
                        "The engine stopped while the {backend_name} interceptor was starting"
                    ),
                });
            }
        }
        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_ENGINE,
            format!(
                "{}: {backend_name}",
                self.i18n
                    .t_english("cli.engine.startup.interception_active")
            ),
        );
        Ok(backend_name)
    }

    pub fn stop_engine(&self) {
        let _lifecycle = self.engine_lifecycle.lock();
        let was_active = self.interceptor_backend.is_active();
        self.interceptor_backend.stop();
        self.dns_server_tracker
            .mark_uid_sets_applied(UidSets::default());
        self.udp_manager.clear_all();
        let was_running = self.running.swap(false, Ordering::SeqCst);
        self.shutdown_engine_tasks();
        if was_running || was_active {
            self.flush_os_dns_cache("shutdown");
        }
        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_ENGINE,
            self.i18n.t_english("app.header.engine.stopped"),
        );
        self.telemetry.flush_file_logger();
    }

    /// Fires the shutdown signal of the current start so every listener task drops its socket,
    /// then waits (bounded) for those tasks to finish so the ports can be bound again at once.
    ///
    /// The wait only happens on a multi-thread runtime, where `block_in_place` hands the worker's
    /// queue to another thread; on a current-thread runtime the tasks cannot make progress while
    /// this thread blocks, so they finish at the caller's next await point instead.
    fn shutdown_engine_tasks(&self) {
        let Some(runtime) = self.engine_runtime.lock().take() else {
            return;
        };
        let _ = runtime.shutdown.send(true);
        let tasks = runtime.tasks;
        let multi_thread = tokio::runtime::Handle::try_current()
            .map(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
            .unwrap_or(false);
        if !multi_thread {
            return;
        }
        let unfinished = tokio::task::block_in_place(|| {
            tokio::runtime::Handle::current().block_on(async move {
                let deadline = tokio::time::Instant::now() + ENGINE_SHUTDOWN_JOIN_TIMEOUT;
                let mut unfinished = 0usize;
                for mut task in tasks {
                    if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
                        task.abort();
                        unfinished += 1;
                    }
                }
                unfinished
            })
        });
        if unfinished > 0 {
            self.telemetry.push_log(
                LogLevel::Warn,
                COMPONENT_ENGINE,
                format!(
                    "{unfinished} engine task(s) did not stop within {} ms and were aborted",
                    ENGINE_SHUTDOWN_JOIN_TIMEOUT.as_millis()
                ),
            );
        }
    }
}

#[cfg(test)]
mod accept_error_tests {
    use super::*;
    use crate::config::{ProfileConfig, SystemConstants};
    use std::io::{Error, ErrorKind};
    use std::time::Instant;

    const TEST_WARN_KEY: &str = "test_accept_error";

    fn warnings(controller: &RouteWardController) -> usize {
        controller
            .telemetry
            .list_logs()
            .iter()
            .filter(|entry| entry.message.contains(TEST_WARN_KEY))
            .count()
    }

    #[tokio::test]
    async fn an_accept_error_pauses_logs_once_and_gives_way_to_the_shutdown() {
        let dir = std::env::temp_dir().join(format!("routeward_accept_{}", uuid::Uuid::new_v4()));
        let controller = RouteWardController::new_with_log_dir(
            SystemConstants::load_embedded().expect("constants"),
            ProfileConfig::load_embedded_default().expect("profile"),
            "en",
            dir.clone(),
        );
        let (shutdown, mut signal) = watch::channel(false);
        let lasting = Error::other("no file descriptor left");

        let started = Instant::now();
        for _ in 0..3 {
            assert!(
                controller
                    .pause_after_accept_error(TEST_WARN_KEY, &lasting, &mut signal)
                    .await
            );
        }
        assert!(started.elapsed() >= ACCEPT_ERROR_BACKOFF * 3);
        assert_eq!(warnings(&controller), 1);

        shutdown.send(true).expect("receiver alive");
        // No pause for one client's reset: a pause would report the shutdown.
        for kind in [ErrorKind::ConnectionReset, ErrorKind::ConnectionAborted] {
            let reset = Error::from(kind);
            assert!(
                controller
                    .pause_after_accept_error(TEST_WARN_KEY, &reset, &mut signal)
                    .await
            );
        }
        assert!(
            !controller
                .pause_after_accept_error(TEST_WARN_KEY, &lasting, &mut signal)
                .await
        );
        assert_eq!(warnings(&controller), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
