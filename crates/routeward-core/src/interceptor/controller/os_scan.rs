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

use crate::config::{RuleAction, TransportProtocol};
use crate::interceptor::policy::block_reason_for_rule;
use crate::interceptor::RouteWardController;
#[cfg(windows)]
use crate::interceptor::COMPONENT_ENGINE;
use crate::rules::ConnectionRequest;
#[cfg(windows)]
use crate::rules::RuleEngine;
#[cfg(windows)]
use crate::telemetry::LogLevel;
use crate::telemetry::{BlockedRecord, ConnectionStatus, TrackedConnection};
use chrono::Utc;

/// Upper bound of the established connections inspected by the start notice.
#[cfg(windows)]
const PREEXISTING_SCAN_LIMIT: usize = 8192;
/// Number of processes named in the start notice before the rest is summarised.
#[cfg(windows)]
const PREEXISTING_NOTICE_TOP_PROCESSES: usize = 5;

/// Builds the start notice from per-process counts of connections opened before the start, or
/// `None` when there are none.
#[cfg(windows)]
fn format_preexisting_connections_notice(
    per_process: std::collections::HashMap<String, usize>,
) -> Option<String> {
    let total: usize = per_process.values().sum();
    if total == 0 {
        return None;
    }
    let mut ranked: Vec<(String, usize)> = per_process.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let hidden = ranked
        .len()
        .saturating_sub(PREEXISTING_NOTICE_TOP_PROCESSES);
    let mut names: Vec<String> = ranked
        .iter()
        .take(PREEXISTING_NOTICE_TOP_PROCESSES)
        .map(|(name, count)| format!("{name} x{count}"))
        .collect();
    if hidden > 0 {
        names.push(format!("and {hidden} more"));
    }
    Some(format!(
        "{total} connections opened before start are not intercepted until they reconnect ({}); restart these apps",
        names.join(", ")
    ))
}

impl RouteWardController {
    /// Logs one Info line counting the established TCP connections opened before the engine started
    /// whose process now matches a Proxy, Chain or Block rule. Windows redirects new connections
    /// only, so these keep their original route (and bypass Block rules) until the application
    /// reconnects. Read-only: one IP Helper table dump, nothing is reset.
    #[cfg(windows)]
    pub(super) fn report_preexisting_connections(&self) {
        let own_pid = std::process::id();
        let sockets = self
            .process_resolver
            .scan_established_tcp_sockets(PREEXISTING_SCAN_LIMIT);
        let mut per_process: std::collections::HashMap<String, usize> =
            std::collections::HashMap::new();
        {
            let prof = self.profile.read();
            for sock in sockets.into_iter().filter(|sock| sock.pid != own_pid) {
                let req = ConnectionRequest {
                    process_name: sock.process_name.clone(),
                    process_path: Some(sock.process_path),
                    target_host: sock.remote_ip.clone(),
                    target_ip: Some(sock.remote_ip),
                    target_port: sock.remote_port,
                    protocol: TransportProtocol::Tcp,
                };
                let eval = RuleEngine::evaluate(&req, &prof.rules, &prof.default_action, None);
                if matches!(
                    eval.action,
                    RuleAction::Proxy { .. } | RuleAction::Chain { .. } | RuleAction::Block
                ) {
                    *per_process.entry(sock.process_name).or_insert(0) += 1;
                }
            }
        }
        if let Some(message) = format_preexisting_connections_notice(per_process) {
            self.telemetry
                .push_log(LogLevel::Info, COMPONENT_ENGINE, message);
        }
    }

    pub fn scan_and_ingest_os_sockets(&self, max_entries: usize) -> Vec<TrackedConnection> {
        let os_sockets = self
            .process_resolver
            .scan_established_tcp_sockets(max_entries);
        let mut ingested = Vec::with_capacity(os_sockets.len());

        for sock in os_sockets {
            let conn_id = format!(
                "os-{}-{}-{}:{}",
                sock.pid, sock.local_port, sock.remote_ip, sock.remote_port
            );
            let eval = self.evaluate_rule(&ConnectionRequest {
                process_name: sock.process_name.clone(),
                process_path: Some(sock.process_path.clone()),
                target_host: sock.remote_ip.clone(),
                target_ip: Some(sock.remote_ip.clone()),
                target_port: sock.remote_port,
                protocol: TransportProtocol::Tcp,
            });

            let route_label = self.format_action_label(&eval.action);
            let is_proxied = matches!(
                eval.action,
                RuleAction::Proxy { .. } | RuleAction::Chain { .. }
            );

            let tracked = if eval.action == RuleAction::Block {
                let mut blocked = TrackedConnection::blocked(
                    BlockedRecord::new(
                        block_reason_for_rule(&eval.matched_rule_id),
                        TransportProtocol::Tcp,
                        eval.matched_rule_name,
                    )
                    .process(sock.process_name, sock.process_path, sock.pid)
                    .target(sock.remote_ip.clone(), sock.remote_port)
                    .with_ip(Some(sock.remote_ip))
                    .with_domain(eval.effective_domain)
                    .with_rule_id(eval.matched_rule_id)
                    .simulated(),
                );
                blocked.id = conn_id;
                blocked
            } else {
                TrackedConnection {
                    id: conn_id,
                    pid: sock.pid,
                    process_name: sock.process_name,
                    process_path: sock.process_path,
                    target_host: sock.remote_ip.clone(),
                    resolved_domain: eval.effective_domain,
                    target_port: sock.remote_port,
                    protocol: TransportProtocol::Tcp,
                    matched_rule: eval.matched_rule_name,
                    route_label,
                    latency_ms: 0,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    status: ConnectionStatus::Active,
                    started_at: Utc::now(),
                    error_detail: None,
                    block_reason: None,
                    matched_rule_id: Some(eval.matched_rule_id),
                    proxy_id: None,
                    target_ip: Some(sock.remote_ip),
                    simulated: true,
                }
            };

            self.telemetry
                .record_connection(tracked.clone(), is_proxied);
            ingested.push(tracked);
        }
        ingested
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn preexisting_connections_notice_ranks_processes_and_caps_the_list() {
        assert!(format_preexisting_connections_notice(Default::default()).is_none());

        let mut counts = std::collections::HashMap::new();
        for (name, count) in [
            ("chrome.exe", 12),
            ("firefox.exe", 4),
            ("a.exe", 1),
            ("b.exe", 1),
            ("c.exe", 1),
            ("d.exe", 1),
        ] {
            counts.insert(name.to_string(), count);
        }
        let notice = format_preexisting_connections_notice(counts).expect("notice");
        assert!(notice.starts_with("20 connections opened before start"));
        assert!(notice.contains("chrome.exe x12, firefox.exe x4, a.exe x1"));
        assert!(notice.contains("and 1 more"));
        assert!(!notice.contains("d.exe"));
    }
}
