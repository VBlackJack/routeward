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

use crate::checker::{ProxyChecker, ProxyHealthReport};
use crate::config::ProxyNode;
use crate::error::{RouteWardError, RouteWardResult, ERR_KEY_PROXY_NOT_FOUND};
use crate::interceptor::{RouteWardController, COMPONENT_PROXY};
use crate::proxy::evidence::{node_fingerprint, ProxyObserver, ProxyOutcome};
use crate::proxy::uri::ProxyUriCodec;
use crate::telemetry::LogLevel;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Maximum number of proxies probed at the same time by `test_all_proxies`.
const TEST_ALL_PROXIES_MAX_CONCURRENCY: usize = 8;

/// What the negotiation of one proxy test showed.
#[derive(Default)]
struct TestVerdict(AtomicBool);

impl TestVerdict {
    fn proxy_answered(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

impl ProxyObserver for TestVerdict {
    fn observe(&self, _proxy_id: &str, outcome: ProxyOutcome) {
        if outcome == ProxyOutcome::Up {
            self.0.store(true, Ordering::SeqCst);
        }
    }
}

/// Normalizes an optional SNI for comparison: trimmed, ASCII-lowercased, empty treated as absent.
fn normalized_sni(sni: Option<&str>) -> Option<String> {
    sni.map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

/// The server name actually presented in the TLS handshake: the normalized explicit SNI, else
/// the normalized host, and none when TLS is off. Comparing this (not the raw field) keeps an
/// absent SNI and an SNI equal to the host equivalent, while any real change still differs.
fn effective_sni(node: &ProxyNode) -> Option<String> {
    if !node.tls {
        return None;
    }
    normalized_sni(node.sni.as_deref()).or_else(|| normalized_sni(Some(node.host.as_str())))
}

/// True when `incoming` still targets the same endpoint and identity as `existing`, so a stored
/// password may be reused: same host (trimmed, case-insensitive), port, protocol, TLS flags, SNI
/// and username (trimmed). Any change could redirect the credentials to a different server.
fn same_credential_endpoint(existing: &ProxyNode, incoming: &ProxyNode) -> bool {
    let username = |n: &ProxyNode| n.auth.as_ref().map(|a| a.username.trim().to_string());
    existing.id == incoming.id
        && existing
            .host
            .trim()
            .eq_ignore_ascii_case(incoming.host.trim())
        && existing.port == incoming.port
        && existing.protocol == incoming.protocol
        && existing.tls == incoming.tls
        && existing.tls_skip_verify == incoming.tls_skip_verify
        && effective_sni(existing) == effective_sni(incoming)
        && username(existing) == username(incoming)
}

/// Fills a missing incoming password from the stored one, only when the endpoint and identity
/// are unchanged (see [`same_credential_endpoint`]); otherwise the node ends up without a stored
/// password. Always recomputes `has_password` from the real stored value.
pub(crate) fn carry_over_stored_password(existing: &ProxyNode, incoming: &mut ProxyNode) {
    let same_endpoint = same_credential_endpoint(existing, incoming);
    let Some(incoming_creds) = incoming.auth.as_mut() else {
        return;
    };
    if incoming_creds.password.is_none() && same_endpoint {
        if let Some(existing_creds) = existing.auth.as_ref() {
            incoming_creds.password = existing_creds.password.clone();
        }
    }
    incoming_creds.has_password = incoming_creds.has_stored_password();
}

impl RouteWardController {
    /// Latest known proxy health reports (filled by [`Self::test_proxy`]).
    pub fn proxy_health_snapshot(&self) -> Vec<ProxyHealthReport> {
        self.proxy_health.read().values().cloned().collect()
    }

    pub async fn test_proxy(&self, proxy_id: &str) -> RouteWardResult<ProxyHealthReport> {
        let node = {
            let prof = self.profile.read();
            prof.proxies
                .iter()
                .find(|p| p.id == proxy_id)
                .cloned()
                .ok_or_else(|| RouteWardError::ProxyNotFound {
                    key: ERR_KEY_PROXY_NOT_FOUND,
                    proxy_id: proxy_id.to_string(),
                })?
        };

        let verdict = TestVerdict::default();
        let report = ProxyChecker::test_proxy_observed(&node, &self.constants, &verdict).await;
        // The test host is known to answer: only a proxy that answered is up, and every finished
        // test leaves a status.
        let outcome = if report.reachable || verdict.proxy_answered() {
            ProxyOutcome::Up
        } else {
            ProxyOutcome::Down
        };
        self.record_proxy_outcome(proxy_id, node_fingerprint(&node), outcome);
        self.proxy_health
            .write()
            .insert(proxy_id.to_string(), report.clone());

        {
            let mut prof = self.profile.write();
            if let Some(target) = prof.proxies.iter_mut().find(|p| p.id == proxy_id) {
                target.last_latency_ms = report.latency_ms;
                target.exit_ip = report.exit_ip.clone();
            }
        }

        let msg = if report.reachable {
            format!(
                "{}: {} ({} ms)",
                self.i18n.t_english("cli.engine.check.result_online"),
                node.name,
                report.latency_ms.unwrap_or(0)
            )
        } else {
            format!(
                "{}: {}",
                self.i18n.t_english("cli.engine.check.result_offline"),
                node.name
            )
        };
        self.telemetry.push_log(
            if report.reachable {
                LogLevel::Info
            } else {
                LogLevel::Warn
            },
            COMPONENT_PROXY,
            msg,
        );

        Ok(report)
    }

    /// Probes every configured proxy with bounded concurrency so the whole batch finishes in
    /// roughly the time of the slowest probes instead of the sum of all timeouts. Reports keep the
    /// profile order; proxies that vanish or fail to report are skipped.
    pub async fn test_all_proxies(&self) -> Vec<ProxyHealthReport> {
        let ids: Vec<String> = {
            let prof = self.profile.read();
            prof.proxies.iter().map(|p| p.id.clone()).collect()
        };

        let permits = Arc::new(tokio::sync::Semaphore::new(
            TEST_ALL_PROXIES_MAX_CONCURRENCY,
        ));
        let mut tasks = tokio::task::JoinSet::new();
        for (index, id) in ids.into_iter().enumerate() {
            let controller = self.clone();
            let permits = Arc::clone(&permits);
            tasks.spawn(async move {
                let _permit = permits.acquire_owned().await.ok()?;
                let report = controller.test_proxy(&id).await.ok()?;
                Some((index, report))
            });
        }

        let mut indexed = Vec::new();
        while let Some(joined) = tasks.join_next().await {
            if let Ok(Some(entry)) = joined {
                indexed.push(entry);
            }
        }
        indexed.sort_by_key(|(index, _)| *index);
        indexed.into_iter().map(|(_, report)| report).collect()
    }

    pub fn upsert_proxy(&self, mut node: ProxyNode) {
        {
            let mut prof = self.profile.write();
            if let Some(existing) = prof.proxies.iter_mut().find(|p| p.id == node.id) {
                carry_over_stored_password(existing, &mut node);
                *existing = node;
            } else {
                if let Some(ref mut incoming_creds) = node.auth {
                    incoming_creds.has_password = incoming_creds.has_stored_password();
                }
                prof.proxies.push(node);
            }
        }
        self.sync_upstream_proxy_exclusions();
    }

    pub fn import_proxy_uris(&self, text: &str) -> Vec<ProxyNode> {
        let nodes = ProxyUriCodec::parse_batch(text);
        for node in &nodes {
            self.upsert_proxy(node.clone());
        }
        nodes
    }

    pub fn remove_proxy(&self, proxy_id: &str) {
        {
            let mut prof = self.profile.write();
            prof.proxies.retain(|p| p.id != proxy_id);
        }
        self.bootstrapped_proxy_endpoints.remove(proxy_id);
        self.sync_upstream_proxy_exclusions();
    }

    /// Moves `proxy_id` to the front of the proxy list (making it primary) and enables it.
    /// Also promotes `proxy_id` to the front of any failover chain that references it.
    pub fn set_primary_proxy(&self, proxy_id: &str) -> bool {
        let mut prof = self.profile.write();
        let Some(pos) = prof.proxies.iter().position(|p| p.id == proxy_id) else {
            return false;
        };
        let mut node = prof.proxies.remove(pos);
        node.enabled = true;
        prof.proxies.insert(0, node);
        for chain in &mut prof.chains {
            if let Some(cpos) = chain.proxy_ids.iter().position(|id| id == proxy_id) {
                let id = chain.proxy_ids.remove(cpos);
                chain.proxy_ids.insert(0, id);
            }
        }
        drop(prof);
        self.sync_upstream_proxy_exclusions();
        true
    }

    pub(in crate::interceptor) fn sync_upstream_proxy_exclusions(&self) {
        // Every change of the proxy list comes through here.
        self.prune_proxy_evidence();
        let (mut upstream_endpoints, active_ids): (Vec<(IpAddr, u16)>, Vec<String>) = {
            let prof = self.profile.read();
            let endpoints = prof
                .proxies
                .iter()
                .filter_map(|p| p.host.parse::<IpAddr>().ok().map(|ip| (ip, p.port)))
                .collect();
            let ids = prof.proxies.iter().map(|p| p.id.clone()).collect();
            (endpoints, ids)
        };
        self.bootstrapped_proxy_endpoints
            .retain(|id, _| active_ids.contains(id));
        for entry in self.bootstrapped_proxy_endpoints.iter() {
            for pair in entry.value() {
                if !upstream_endpoints.contains(pair) {
                    upstream_endpoints.push(*pair);
                }
            }
        }
        // Same lock as `register_self_proxy_connect_hint`: neither update may be lost.
        let _guard = self.relay_caches.upstream_endpoints.lock();
        self.nat_table.set_upstream_endpoints(upstream_endpoints);
    }
}
