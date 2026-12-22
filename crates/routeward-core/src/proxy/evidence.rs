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

//! What real traffic says about each upstream proxy.
//!
//! The connector reports, hop by hop and by stage, whether a proxy answered. Error variants do
//! not separate a dead proxy from a dead target, so the classification happens where the stage is
//! known. Nothing here opens a connection: there is no periodic probe.

use crate::config::{ProxyNode, ProxyProtocol};
use crate::error::RouteWardError;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};

/// Ambiguous results in a row, with no "up" between them, after which a proxy is reported down.
/// For the protocols where the target may be the cause, only distinct targets count.
pub const AMBIGUOUS_RESULTS_BEFORE_DOWN: u32 = 3;

/// Granularity of the reported check time, so that the status does not change at every
/// connection.
const CHECK_TIME_GRANULARITY_MS: u64 = 60_000;

/// What one stage of one connection says about a proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyOutcome {
    /// The proxy answered: tunnel opened, or a well-formed refusal for the target.
    Up,
    /// The proxy cannot be reached, its TLS fails, or it rejects the credentials.
    Down,
    /// The negotiation timed out, was cut, or got an unreadable answer before the proxy showed
    /// it was working. `target` identifies the destination when it may be the cause.
    Ambiguous { target: Option<u64> },
}

/// Receives the evidence gathered by the connector.
pub trait ProxyObserver: Send + Sync {
    fn observe(&self, proxy_id: &str, outcome: ProxyOutcome);
}

/// Observer of the callers that do not collect evidence.
pub struct NoopObserver;

impl ProxyObserver for NoopObserver {
    fn observe(&self, _proxy_id: &str, _outcome: ProxyOutcome) {}
}

/// Stage reached by one negotiation with a proxy.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct NegotiationTrace {
    /// The proxy completed its own greeting and authentication (SOCKS5): what fails after
    /// that is about the destination.
    pub(crate) answered: bool,
    /// Something was about to be written to the proxy: a later failure involves the proxy.
    pub(crate) request_sent: bool,
    /// The proxy sent a well-formed refusal of the request.
    pub(crate) refusal_received: bool,
    /// The refusal is about who is asking, for protocols whose error does not say so (SOCKS4).
    pub(crate) identity_rejected: bool,
}

/// What a negotiation was asking of the proxy.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Request<'a> {
    pub(crate) protocol: ProxyProtocol,
    pub(crate) target_host: &'a str,
    pub(crate) target_port: u16,
    pub(crate) destination: Destination,
}

/// Where the negotiation asks the proxy to connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Destination {
    /// A destination of the user's traffic, which may be slow or dead.
    Traffic,
    /// The next proxy of a chain.
    NextProxy,
    /// A host known to answer, as used by a proxy test.
    KnownHost,
}

/// Classifies the end of a negotiation; `None` when it says nothing about the proxy.
pub(crate) fn classify_negotiation(
    result: Result<(), &RouteWardError>,
    trace: NegotiationTrace,
    request: Request<'_>,
) -> Option<ProxyOutcome> {
    match result {
        Ok(()) => Some(ProxyOutcome::Up),
        // Before the refusals: rejected credentials are a well-formed answer too.
        Err(RouteWardError::AuthenticationRejected { .. }) => Some(ProxyOutcome::Down),
        Err(_) if trace.identity_rejected => Some(ProxyOutcome::Down),
        Err(_) if trace.refusal_received => Some(ProxyOutcome::Up),
        Err(_) if trace.answered => match request.destination {
            Destination::Traffic => Some(ProxyOutcome::Up),
            // Silence about another proxy of the chain blames neither of the two.
            Destination::NextProxy => None,
            Destination::KnownHost => Some(ProxyOutcome::Ambiguous { target: None }),
        },
        Err(_) if trace.request_sent => {
            // SOCKS5 silence before its answer does not depend on the destination.
            let target = (request.protocol != ProxyProtocol::Socks5).then(|| {
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                (request.target_host, request.target_port).hash(&mut hasher);
                hasher.finish()
            });
            Some(ProxyOutcome::Ambiguous { target })
        }
        Err(_) => None,
    }
}

/// Status of one proxy as last observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyStatus {
    pub proxy_id: String,
    pub reachable: bool,
    /// Unix time of the observation, rounded down to the minute.
    pub checked_at_epoch_ms: u64,
}

/// Identity of everything that decides what a proxy answers: endpoint, protocol, TLS settings
/// and credentials. Only a hash is kept.
pub(crate) fn node_fingerprint(node: &ProxyNode) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    node.host.trim().to_ascii_lowercase().hash(&mut hasher);
    node.port.hash(&mut hasher);
    std::mem::discriminant(&node.protocol).hash(&mut hasher);
    node.tls.hash(&mut hasher);
    node.tls_skip_verify.hash(&mut hasher);
    node.sni.as_deref().map(str::trim).hash(&mut hasher);
    if let Some(creds) = node.auth.as_ref() {
        creds.username.hash(&mut hasher);
        creds.password_str().hash(&mut hasher);
    }
    hasher.finish()
}

#[derive(Debug, Default)]
struct Evidence {
    fingerprint: u64,
    ambiguous_in_a_row: u32,
    /// Destinations already counted in `ambiguous_in_a_row`.
    ambiguous_targets: Vec<u64>,
    /// Reachability and rounded time of the last conclusive observation.
    status: Option<(bool, u64)>,
}

/// Latest evidence per proxy id, kept apart from the profile and from the test reports.
#[derive(Debug, Default)]
pub(crate) struct ProxyEvidenceStore {
    entries: Mutex<HashMap<String, Evidence>>,
}

impl ProxyEvidenceStore {
    pub(crate) fn record(
        &self,
        proxy_id: &str,
        fingerprint: u64,
        outcome: ProxyOutcome,
        now_ms: u64,
    ) {
        let checked_at = now_ms - now_ms % CHECK_TIME_GRANULARITY_MS;
        let mut entries = self.entries.lock();
        let entry = entries.entry(proxy_id.to_string()).or_default();
        if entry.fingerprint != fingerprint {
            *entry = Evidence {
                fingerprint,
                ..Evidence::default()
            };
        }
        match outcome {
            ProxyOutcome::Up => {
                entry.ambiguous_in_a_row = 0;
                entry.ambiguous_targets.clear();
                entry.status = Some((true, checked_at));
            }
            ProxyOutcome::Down => entry.status = Some((false, checked_at)),
            ProxyOutcome::Ambiguous { target } => {
                // Once down, every further failure refreshes the time of the status.
                let counting = entry.ambiguous_in_a_row < AMBIGUOUS_RESULTS_BEFORE_DOWN;
                if let Some(target) = target.filter(|_| counting) {
                    if entry.ambiguous_targets.contains(&target) {
                        return;
                    }
                    entry.ambiguous_targets.push(target);
                }
                entry.ambiguous_in_a_row = entry.ambiguous_in_a_row.saturating_add(1);
                if entry.ambiguous_in_a_row >= AMBIGUOUS_RESULTS_BEFORE_DOWN {
                    entry.status = Some((false, checked_at));
                }
            }
        }
    }

    /// Forgets the proxies that are gone or whose fingerprint changed.
    pub(crate) fn retain_current(&self, current: &HashMap<String, u64>) {
        self.entries
            .lock()
            .retain(|id, entry| current.get(id) == Some(&entry.fingerprint));
    }

    /// Conclusive statuses, ordered by proxy id.
    pub(crate) fn snapshot(&self) -> Vec<ProxyStatus> {
        let mut statuses: Vec<ProxyStatus> = self
            .entries
            .lock()
            .iter()
            .filter_map(|(id, entry)| {
                entry
                    .status
                    .map(|(reachable, checked_at_epoch_ms)| ProxyStatus {
                        proxy_id: id.clone(),
                        reachable,
                        checked_at_epoch_ms,
                    })
            })
            .collect();
        statuses.sort_by(|a, b| a.proxy_id.cmp(&b.proxy_id));
        statuses
    }
}

#[cfg(test)]
#[path = "evidence_tests.rs"]
mod tests;
