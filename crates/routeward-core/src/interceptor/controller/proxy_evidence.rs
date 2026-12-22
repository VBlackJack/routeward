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

//! Binds the proxy evidence gathered by the connector to the proxies of the active profile.

use crate::config::ProxyNode;
use crate::interceptor::RouteWardController;
use crate::proxy::evidence::{node_fingerprint, ProxyObserver, ProxyOutcome, ProxyStatus};
use crate::system::protection_state::now_epoch_ms;
use std::collections::HashMap;

/// Observer of one connection attempt. It remembers the proxies as they were configured when the
/// attempt started, so that a late answer never counts for an edited proxy.
pub(in crate::interceptor) struct EvidenceRecorder<'a> {
    controller: &'a RouteWardController,
    fingerprints: HashMap<String, u64>,
}

impl ProxyObserver for EvidenceRecorder<'_> {
    fn observe(&self, proxy_id: &str, outcome: ProxyOutcome) {
        if let Some(fingerprint) = self.fingerprints.get(proxy_id) {
            self.controller
                .record_proxy_outcome(proxy_id, *fingerprint, outcome);
        }
    }
}

impl RouteWardController {
    /// Observer for an attempt through `nodes`, taken from the profile before any resolution of
    /// their host names.
    pub(in crate::interceptor) fn evidence_recorder(
        &self,
        nodes: &[ProxyNode],
    ) -> EvidenceRecorder<'_> {
        EvidenceRecorder {
            controller: self,
            fingerprints: nodes
                .iter()
                .map(|node| (node.id.clone(), node_fingerprint(node)))
                .collect(),
        }
    }

    pub(in crate::interceptor) fn record_proxy_outcome(
        &self,
        proxy_id: &str,
        fingerprint: u64,
        outcome: ProxyOutcome,
    ) {
        // Lock order: profile, then evidence. Holding the profile keeps it from changing
        // between the comparison and the record.
        let profile = self.profile.read();
        let unchanged = profile
            .proxies
            .iter()
            .any(|node| node.id == proxy_id && node_fingerprint(node) == fingerprint);
        if unchanged {
            self.proxy_evidence
                .record(proxy_id, fingerprint, outcome, now_epoch_ms());
        }
    }

    /// Forgets the evidence about removed or edited proxies.
    pub(in crate::interceptor) fn prune_proxy_evidence(&self) {
        let profile = self.profile.read();
        let current = profile
            .proxies
            .iter()
            .map(|node| (node.id.clone(), node_fingerprint(node)))
            .collect();
        self.proxy_evidence.retain_current(&current);
    }

    /// Status of the configured proxies that have one. Must not be called with the profile
    /// lock held.
    pub fn proxy_status_snapshot(&self) -> Vec<ProxyStatus> {
        self.prune_proxy_evidence();
        self.proxy_evidence.snapshot()
    }
}

#[cfg(test)]
#[path = "proxy_evidence_tests.rs"]
mod tests;
