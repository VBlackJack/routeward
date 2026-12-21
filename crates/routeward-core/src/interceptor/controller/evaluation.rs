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
use crate::interceptor::nat::{
    PendingSynOutcome, PendingSynQueue, PendingUdpOutcome, PendingUdpQueue,
};
use crate::interceptor::policy::{
    predict_from_evaluation, unknown_process_decision, FAKE_IP_UNMAPPED_RULE_ID,
    FAKE_IP_UNMAPPED_RULE_NAME, UNKNOWN_PROCESS_RULE_ID,
};
use crate::interceptor::{
    RouteWardController, COMPONENT_DNS, COMPONENT_RULE, COMPONENT_TRANSPARENT, COMPONENT_WINDIVERT,
};
use crate::process::{ProcessAttribution, ProcessResolver};
use crate::rules::{ConnectionRequest, DomainTrust, RuleEngine, RuleEvaluationResult};
use crate::telemetry::{BlockedRecord, ConnectionStatus, LogContext, LogLevel, TrackedConnection};
use chrono::Utc;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use uuid::Uuid;

impl RouteWardController {
    /// Returns `true` if the active profile has at least one enabled rule with non-empty `domainPatterns`.
    pub fn has_enabled_domain_rules(&self) -> bool {
        let prof = self.profile.read();
        prof.rules
            .iter()
            .any(|r| r.enabled && !r.domain_patterns.is_empty())
    }

    /// Id of the first rule named `name`, for the paths that only carry the rule name.
    #[cfg(not(windows))]
    pub(in crate::interceptor) fn rule_id_by_name(&self, name: &str) -> Option<String> {
        self.profile
            .read()
            .rules
            .iter()
            .find(|r| r.name == name)
            .map(|r| r.id.clone())
    }

    pub fn evaluate_rule(&self, req: &ConnectionRequest) -> RuleEvaluationResult {
        if let Some(blocked) = self.unmapped_fake_ip_block(req) {
            return blocked;
        }
        let prof = self.profile.read();
        RuleEngine::evaluate(req, &prof.rules, &prof.default_action, Some(&self.dns))
    }

    /// The block verdict for a destination in the Fake-IP range that maps to no domain.
    fn unmapped_fake_ip_block(&self, req: &ConnectionRequest) -> Option<RuleEvaluationResult> {
        let prof = self.profile.read();
        let parsed_v4 = req
            .target_ip
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .or_else(|| req.target_host.parse::<Ipv4Addr>().ok());
        if prof.dns_config.enable_fake_ip {
            if let Some(v4) = parsed_v4 {
                if self.dns.is_in_fake_subnet(&v4) && self.dns.resolve_fake_ip(&v4).is_none() {
                    self.telemetry.push_log(
                        LogLevel::Warn,
                        COMPONENT_DNS,
                        format!(
                            "Blocked connection to unmapped or expired Fake-IP {}:{} for process=\"{}\"",
                            v4, req.target_port, req.process_name
                        ),
                    );
                    return Some(RuleEvaluationResult {
                        matched_rule_id: FAKE_IP_UNMAPPED_RULE_ID.to_string(),
                        matched_rule_name: FAKE_IP_UNMAPPED_RULE_NAME.to_string(),
                        action: RuleAction::Block,
                        effective_domain: None,
                        resolved_from_fake_ip: false,
                    });
                }
            }
        }
        None
    }

    /// Polls `PendingSynQueue` using the active `securityPolicy.killSwitchEnabled` setting and logs
    /// timed-out unattributed SYNs (`INFO` with drop counter when dropped, `WARN` with reinject counter when released).
    pub fn poll_pending_syns<T, M, F>(
        &self,
        queue: &PendingSynQueue<T, M>,
        timeout: Duration,
        fallback_fn: F,
    ) -> Vec<PendingSynOutcome<T, M>>
    where
        M: crate::interceptor::nat::PacketSourcePort,
        F: Fn(u16) -> Option<u32>,
    {
        let kill_switch_enabled = self.profile.read().security_policy.kill_switch_enabled;
        let outcomes = queue.poll_ready(&self.nat_table, timeout, kill_switch_enabled, fallback_fn);
        for outcome in &outcomes {
            match outcome {
                PendingSynOutcome::Resolved { .. } => {}
                PendingSynOutcome::TimedOutDropped {
                    meta,
                    elapsed_ms,
                    drop_count,
                } => {
                    let (src_ip, src_port, dst_ip, dst_port) = meta.flow_endpoints();
                    self.telemetry.push_log(
                        LogLevel::Info,
                        COMPONENT_WINDIVERT,
                        format!(
                            "Dropped unattributed Pending SYN #{} after {}ms for {}:{} -> {}:{} (killSwitchEnabled=true; awaiting client TCP SYN retransmission)",
                            drop_count, elapsed_ms, src_ip, src_port, dst_ip, dst_port
                        ),
                    );
                }
                PendingSynOutcome::TimedOutReinject {
                    meta,
                    elapsed_ms,
                    reinject_count,
                    ..
                } => {
                    let (src_ip, src_port, dst_ip, dst_port) = meta.flow_endpoints();
                    self.telemetry.push_log(
                        LogLevel::Warn,
                        COMPONENT_WINDIVERT,
                        format!(
                            "Released unattributed Pending SYN #{} after {}ms for {}:{} -> {}:{} (killSwitchEnabled=false; reinjecting unmodified fail-open)",
                            reinject_count, elapsed_ms, src_ip, src_port, dst_ip, dst_port
                        ),
                    );
                }
            }
        }
        outcomes
    }

    /// Logs a timed-out or capacity-evicted `PendingUdpOutcome` (`INFO` when dropped with `killSwitchEnabled=true`,
    /// `WARN` when reinjected with `killSwitchEnabled=false`).
    pub fn log_pending_udp_outcome<T, M>(&self, outcome: &PendingUdpOutcome<T, M>)
    where
        M: crate::interceptor::nat::PacketSourcePort,
    {
        match outcome {
            PendingUdpOutcome::Resolved { .. } => {}
            PendingUdpOutcome::TimedOutDropped {
                meta,
                elapsed_ms,
                drop_count,
            } => {
                let (src_ip, src_port, dst_ip, dst_port) = meta.flow_endpoints();
                self.telemetry.push_log(
                    LogLevel::Info,
                    COMPONENT_WINDIVERT,
                    format!(
                        "Dropped unattributed Pending UDP datagram #{} after {}ms for {}:{} -> {}:{} (killSwitchEnabled=true)",
                        drop_count, elapsed_ms, src_ip, src_port, dst_ip, dst_port
                    ),
                );
            }
            PendingUdpOutcome::TimedOutReinject {
                meta,
                elapsed_ms,
                reinject_count,
                ..
            } => {
                let (src_ip, src_port, dst_ip, dst_port) = meta.flow_endpoints();
                self.telemetry.push_log(
                    LogLevel::Warn,
                    COMPONENT_WINDIVERT,
                    format!(
                        "Released unattributed Pending UDP datagram #{} after {}ms for {}:{} -> {}:{} (killSwitchEnabled=false; reinjecting unmodified fail-open)",
                        reinject_count, elapsed_ms, src_ip, src_port, dst_ip, dst_port
                    ),
                );
            }
        }
    }

    /// Polls `PendingUdpQueue` using the active `securityPolicy.killSwitchEnabled` setting and logs
    /// timed-out unattributed UDP datagrams (`INFO` when dropped, `WARN` when released).
    pub fn poll_pending_udps<T, M, F>(
        &self,
        queue: &PendingUdpQueue<T, M>,
        timeout: Duration,
        fallback_fn: F,
    ) -> Vec<PendingUdpOutcome<T, M>>
    where
        M: crate::interceptor::nat::PacketSourcePort,
        F: Fn(u16) -> Option<u32>,
    {
        let kill_switch_enabled = self.profile.read().security_policy.kill_switch_enabled;
        let outcomes = queue.poll_ready(&self.nat_table, timeout, kill_switch_enabled, fallback_fn);
        for outcome in &outcomes {
            self.log_pending_udp_outcome(outcome);
        }
        outcomes
    }

    /// Resolves the effective `RuleAction` for an unattributed socket (`ProcessAttribution::Unknown`
    /// or unreadable process image), enforcing `RuleAction::Block` and logging `WARN` when
    /// `securityPolicy.killSwitchEnabled` is `true` and `unknownProcessAction` is `Direct`.
    pub fn resolve_unknown_process_action(
        &self,
        component: &str,
        client_port: u16,
        target_host: &str,
        target_port: u16,
        reason: &str,
    ) -> (RuleAction, String) {
        let (kill_switch_enabled, configured_action) = {
            let prof = self.profile.read();
            (
                prof.security_policy.kill_switch_enabled,
                prof.security_policy.unknown_process_action.clone(),
            )
        };

        let decision = unknown_process_decision(&self.profile.read().security_policy);
        if kill_switch_enabled && configured_action == RuleAction::Direct {
            self.telemetry.push_log(
                LogLevel::Warn,
                component,
                format!(
                    "Unattributed socket on client port {} -> {}:{} (reason={}); overriding unknownProcessAction=Direct to Block because killSwitchEnabled=true",
                    client_port, target_host, target_port, reason
                ),
            );
            (decision.action, decision.rule_name.to_string())
        } else {
            self.telemetry.push_log(
                LogLevel::Warn,
                component,
                format!(
                    "Unattributed socket on client port {} -> {}:{} (reason={}); applying unknownProcessAction={:?} (killSwitchEnabled={})",
                    client_port, target_host, target_port, reason, configured_action, kill_switch_enabled
                ),
            );
            (decision.action, decision.rule_name.to_string())
        }
    }

    /// The rule that may decide for a request whose program is unknown
    /// (see [`RuleEngine::evaluate_unattributed_at`]), if any.
    pub(in crate::interceptor) fn accepted_unattributed_verdict(
        &self,
        req: &ConnectionRequest,
        domain_trust: DomainTrust,
    ) -> Option<RuleEvaluationResult> {
        let prof = self.profile.read();
        RuleEngine::evaluate_unattributed_at(
            req,
            &prof.rules,
            Some(&self.dns),
            domain_trust,
            Utc::now(),
        )
    }

    /// Decides a request whose program is unknown: the unmapped Fake-IP guard, then an accepted
    /// rule, then the unknown-process policy. The destination of `req` must be verified (an
    /// address, or a hostname the client gave explicitly).
    pub(in crate::interceptor) fn evaluate_unattributed(
        &self,
        component: &str,
        client_port: u16,
        req: &ConnectionRequest,
        reason: &str,
    ) -> RuleEvaluationResult {
        if let Some(verdict) = self
            .unmapped_fake_ip_block(req)
            .or_else(|| self.accepted_unattributed_verdict(req, DomainTrust::Verified))
        {
            return verdict;
        }
        let (action, matched_rule_name) = self.resolve_unknown_process_action(
            component,
            client_port,
            &req.target_host,
            req.target_port,
            reason,
        );
        let (effective_domain, resolved_from_fake_ip) =
            RuleEngine::destination_domain(req, Some(&self.dns));
        RuleEvaluationResult {
            matched_rule_id: UNKNOWN_PROCESS_RULE_ID.to_string(),
            matched_rule_name,
            action,
            effective_domain,
            resolved_from_fake_ip,
        }
    }

    /// Evaluates process attribution for a transparent connection. A socket that is
    /// `ProcessAttribution::Unknown`, or whose executable image could not be resolved, goes
    /// through `evaluate_unattributed`.
    pub fn attribute_or_apply_unknown_policy(
        &self,
        attribution: ProcessAttribution,
        client_port: u16,
        target_host: &str,
        target_port: u16,
        orig_dst_ip: Option<&IpAddr>,
    ) -> (
        u32,
        String,
        String,
        RuleAction,
        String,
        Option<String>,
        &'static str,
    ) {
        self.attribute_or_apply_unknown_policy_with_proto(
            attribution,
            client_port,
            target_host,
            target_port,
            orig_dst_ip,
            TransportProtocol::Tcp,
        )
    }

    /// Evaluates process attribution for a transparent TCP or UDP connection. A socket that is
    /// `ProcessAttribution::Unknown`, or whose executable image could not be resolved, goes
    /// through `evaluate_unattributed`.
    pub fn attribute_or_apply_unknown_policy_with_proto(
        &self,
        attribution: ProcessAttribution,
        client_port: u16,
        target_host: &str,
        target_port: u16,
        orig_dst_ip: Option<&IpAddr>,
        protocol: TransportProtocol,
    ) -> (
        u32,
        String,
        String,
        RuleAction,
        String,
        Option<String>,
        &'static str,
    ) {
        let (pid, name, path, reason) = match attribution {
            ProcessAttribution::Single(identity) if !identity.is_unattributed() => {
                let eval = self.evaluate_rule(&ConnectionRequest {
                    process_name: identity.name.clone(),
                    process_path: Some(identity.executable_path.clone()),
                    target_host: target_host.to_string(),
                    target_ip: Some(target_host.to_string()),
                    target_port,
                    protocol,
                });
                return (
                    identity.pid,
                    identity.name,
                    identity.executable_path,
                    eval.action,
                    eval.matched_rule_name,
                    eval.effective_domain,
                    "procfs_single",
                );
            }
            ProcessAttribution::Shared {
                primary,
                candidate_pids,
            } if !primary.is_unattributed() => {
                self.telemetry.push_log(
                    LogLevel::Warn,
                    COMPONENT_TRANSPARENT,
                    format!(
                        "Shared socket across forked PIDs {:?} on client port {}; attributing to primary PID={} process=\"{}\" exe=\"{}\"",
                        candidate_pids,
                        client_port,
                        primary.pid,
                        primary.name,
                        primary.executable_path
                    ),
                );
                let eval = self.evaluate_rule(&ConnectionRequest {
                    process_name: primary.name.clone(),
                    process_path: Some(primary.executable_path.clone()),
                    target_host: target_host.to_string(),
                    target_ip: Some(target_host.to_string()),
                    target_port,
                    protocol,
                });
                return (
                    primary.pid,
                    primary.name,
                    primary.executable_path,
                    eval.action,
                    eval.matched_rule_name,
                    eval.effective_domain,
                    "procfs_shared_fork",
                );
            }
            ProcessAttribution::Single(identity) => {
                let reason = format!(
                    "process image unavailable for PID={} ({})",
                    identity.pid, identity.executable_path
                );
                (
                    identity.pid,
                    identity.name,
                    identity.executable_path,
                    reason,
                )
            }
            ProcessAttribution::Shared { primary, .. } => {
                let reason = format!(
                    "process image unavailable for shared primary PID={} ({})",
                    primary.pid, primary.executable_path
                );
                (primary.pid, primary.name, primary.executable_path, reason)
            }
            ProcessAttribution::Unknown { reason } => {
                (0, "unknown".to_string(), "unknown".to_string(), reason)
            }
        };

        let request = ConnectionRequest {
            process_name: name,
            process_path: Some(path),
            target_host: target_host.to_string(),
            target_ip: orig_dst_ip.map(ToString::to_string),
            target_port,
            protocol,
        };
        let eval =
            self.evaluate_unattributed(COMPONENT_TRANSPARENT, client_port, &request, &reason);
        (
            pid,
            "unknown".to_string(),
            "unknown".to_string(),
            eval.action,
            eval.matched_rule_name,
            eval.effective_domain,
            "procfs_unknown",
        )
    }

    /// Predicts the outcome of `req` with the same policy functions the relays use (rules, QUIC,
    /// DoT / DoQ, unknown process, kill switch against the cached proxy health).
    fn predict_request(
        &self,
        req: &ConnectionRequest,
    ) -> crate::interceptor::policy::PredictedOutcome {
        let eval = self.evaluate_rule(req);
        let accepted = self.accepted_unattributed_verdict(req, DomainTrust::Verified);
        let health = self.proxy_health_snapshot();
        let prof = self.profile.read();
        predict_from_evaluation(&prof, req, eval, accepted, &health, self.policy_ports())
    }

    pub fn simulate_connection(&self, req: ConnectionRequest) -> TrackedConnection {
        let outcome = self.predict_request(&req);
        let eval = outcome.evaluation.clone();
        let route_label = self.format_action_label(&eval.action);
        let is_proxied = matches!(
            eval.action,
            RuleAction::Proxy { .. } | RuleAction::Chain { .. }
        );
        let block_reason = outcome.block_reason();
        let blocked = block_reason.is_some();

        let resolved_domain = eval.effective_domain.clone().or_else(|| {
            if req.target_host.parse::<IpAddr>().is_err() {
                let _ = self.dns.allocate_or_get(&req.target_host);
                Some(req.target_host.clone())
            } else {
                None
            }
        });

        let process_name = ProcessResolver::extract_basename(&req.process_name);
        let process_path = req
            .process_path
            .clone()
            .unwrap_or_else(|| req.process_name.clone());
        let tracked = if let Some(reason) = block_reason {
            TrackedConnection::blocked(
                BlockedRecord::new(reason, req.protocol, eval.matched_rule_name.clone())
                    .process(process_name, process_path, 0)
                    .target(req.target_host.clone(), req.target_port)
                    .with_domain(resolved_domain)
                    .with_ip(req.target_ip.clone())
                    .with_rule_id(eval.matched_rule_id.clone())
                    .simulated(),
            )
        } else {
            TrackedConnection {
                id: Uuid::new_v4().to_string(),
                pid: 0,
                process_name,
                process_path,
                target_host: req.target_host.clone(),
                resolved_domain,
                target_port: req.target_port,
                protocol: req.protocol,
                matched_rule: eval.matched_rule_name.clone(),
                route_label: route_label.clone(),
                latency_ms: 0,
                rx_bytes: 0,
                tx_bytes: 0,
                status: ConnectionStatus::Active,
                started_at: Utc::now(),
                error_detail: None,
                block_reason: None,
                matched_rule_id: Some(eval.matched_rule_id.clone()),
                proxy_id: None,
                target_ip: req.target_ip.clone(),
                simulated: true,
            }
        };

        let log_level = if blocked {
            LogLevel::Warn
        } else {
            LogLevel::Info
        };
        self.telemetry.push_log_ctx(
            log_level,
            COMPONENT_RULE,
            format!(
                "[{}] {}:{} -> {} ({})",
                tracked.process_name,
                tracked.target_host,
                tracked.target_port,
                tracked.route_label,
                tracked.matched_rule
            ),
            Some(LogContext::for_connection(&tracked)),
        );

        self.telemetry
            .record_connection(tracked.clone(), is_proxied);
        tracked
    }
}
