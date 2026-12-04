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

use super::proxies::carry_over_stored_password;
use crate::config::{InterceptionMode, ProfileConfig, ProxyChain, RoutingRule};
use crate::error::RouteWardResult;
use crate::interceptor::{RouteWardController, COMPONENT_ENGINE, COMPONENT_RULE};
use crate::rules::RuleEngine;
use crate::telemetry::LogLevel;
use chrono::Utc;

/// Runs `f`, which may block for a whole process scan plus a firewall sync, without stalling an
/// async worker: on a multi-thread tokio runtime the worker hands its queue over through
/// `block_in_place`; elsewhere (no runtime, or a current-thread runtime where `block_in_place`
/// would panic) `f` simply runs inline, as it always did.
fn run_blocking_section<R>(f: impl FnOnce() -> R) -> R {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

impl RouteWardController {
    pub fn set_enable_logging(&self, enable: bool) {
        {
            let mut prof = self.profile.write();
            prof.enable_logging = enable;
        }
        self.telemetry.set_file_logging_enabled(enable);
    }

    /// Removes the rules whose `expiresAt` has passed at `now` from the active profile and returns
    /// their ids. Logs one INFO line, wakes the DNS server refresh and notifies
    /// [`Self::subscribe_rule_expiry`] subscribers. It never persists: the daemon does, on the
    /// notice. The check runs under a read lock, the write lock is taken only when a rule expired.
    pub fn sweep_expired_rules(&self, now: chrono::DateTime<Utc>) -> Vec<String> {
        let any_expired = self
            .profile
            .read()
            .rules
            .iter()
            .any(|r| RuleEngine::is_expired(r, now));
        if !any_expired {
            return Vec::new();
        }
        let removed = {
            let mut prof = self.profile.write();
            let ids = RuleEngine::expired_rule_ids(&prof.rules, now);
            if !ids.is_empty() {
                prof.rules.retain(|r| !ids.contains(&r.id));
            }
            ids
        };
        if removed.is_empty() {
            return removed;
        }
        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_RULE,
            format!(
                "Removed {} expired temporary rule(s): {}",
                removed.len(),
                removed.join(", ")
            ),
        );
        self.schedule_dns_server_refresh();
        let _ = self.rule_expiry_tx.send(removed.clone());
        removed
    }

    /// Saves the profile after rules expired, for the daemon only (the controller that owns a
    /// protection state path). Any other controller (`routeward run --profile X`, user CLI,
    /// tests) returns `None` and writes nothing.
    pub fn persist_after_rule_expiry(&self) -> Option<RouteWardResult<()>> {
        if !self.persists_protection_state() {
            return None;
        }
        let result = self.save_profile_default();
        if let Err(err) = &result {
            self.telemetry.push_log(
                LogLevel::Warn,
                COMPONENT_RULE,
                format!("Could not save the profile after removing expired rules: {err}"),
            );
        }
        Some(result)
    }

    /// Subscribes to the ids of the rules removed by the expiry sweeper.
    pub fn subscribe_rule_expiry(&self) -> tokio::sync::broadcast::Receiver<Vec<String>> {
        self.rule_expiry_tx.subscribe()
    }

    /// Replaces the active in-memory profile, synchronizes logging and upstream loop exclusions,
    /// and if the engine is running when `securityPolicy`, `dnsConfig`, or `proxies` changed,
    /// atomically reapplies active interception rules and re-runs proxy bootstrap.
    ///
    /// The profile is validated first (`dnsConfig.dnsServerProcesses`): an invalid one is refused
    /// and the active profile stays untouched, whichever entry point (IPC, CLI, desktop) sent it.
    pub fn replace_profile(&self, mut new_profile: ProfileConfig) -> RouteWardResult<()> {
        new_profile.dns_config.validate()?;
        self.telemetry
            .set_file_logging_enabled(new_profile.enable_logging);
        self.dns
            .update_bypass_domains(new_profile.dns_config.bypass_domains.clone());

        let (security_changed, dns_changed, proxies_changed) = {
            let mut prof = self.profile.write();
            for incoming_node in &mut new_profile.proxies {
                match prof.proxies.iter().find(|p| p.id == incoming_node.id) {
                    Some(existing_node) => carry_over_stored_password(existing_node, incoming_node),
                    None => {
                        if let Some(ref mut incoming_creds) = incoming_node.auth {
                            incoming_creds.has_password = incoming_creds.has_stored_password();
                        }
                    }
                }
            }
            let sec_diff = prof.security_policy != new_profile.security_policy;
            let dns_diff = prof.dns_config != new_profile.dns_config;
            let prx_diff = prof.proxies != new_profile.proxies;
            RuleEngine::sort_rules(&mut new_profile.rules);
            *prof = new_profile;
            (sec_diff, dns_diff, prx_diff)
        };

        if proxies_changed {
            self.udp_manager.capability_cache().clear();
            self.udp_manager.clear_all();
            self.bootstrapped_proxy_endpoints.clear();
        }
        self.sync_upstream_proxy_exclusions();
        self.configure_dns_server_tracker();
        if self.is_running() {
            run_blocking_section(|| self.refresh_dns_server_tracker());
        }

        if self.is_running() && (security_changed || dns_changed || proxies_changed) {
            run_blocking_section(|| {
                self.reapply_active_interception_rules(security_changed, dns_changed);
            });
            if let Ok(rt_handle) = tokio::runtime::Handle::try_current() {
                let ctrl_boot = self.clone();
                rt_handle.spawn(async move {
                    let before = ctrl_boot.nat_table.upstream_endpoints();
                    ctrl_boot.bootstrap_resolve_proxy_hosts().await;
                    let after = ctrl_boot.nat_table.upstream_endpoints();
                    if before != after && ctrl_boot.interceptor_backend.is_active() {
                        // The reload takes the tracker's sync lock and may run a firewall sync:
                        // keep it off the async worker.
                        let ctrl_reload = ctrl_boot.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = ctrl_reload.interceptor_backend.reload(ctrl_reload.clone());
                        })
                        .await;
                    }
                });
            }
        }
        // A loaded profile may carry rules that already expired: drop them now.
        self.sweep_expired_rules(Utc::now());
        Ok(())
    }

    pub(in crate::interceptor) fn reapply_active_interception_rules(
        &self,
        security_changed: bool,
        dns_changed: bool,
    ) {
        if self.interceptor_backend.is_active() {
            if let Err(err) = self.interceptor_backend.reload(self.clone()) {
                self.telemetry.push_log(
                    LogLevel::Warn,
                    COMPONENT_ENGINE,
                    format!("Failed to reload active interception backend rules: {err}"),
                );
            }
        }
        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_ENGINE,
            format!(
                "{} (securityPolicyChanged={security_changed}, dnsConfigChanged={dns_changed})",
                self.i18n.t_english("cli.engine.startup.reloaded_live")
            ),
        );
    }

    pub fn upsert_chain(&self, chain: ProxyChain) {
        let mut prof = self.profile.write();
        if let Some(existing) = prof.chains.iter_mut().find(|c| c.id == chain.id) {
            *existing = chain;
        } else {
            prof.chains.push(chain);
        }
    }

    pub fn remove_chain(&self, chain_id: &str) {
        let mut prof = self.profile.write();
        prof.chains.retain(|c| c.id != chain_id);
    }

    pub fn upsert_rule(&self, rule: RoutingRule) {
        {
            let mut prof = self.profile.write();
            if let Some(existing) = prof.rules.iter_mut().find(|r| r.id == rule.id) {
                *existing = rule;
            } else {
                prof.rules.push(rule);
            }
            RuleEngine::sort_rules(&mut prof.rules);
        }
        self.schedule_dns_server_refresh();
    }

    pub fn remove_rule(&self, rule_id: &str) {
        {
            let mut prof = self.profile.write();
            prof.rules.retain(|r| r.id != rule_id);
        }
        self.schedule_dns_server_refresh();
    }

    pub fn set_interception_mode(&self, mode: InterceptionMode) {
        let mut prof = self.profile.write();
        prof.interception_mode = mode;
    }

    pub fn set_theme_config(&self, theme: String, accent: String) {
        let mut prof = self.profile.write();
        prof.theme_config.theme = theme;
        prof.theme_config.accent = accent;
    }
}
