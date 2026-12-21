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

//! Which rules may decide for traffic whose program cannot be identified.

use super::*;
use crate::config::{DnsConfig, PortRange, ProfileConfig, SystemConstants};
use chrono::Duration;

const LAN_IP: &str = "192.168.1.10";
const LAN_CIDR: &str = "192.168.0.0/16";
const PUBLIC_IP: &str = "93.184.216.34";
const SMB_PORT: u16 = 445;

fn rule(id: &str, priority: i32, action: RuleAction) -> RoutingRule {
    RoutingRule {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        priority,
        process_patterns: vec![],
        domain_patterns: vec![],
        ip_cidrs: vec![],
        port_ranges: vec![],
        protocol: TransportProtocol::Any,
        action,
        expires_at: None,
    }
}

fn with_processes(mut rule: RoutingRule, patterns: &[&str]) -> RoutingRule {
    rule.process_patterns = patterns.iter().map(ToString::to_string).collect();
    rule
}

fn with_cidrs(mut rule: RoutingRule, cidrs: &[&str]) -> RoutingRule {
    rule.ip_cidrs = cidrs.iter().map(ToString::to_string).collect();
    rule
}

fn with_domains(mut rule: RoutingRule, patterns: &[&str]) -> RoutingRule {
    rule.domain_patterns = patterns.iter().map(ToString::to_string).collect();
    rule
}

fn with_port(mut rule: RoutingRule, port: u16) -> RoutingRule {
    rule.port_ranges = vec![PortRange {
        start: port,
        end: port,
    }];
    rule
}

fn request(host: &str, ip: &str) -> ConnectionRequest {
    ConnectionRequest {
        process_name: "pid:4".to_string(),
        process_path: Some("pid:4".to_string()),
        target_host: host.to_string(),
        target_ip: Some(ip.to_string()),
        target_port: SMB_PORT,
        protocol: TransportProtocol::Tcp,
    }
}

fn accepted(rules: &[RoutingRule], req: &ConnectionRequest, trust: DomainTrust) -> Option<String> {
    RuleEngine::evaluate_unattributed_at(req, rules, None, trust, Utc::now())
        .map(|verdict| verdict.matched_rule_id)
}

fn accepted_for_ip(rules: &[RoutingRule], ip: &str) -> Option<String> {
    accepted(rules, &request(ip, ip), DomainTrust::Verified)
}

#[test]
fn direct_rules_that_do_not_name_the_destination_are_not_accepted() {
    let direct = || rule("direct", 1, RuleAction::Direct);
    let mut protocol_only = direct();
    protocol_only.protocol = TransportProtocol::Tcp;
    let cases = [
        ("port only", with_port(direct(), SMB_PORT)),
        ("protocol only", protocol_only),
        ("empty", direct()),
        ("whole IPv4", with_cidrs(direct(), &["0.0.0.0/0"])),
        ("negative CIDR only", with_cidrs(direct(), &["!10.0.0.0/8"])),
        ("star domain", with_domains(direct(), &["*"])),
        ("wildcards only", with_domains(direct(), &["*.*", "?*"])),
        ("catch-all regex", with_domains(direct(), &["regex:^.*$"])),
    ];
    for (label, candidate) in cases {
        let req = request("host.example.com", PUBLIC_IP);
        assert_eq!(
            accepted(&[candidate], &req, DomainTrust::Verified),
            None,
            "{label}"
        );
    }
}

#[test]
fn catch_all_patterns_are_told_apart_by_what_they_match() {
    for pattern in ["*", "*.*", "regex:.*", "regex:(.*)", r"regex:.*\..*"] {
        assert!(RuleEngine::is_catch_all(pattern), "{pattern}");
    }
    for pattern in ["*.test", "files.corp.test", r"regex:.*\.invalid"] {
        assert!(!RuleEngine::is_catch_all(pattern), "{pattern}");
    }
}

#[test]
fn restrictive_rules_without_process_criteria_are_accepted() {
    let proxy = RuleAction::Proxy {
        target_id: "p1".to_string(),
    };
    let chain = RuleAction::Chain {
        target_id: "c1".to_string(),
    };
    for action in [proxy, chain, RuleAction::Block] {
        let candidate = with_port(rule("strict", 1, action.clone()), SMB_PORT);
        assert_eq!(
            accepted_for_ip(&[candidate], PUBLIC_IP).as_deref(),
            Some("strict"),
            "{action:?}"
        );
    }
}

#[test]
fn process_rules_only_count_when_they_block_and_never_hide_a_later_rule() {
    let lan = with_cidrs(rule("lan", 9, RuleAction::Direct), &[LAN_CIDR]);
    let negated = with_processes(rule("not-x", 1, RuleAction::Direct), &["!x.exe"]);
    assert_eq!(
        accepted_for_ip(&[negated, lan.clone()], LAN_IP).as_deref(),
        Some("lan")
    );
    let everyone = with_processes(rule("all-block", 1, RuleAction::Block), &["*"]);
    assert_eq!(
        accepted_for_ip(&[everyone, lan.clone()], LAN_IP).as_deref(),
        Some("all-block")
    );
    let other = with_processes(rule("other", 1, RuleAction::Block), &["x.exe"]);
    assert_eq!(
        accepted_for_ip(&[other, lan.clone()], LAN_IP).as_deref(),
        Some("lan")
    );
    assert_eq!(accepted_for_ip(&[lan], PUBLIC_IP), None);
}

#[test]
fn expired_and_disabled_rules_are_ignored() {
    let mut expired = rule("expired", 1, RuleAction::Block);
    expired.expires_at = Some(Utc::now() - Duration::minutes(1));
    let mut disabled = rule("disabled", 2, RuleAction::Block);
    disabled.enabled = false;
    assert_eq!(accepted_for_ip(&[expired, disabled], PUBLIC_IP), None);
}

#[test]
fn a_direct_domain_rule_needs_a_verified_domain() {
    let direct = with_domains(rule("intranet", 1, RuleAction::Direct), &["*.corp.test"]);
    let req = request("files.corp.test", PUBLIC_IP);
    let rules = [direct];
    assert_eq!(
        accepted(&rules, &req, DomainTrust::Verified).as_deref(),
        Some("intranet")
    );
    assert_eq!(accepted(&rules, &req, DomainTrust::Inspected), None);

    let block = [with_domains(
        rule("deny", 1, RuleAction::Block),
        &["*.corp.test"],
    )];
    assert_eq!(
        accepted(&block, &req, DomainTrust::Inspected).as_deref(),
        Some("deny")
    );
}

#[test]
fn a_fake_ip_is_no_address_evidence_but_its_domain_is_verified() {
    let constants = SystemConstants::load_embedded().expect("SystemConstants");
    let dns_config: DnsConfig = ProfileConfig::load_embedded_default()
        .expect("ProfileConfig")
        .dns_config;
    let dns = FakeIpEngine::new(&dns_config, &constants.dns);
    let fake = dns
        .allocate_or_get("files.corp.test")
        .expect("fake IP")
        .to_string();
    let req = request(&fake, &fake);
    let run = |rules: &[RoutingRule]| {
        RuleEngine::evaluate_unattributed_at(
            &req,
            rules,
            Some(&dns),
            DomainTrust::Inspected,
            Utc::now(),
        )
    };

    let by_range = with_cidrs(
        rule("range", 1, RuleAction::Direct),
        &[&dns_config.fake_ip_cidr],
    );
    assert!(run(&[by_range]).is_none());

    let by_name = with_domains(rule("name", 1, RuleAction::Direct), &["files.corp.test"]);
    let verdict = run(&[by_name]).expect("accepted by the mapped domain");
    assert_eq!(verdict.effective_domain.as_deref(), Some("files.corp.test"));
    assert!(verdict.resolved_from_fake_ip);
}
