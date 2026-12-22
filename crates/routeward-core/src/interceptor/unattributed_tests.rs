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

//! Traffic whose program cannot be identified: what the relays really do with it.

use super::policy::UNKNOWN_PROCESS_RULE_ID;
use super::RouteWardController;
use crate::config::{
    ProfileConfig, ProxyNode, ProxyProtocol, RoutingRule, RuleAction, SystemConstants,
    TransportProtocol,
};
use crate::interceptor::nat::{NatSessionEntry, PidResolutionSource};
use crate::process::{ProcessAttribution, ProcessIdentity};
use crate::proxy::udp::Socks5UdpTarget;
use crate::rules::ConnectionRequest;
use crate::telemetry::{BlockReason, ConnectionStatus};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const KERNEL_PID: u32 = 4;
const KERNEL_PROCESS: &str = "pid:4";
const LAN_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
const PUBLIC_IP: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const SMB_PORT: u16 = 445;
const HTTP_PORT: u16 = 80;
const CLIENT_PORT: u16 = 50_200;
/// How long a test waits before concluding that nothing reaches a listener.
const SILENCE: Duration = Duration::from_millis(500);
/// Upper bound of a wait for something that must happen.
const PATIENCE: Duration = Duration::from_secs(5);
const INSPECTED_HOST: &str = "sni.routeward.test";
const PROXY_ID: &str = "local-proxy";

fn controller(configure: impl FnOnce(&mut ProfileConfig)) -> RouteWardController {
    let constants = SystemConstants::load_embedded().expect("SystemConstants");
    let mut profile = ProfileConfig::load_embedded_default().expect("ProfileConfig");
    profile.enable_logging = false;
    configure(&mut profile);
    RouteWardController::new(constants, profile, "en")
}

fn kernel() -> ProcessIdentity {
    ProcessIdentity {
        pid: KERNEL_PID,
        name: KERNEL_PROCESS.to_string(),
        executable_path: KERNEL_PROCESS.to_string(),
    }
}

fn kernel_request(ip: Ipv4Addr) -> ConnectionRequest {
    ConnectionRequest {
        process_name: KERNEL_PROCESS.to_string(),
        process_path: Some(KERNEL_PROCESS.to_string()),
        target_host: ip.to_string(),
        target_ip: Some(ip.to_string()),
        target_port: SMB_PORT,
        protocol: TransportProtocol::Tcp,
    }
}

#[tokio::test]
async fn unattributed_udp_is_never_sent_when_the_policy_blocks_it() {
    let cases = [
        (RuleAction::Block, BlockReason::UnknownProcessPolicy),
        (RuleAction::Direct, BlockReason::UnknownProcessKillSwitch),
    ];
    for (unknown, expected) in cases {
        let listener = UdpSocket::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("local_addr").port();
        let ctrl = controller(|profile| {
            profile.rules.clear();
            profile.default_action = RuleAction::Direct;
            profile.security_policy.kill_switch_enabled = true;
            profile.security_policy.unknown_process_action = unknown;
        });

        let result = ctrl
            .forward_udp_datagram(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), CLIENT_PORT),
                KERNEL_PROCESS,
                Some(KERNEL_PROCESS),
                KERNEL_PID,
                &Socks5UdpTarget::Ipv4(Ipv4Addr::LOCALHOST, port),
                b"leak",
            )
            .await;

        assert!(result.is_err(), "{expected:?}");
        let mut buf = [0u8; 16];
        assert!(
            tokio::time::timeout(SILENCE, listener.recv_from(&mut buf))
                .await
                .is_err(),
            "nothing may reach the destination"
        );
        let records = ctrl.telemetry.list_connections();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, ConnectionStatus::Blocked);
        assert_eq!(records[0].block_reason, Some(expected));
    }
}

#[test]
fn default_profile_keeps_the_lan_reachable_for_unattributed_traffic() {
    let ctrl = controller(|_| {});
    for (ip, expected) in [(LAN_IP, RuleAction::Direct), (PUBLIC_IP, RuleAction::Block)] {
        for protocol in [TransportProtocol::Tcp, TransportProtocol::Udp] {
            let target = IpAddr::V4(ip);
            let (pid, name, _, action, _, _, source) = ctrl
                .attribute_or_apply_unknown_policy_with_proto(
                    ProcessAttribution::Single(kernel()),
                    CLIENT_PORT,
                    &ip.to_string(),
                    SMB_PORT,
                    Some(&target),
                    protocol,
                );
            assert_eq!(action, expected, "{ip} {protocol:?}");
            assert_eq!(pid, KERNEL_PID);
            assert_eq!(name, "unknown");
            assert_eq!(source, "procfs_unknown");
        }
    }
}

#[test]
fn prediction_agrees_with_the_engine_for_unattributed_traffic() {
    let ctrl = controller(|_| {});
    for (ip, blocked) in [(LAN_IP, false), (PUBLIC_IP, true)] {
        let request = kernel_request(ip);
        let engine = ctrl.evaluate_unattributed("test", CLIENT_PORT, &request, "test");
        assert_eq!(engine.action == RuleAction::Block, blocked, "{ip}");
        assert_eq!(
            engine.matched_rule_id == UNKNOWN_PROCESS_RULE_ID,
            blocked,
            "{ip}"
        );

        let predicted = super::policy::predict_outcome(&ctrl.profile.read(), &request, &[]);
        assert_eq!(predicted.evaluation.action, engine.action, "{ip}");
        assert_eq!(predicted.evaluation.matched_rule_id, engine.matched_rule_id);

        let simulated = ctrl.simulate_connection(request);
        assert_eq!(simulated.status == ConnectionStatus::Blocked, blocked);
        assert_eq!(
            simulated.block_reason,
            blocked.then_some(BlockReason::UnknownProcessPolicy)
        );
    }
}

fn domain_rule(action: RuleAction) -> RoutingRule {
    RoutingRule {
        id: "inspected-domain".to_string(),
        name: "Inspected domain".to_string(),
        enabled: true,
        priority: 1,
        process_patterns: vec![],
        domain_patterns: vec![INSPECTED_HOST.to_string()],
        ip_cidrs: vec![],
        port_ranges: vec![],
        protocol: TransportProtocol::Any,
        action,
        expires_at: None,
    }
}

fn via_proxy() -> RuleAction {
    RuleAction::Proxy {
        target_id: PROXY_ID.to_string(),
    }
}

/// The policy of [`relay_inspected_session`] unless a test changes it: kill switch on, unknown
/// programs proxied, default Direct.
fn inspected_policy(_: &mut ProfileConfig) {}

/// Relays one HTTP request of an unattributed session whose SYN was decided as `decided`, and
/// returns what the proxy received (`None` when it was never contacted).
async fn relay_inspected_session(
    decided: RuleAction,
    rules: Vec<RoutingRule>,
    adjust: fn(&mut ProfileConfig),
) -> Option<String> {
    let proxy = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let proxy_port = proxy.local_addr().expect("proxy addr").port();
    let ctrl = controller(|profile| {
        profile.rules = rules;
        profile.default_action = RuleAction::Direct;
        profile.security_policy.kill_switch_enabled = true;
        profile.security_policy.unknown_process_action = via_proxy();
        profile.proxies = vec![ProxyNode {
            id: PROXY_ID.to_string(),
            name: "Local proxy".to_string(),
            protocol: ProxyProtocol::Http,
            host: "127.0.0.1".to_string(),
            port: proxy_port,
            auth: None,
            udp_enabled: false,
            tls: false,
            tls_skip_verify: false,
            sni: None,
            enabled: true,
            last_latency_ms: None,
            exit_ip: None,
        }];
        adjust(profile);
    });
    let observer = tokio::spawn(async move {
        let (mut stream, _) = tokio::time::timeout(PATIENCE, proxy.accept())
            .await
            .ok()?
            .ok()?;
        let mut buf = [0u8; 512];
        let n = stream.read(&mut buf).await.ok()?;
        Some(String::from_utf8_lossy(&buf[..n]).into_owned())
    });

    let relay = TcpListener::bind("127.0.0.1:0").await.expect("bind relay");
    let mut client = TcpStream::connect(relay.local_addr().expect("relay addr"))
        .await
        .expect("connect");
    let (server, peer) = relay.accept().await.expect("accept");
    ctrl.nat_table.insert_session(NatSessionEntry {
        client_ip: peer.ip(),
        client_port: peer.port(),
        orig_dst_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        orig_dst_port: HTTP_PORT,
        pid: KERNEL_PID,
        process_name: KERNEL_PROCESS.to_string(),
        process_path: KERNEL_PROCESS.to_string(),
        resolution_source: PidResolutionSource::SocketLayer,
        action: decided,
        matched_rule_name: "decided at SYN".to_string(),
        created_at: Instant::now(),
    });
    let request = format!("GET / HTTP/1.1\r\nHost: {INSPECTED_HOST}\r\n\r\n");
    client.write_all(request.as_bytes()).await.expect("write");

    let relayed = tokio::time::timeout(PATIENCE, ctrl.handle_transparent_tcp_client(server, peer));
    let (_, seen) = tokio::join!(relayed, observer);
    seen.expect("proxy observer")
}

#[tokio::test]
async fn inspected_domain_never_releases_an_unattributed_session_from_its_proxy() {
    let connect = format!("CONNECT {INSPECTED_HOST}:{HTTP_PORT}");
    for rules in [vec![], vec![domain_rule(RuleAction::Direct)]] {
        let seen = relay_inspected_session(via_proxy(), rules, inspected_policy).await;
        assert!(
            seen.as_deref().is_some_and(|s| s.starts_with(&connect)),
            "{seen:?}"
        );
    }
}

#[tokio::test]
async fn inspected_domain_proxy_rule_applies_to_an_unattributed_session() {
    let seen = relay_inspected_session(
        RuleAction::Direct,
        vec![domain_rule(via_proxy())],
        inspected_policy,
    )
    .await;
    assert!(
        seen.as_deref().is_some_and(|s| s.contains(INSPECTED_HOST)),
        "{seen:?}"
    );
}

#[tokio::test]
async fn inspected_domain_keeps_a_proxy_default_for_an_unattributed_session() {
    let mut unrelated = domain_rule(RuleAction::Block);
    unrelated.domain_patterns = vec!["unrelated.routeward.test".to_string()];
    let seen = relay_inspected_session(RuleAction::Direct, vec![unrelated], |profile| {
        profile.security_policy.kill_switch_enabled = false;
        profile.security_policy.unknown_process_action = RuleAction::Direct;
        profile.default_action = via_proxy();
    })
    .await;
    assert!(
        seen.as_deref().is_some_and(|s| s.contains(INSPECTED_HOST)),
        "{seen:?}"
    );
}

#[test]
fn prediction_applies_the_unknown_policy_over_a_proxy_default() {
    let ctrl = controller(|profile| profile.default_action = via_proxy());
    let request = kernel_request(PUBLIC_IP);
    let predicted = super::policy::predict_outcome(&ctrl.profile.read(), &request, &[]);
    assert_eq!(
        predicted.block_reason(),
        Some(BlockReason::UnknownProcessPolicy)
    );
    let simulated = ctrl.simulate_connection(request);
    assert_eq!(simulated.status, ConnectionStatus::Blocked);
}

#[test]
fn prediction_skips_a_process_rule_before_the_lan_rule() {
    let ctrl = controller(|profile| {
        let mut negated = domain_rule(via_proxy());
        negated.id = "not-firefox".to_string();
        negated.priority = 0;
        negated.domain_patterns = vec![];
        negated.process_patterns = vec!["!firefox.exe".to_string()];
        profile.rules.insert(0, negated);
    });
    let request = kernel_request(LAN_IP);
    let predicted = super::policy::predict_outcome(&ctrl.profile.read(), &request, &[]);
    assert_eq!(predicted.evaluation.action, RuleAction::Direct);
    assert_eq!(predicted.block_reason(), None);
    let engine = ctrl.evaluate_unattributed("test", CLIENT_PORT, &request, "test");
    assert_eq!(predicted.evaluation.matched_rule_id, engine.matched_rule_id);
}

#[test]
fn the_unmapped_fake_ip_guard_keeps_its_block_reason_without_a_rule_id() {
    assert_eq!(
        super::policy::block_reason_for_decision(None, super::policy::FAKE_IP_UNMAPPED_RULE_NAME),
        BlockReason::FakeIpEgressGuard
    );
}
