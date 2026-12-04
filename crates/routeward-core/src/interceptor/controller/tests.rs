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

use super::*;
use crate::config::{
    PortRange, ProfileConfig, ProxyNode, RoutingRule, RuleAction, SystemConstants,
    TransportProtocol,
};
use crate::error::RouteWardError;
use crate::interceptor::dns_server_exempt::DnsProto;
use crate::process::ProcessIdentity;
use crate::rules::ConnectionRequest;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::AtomicU16;

fn test_constants() -> SystemConstants {
    let mut constants = SystemConstants::load_embedded().expect("SystemConstants");
    constants.network.default_relay_tcp_port = 0;
    constants.network.default_transparent_tcp_port = 0;
    constants.network.default_dns_listen_port = 0;
    constants.network.default_local_name_inspect_port = 0;
    constants
}

fn test_profile() -> ProfileConfig {
    let mut profile = ProfileConfig::load_embedded_default().expect("ProfileConfig");
    profile.enable_logging = false;
    profile
}

fn rule(id: &str, priority: i32) -> RoutingRule {
    RoutingRule {
        id: id.to_string(),
        name: id.to_string(),
        enabled: true,
        priority,
        process_patterns: Vec::new(),
        domain_patterns: Vec::new(),
        ip_cidrs: Vec::new(),
        port_ranges: Vec::<PortRange>::new(),
        protocol: TransportProtocol::Any,
        action: RuleAction::Direct,
        expires_at: None,
    }
}

#[tokio::test]
async fn engine_start_fails_and_interceptor_is_refused_when_a_listener_port_is_taken() {
    let mut constants = test_constants();
    let blocker =
        std::net::TcpListener::bind(format!("{}:0", constants.network.transparent_bind_host))
            .expect("bind blocker");
    constants.network.default_transparent_tcp_port =
        blocker.local_addr().expect("blocker addr").port();
    let controller = RouteWardController::new(constants, test_profile(), "en");

    assert!(controller.start_engine().is_err());

    assert!(
        !controller.is_running(),
        "a failed listener bind must leave the engine stopped"
    );
    let logs = controller.telemetry.list_logs();
    assert!(
        logs.iter().any(|l| l.level == LogLevel::Error
            && l.component == COMPONENT_ENGINE
            && l.message
                .contains("Failed to bind the transparent TCP listener")),
        "expected a bind error log, got: {logs:?}"
    );
    let result = controller.start_transparent_interceptor();
    assert!(
        result.is_err(),
        "the interceptor must never start without bound listeners"
    );
    assert!(!controller.interceptor_backend.is_active());
    drop(blocker);
}

#[tokio::test]
async fn engine_start_succeeds_when_every_port_is_free() {
    let controller = RouteWardController::new(test_constants(), test_profile(), "en");
    controller.start_engine().expect("engine start");
    assert!(controller.is_running());
    controller.stop_engine();
    assert!(!controller.is_running());
}

/// Interleavings tried by the concurrent start/stop test.
const CONCURRENT_LIFECYCLE_ROUNDS: usize = 20;

/// Time given to the listener tasks to run until they are parked in accept/recv.
const LISTENER_SETTLE_DELAY: Duration = Duration::from_millis(30);

/// First port handed out to the tests that need fixed engine ports. It sits below every
/// default ephemeral range (Linux 32768-60999, Windows and macOS 49152-65535), so the
/// listeners and client sockets that other tests bind on port 0 can never be assigned one
/// of these ports behind our back.
const FIXED_PORT_RANGE_START: u16 = 20_000;

/// Exclusive end of the range described by `FIXED_PORT_RANGE_START`.
const FIXED_PORT_RANGE_END: u16 = 32_000;

/// Next candidate port. Shared by the whole test process, so two tests running in parallel
/// are never handed the same port, which a release-then-reuse reservation cannot guarantee.
static NEXT_FIXED_PORT: AtomicU16 = AtomicU16::new(FIXED_PORT_RANGE_START);

/// Reserves `count` distinct ports that are free for both TCP and UDP on `host`. Ports are
/// unique across every test of the process and come from a range the OS never uses for
/// ephemeral ports, so a port stays free from this call until the engine binds it.
fn reserve_free_ports(host: &str, count: usize) -> Vec<u16> {
    let mut ports = Vec::with_capacity(count);
    while ports.len() < count {
        let port = NEXT_FIXED_PORT.fetch_add(1, Ordering::SeqCst);
        assert!(
            port < FIXED_PORT_RANGE_END,
            "fixed test port range exhausted"
        );
        let tcp_free = std::net::TcpListener::bind(format!("{host}:{port}")).is_ok();
        let udp_free = std::net::UdpSocket::bind(format!("{host}:{port}")).is_ok();
        if tcp_free && udp_free {
            ports.push(port);
        }
    }
    ports
}

/// Lets every listener task run until it is parked in accept/recv.
async fn settle_listener_tasks() {
    tokio::time::sleep(LISTENER_SETTLE_DELAY).await;
}

/// Constants whose listener ports are fixed (not ephemeral) so a restart must rebind them.
fn fixed_port_constants() -> SystemConstants {
    let mut constants = test_constants();
    let host = constants.network.transparent_bind_host.clone();
    let ports = reserve_free_ports(&host, 4);
    constants.network.default_relay_tcp_port = ports[0];
    constants.network.default_transparent_tcp_port = ports[1];
    constants.network.default_dns_listen_port = ports[2];
    constants.network.default_local_name_inspect_port = ports[3];
    constants
}

/// Pause between two attempts while waiting for the OS to release a port.
const PORT_RELEASE_POLL_INTERVAL: Duration = Duration::from_millis(1);

/// Starts the engine, retrying while a fixed port is still transiently held.
///
/// Closing a socket does not release its port while a concurrent `fork` (any other test
/// spawning a helper process, such as the DNS cache flush) still holds a copy of the
/// descriptor until its `exec`. That window lasts well under a millisecond, whereas a leaked
/// listener stays bound for good, so the waits in these tests are bounded by
/// `ENGINE_SHUTDOWN_JOIN_TIMEOUT` and a real leak still fails the test.
async fn start_engine_when_ports_release(controller: &RouteWardController) {
    let deadline = tokio::time::Instant::now() + ENGINE_SHUTDOWN_JOIN_TIMEOUT;
    loop {
        match controller.start_engine() {
            Ok(()) => return,
            Err(err) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "engine start kept failing: {err}"
                );
                tokio::time::sleep(PORT_RELEASE_POLL_INTERVAL).await;
            }
        }
    }
}

/// Asserts the relay port can be bound again once the engine is stopped (see
/// `start_engine_when_ports_release` for why the wait is bounded rather than absent).
async fn assert_relay_port_bindable(constants: &SystemConstants) {
    let addr = format!(
        "{}:{}",
        constants.network.local_bind_host, constants.network.default_relay_tcp_port
    );
    let deadline = tokio::time::Instant::now() + ENGINE_SHUTDOWN_JOIN_TIMEOUT;
    loop {
        match std::net::TcpListener::bind(&addr) {
            Ok(_) => return,
            Err(err) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "relay port {addr} must be free after stop: {err}"
                );
                tokio::time::sleep(PORT_RELEASE_POLL_INTERVAL).await;
            }
        }
    }
}

/// Polls until every fixed engine port can be bound again, yielding to the runtime between
/// attempts; panics with the ports still in use once `ENGINE_SHUTDOWN_JOIN_TIMEOUT` elapses.
async fn wait_until_engine_ports_bindable(constants: &SystemConstants) {
    let any_host = constants.network.transparent_bind_host.clone();
    let net = &constants.network;
    let tcp_ports = [
        net.default_relay_tcp_port,
        net.default_transparent_tcp_port,
        net.default_dns_listen_port,
    ];
    let udp_ports = [
        net.default_dns_listen_port,
        net.default_local_name_inspect_port,
    ];
    let deadline = tokio::time::Instant::now() + ENGINE_SHUTDOWN_JOIN_TIMEOUT;
    loop {
        let busy: Vec<String> = tcp_ports
            .iter()
            .filter(|port| std::net::TcpListener::bind(format!("{any_host}:{port}")).is_err())
            .map(|port| format!("tcp/{port}"))
            .chain(
                udp_ports
                    .iter()
                    .filter(|port| std::net::UdpSocket::bind(format!("{any_host}:{port}")).is_err())
                    .map(|port| format!("udp/{port}")),
            )
            .collect();
        if busy.is_empty() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "engine ports still in use after stop: {busy:?}"
        );
        tokio::time::sleep(LISTENER_SETTLE_DELAY).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_restart_rebinds_listeners_after_stop() {
    let constants = fixed_port_constants();
    let controller = RouteWardController::new(constants.clone(), test_profile(), "en");

    start_engine_when_ports_release(&controller).await;
    settle_listener_tasks().await;
    controller.stop_engine();
    assert_relay_port_bindable(&constants).await;

    start_engine_when_ports_release(&controller).await;
    assert!(controller.is_running());
    controller.stop_engine();
    assert_relay_port_bindable(&constants).await;
}

/// A SOCKS version the relay does not speak: the relay drops the connection on reading it.
const INVALID_SOCKS_VERSION: u8 = 0x04;

/// Restarting right after the relay itself closed an accepted connection must not hit an
/// address-in-use error: the closing side enters TIME_WAIT, which `SO_REUSEADDR` on Unix and
/// the exclusive bind on Windows must not turn into a bind failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn engine_restarts_on_the_same_fixed_ports_after_the_relay_closed_a_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let constants = fixed_port_constants();
    let relay_addr = format!(
        "{}:{}",
        constants.network.local_bind_host, constants.network.default_relay_tcp_port
    );
    let controller = RouteWardController::new(constants.clone(), test_profile(), "en");
    start_engine_when_ports_release(&controller).await;

    let mut client = tokio::net::TcpStream::connect(&relay_addr)
        .await
        .expect("connect to relay");
    client
        .write_all(&[INVALID_SOCKS_VERSION, 0x01])
        .await
        .expect("send the invalid greeting");
    // EOF proves the relay side closed first (its socket is the one left in TIME_WAIT).
    let mut rest = Vec::new();
    tokio::time::timeout(ENGINE_SHUTDOWN_JOIN_TIMEOUT, client.read_to_end(&mut rest))
        .await
        .expect("relay must close the connection")
        .expect("read until the relay closes");
    assert!(rest.is_empty());
    drop(client);

    controller.stop_engine();
    assert!(!controller.is_running());
    start_engine_when_ports_release(&controller).await;
    assert!(controller.is_running());
    controller.stop_engine();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_start_and_stop_never_leave_listeners_bound() {
    let constants = fixed_port_constants();
    let controller = RouteWardController::new(constants.clone(), test_profile(), "en");
    for _ in 0..CONCURRENT_LIFECYCLE_ROUNDS {
        let starter = controller.clone();
        let stopper = controller.clone();
        let start = tokio::spawn(async move {
            let _ = starter.start_engine();
        });
        let stop = tokio::spawn(async move { stopper.stop_engine() });
        start.await.expect("start task");
        stop.await.expect("stop task");
        controller.stop_engine();
        assert_relay_port_bindable(&constants).await;
    }
}

#[tokio::test]
async fn engine_restart_rebinds_listeners_on_a_current_thread_runtime() {
    let constants = fixed_port_constants();
    let controller = RouteWardController::new(constants.clone(), test_profile(), "en");

    start_engine_when_ports_release(&controller).await;
    settle_listener_tasks().await;
    controller.stop_engine();
    // On a current-thread runtime stop_engine cannot block, so the listener tasks drop their
    // sockets once this task yields; wait (bounded) until every engine port is free again.
    wait_until_engine_ports_bindable(&constants).await;
    assert_relay_port_bindable(&constants).await;

    start_engine_when_ports_release(&controller).await;
    controller.stop_engine();
}

#[test]
fn upsert_rule_and_profile_replacement_keep_rules_sorted_by_priority() {
    let mut profile = test_profile();
    profile.rules = vec![rule("late", 30), rule("early", 10)];
    let controller = RouteWardController::new(test_constants(), profile.clone(), "en");
    let ids = |c: &RouteWardController| -> Vec<String> {
        c.profile
            .read()
            .rules
            .iter()
            .map(|r| r.id.clone())
            .collect()
    };
    assert_eq!(ids(&controller), ["early", "late"]);

    controller.upsert_rule(rule("middle", 20));
    assert_eq!(ids(&controller), ["early", "middle", "late"]);

    profile.rules = vec![rule("c", 3), rule("a", 1), rule("b", 2)];
    controller.replace_profile(profile).expect("valid profile");
    assert_eq!(ids(&controller), ["a", "b", "c"]);
}

#[test]
fn simulated_connection_carries_no_fabricated_measurements() {
    let controller = RouteWardController::new(test_constants(), test_profile(), "en");
    let tracked = controller.simulate_connection(ConnectionRequest {
        process_name: "demo.exe".to_string(),
        process_path: None,
        target_host: "example.test".to_string(),
        target_ip: None,
        target_port: 443,
        protocol: TransportProtocol::Tcp,
    });
    assert_eq!(tracked.pid, 0);
    assert_eq!(tracked.latency_ms, 0);
    assert_eq!(tracked.rx_bytes, 0);
    assert_eq!(tracked.tx_bytes, 0);
}

/// A path that the built-in defaults of the running OS recognise as a DNS server, and the
/// default entry that removes it.
fn default_dns_server_sample() -> (String, String) {
    if cfg!(windows) {
        let root = crate::interceptor::dns_server_exempt::system_root_from_env();
        (
            format!(r"{root}\System32\dns.exe"),
            r"!%SystemRoot%\System32\dns.exe".to_string(),
        )
    } else {
        ("/usr/sbin/named".to_string(), "!named".to_string())
    }
}

#[test]
fn profile_replacement_reconfigures_the_dns_server_identity_list() {
    let (sample, removal) = default_dns_server_sample();
    let controller = RouteWardController::new(test_constants(), test_profile(), "en");
    assert!(controller.dns_server_tracker.note_unknown_pid(11, &sample));

    let mut profile = test_profile();
    profile.dns_config.dns_server_processes = vec![removal];
    controller.replace_profile(profile).expect("valid profile");
    assert!(!controller.dns_server_tracker.note_unknown_pid(12, &sample));

    controller
        .replace_profile(test_profile())
        .expect("valid profile");
    assert!(controller.dns_server_tracker.note_unknown_pid(13, &sample));
}

#[test]
fn profile_replacement_refuses_an_invalid_dns_server_list_and_keeps_the_active_profile() {
    let controller = RouteWardController::new(test_constants(), test_profile(), "en");
    let before = controller.profile.read().name.clone();

    for bad in ["*", "", "svchost.exe"] {
        let mut profile = test_profile();
        profile.name = "Rejected".to_string();
        profile.dns_config.dns_server_processes = vec![bad.to_string()];
        let err = controller
            .replace_profile(profile)
            .expect_err("invalid dnsServerProcesses entry must be refused");
        assert!(
            matches!(
                err,
                RouteWardError::ConfigError {
                    key: crate::error::ERR_KEY_CONFIG_JSON,
                    ..
                }
            ),
            "unexpected error for {bad:?}: {err:?}"
        );
        assert_eq!(controller.profile.read().name, before);
    }

    let mut valid = test_profile();
    valid.dns_config.dns_server_processes = vec!["!dnsmasq".to_string()];
    controller
        .replace_profile(valid)
        .expect("a valid list is accepted");
}

#[test]
fn controller_block_verdict_uses_only_explicit_block_rules_with_process_patterns() {
    let mut profile = test_profile();
    profile.default_action = RuleAction::Block;
    let mut block_named = rule("block-named", 5);
    block_named.action = RuleAction::Block;
    block_named.process_patterns = vec!["named".to_string()];
    profile.rules = vec![block_named];
    let controller = RouteWardController::new(test_constants(), profile, "en");
    let resolver = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53));
    let named = ProcessIdentity {
        pid: 5,
        name: "named".to_string(),
        executable_path: "/usr/sbin/named".to_string(),
    };
    let other = ProcessIdentity {
        pid: 6,
        name: "unbound".to_string(),
        executable_path: "/usr/sbin/unbound".to_string(),
    };
    assert!(controller.dns_server_block_verdict(&named, resolver, DnsProto::Udp));
    // The default policy is Block, yet it never blocks a DNS server.
    assert!(!controller.dns_server_block_verdict(&other, resolver, DnsProto::Udp));
}

#[cfg(windows)]
#[test]
fn windows_rescan_finds_the_sockets_of_a_matching_process() {
    let exe = std::env::current_exe().expect("current exe");
    let controller = RouteWardController::new(test_constants(), test_profile(), "en");
    controller
        .dns_server_tracker
        .configure(&[], &[exe.to_string_lossy().into_owned()]);
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("udp bind");
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("tcp bind");
    let udp_port = udp.local_addr().expect("udp addr").port();
    let tcp_port = tcp.local_addr().expect("tcp addr").port();

    assert!(controller.dns_server_tracker.is_empty());
    controller.refresh_dns_server_tracker();
    assert!(!controller.dns_server_tracker.is_empty());
    assert!(controller
        .dns_server_tracker
        .is_exempt_pid(std::process::id()));
    assert!(controller
        .dns_server_tracker
        .is_exempt_port(DnsProto::Udp, udp_port));
    assert!(controller
        .dns_server_tracker
        .is_exempt_port(DnsProto::Tcp, tcp_port));

    // Dropping the matching entry empties the tracker at the next rescan.
    controller.dns_server_tracker.configure(&[], &[]);
    controller.refresh_dns_server_tracker();
    assert!(controller.dns_server_tracker.is_empty());
}

fn credentialed_node(id: &str) -> ProxyNode {
    ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        protocol: crate::config::ProxyProtocol::Http,
        host: "proxy.example.com".to_string(),
        port: 8080,
        auth: Some(crate::config::ProxyCredentials::new("alice", "s3cret")),
        udp_enabled: false,
        tls: false,
        tls_skip_verify: false,
        sni: None,
        enabled: true,
        last_latency_ms: None,
        exit_ip: None,
    }
}

/// Incoming copy of `node` as a client sends it: same identity, no password.
fn passwordless_edit(node: &ProxyNode) -> ProxyNode {
    let mut edit = node.clone();
    if let Some(auth) = edit.auth.as_mut() {
        auth.password = None;
        auth.has_password = false;
    }
    edit
}

fn stored_password(controller: &RouteWardController, id: &str) -> Option<String> {
    controller
        .profile
        .read()
        .proxies
        .iter()
        .find(|p| p.id == id)
        .and_then(|p| p.auth.as_ref())
        .and_then(|a| a.password.clone())
}

fn controller_with_stored_proxy(node: &ProxyNode) -> RouteWardController {
    let mut profile = test_profile();
    profile.proxies = vec![node.clone()];
    RouteWardController::new(test_constants(), profile, "en")
}

#[test]
fn upsert_proxy_keeps_the_stored_password_for_an_unchanged_endpoint() {
    let stored = credentialed_node("p1");
    let controller = controller_with_stored_proxy(&stored);

    let mut edit = passwordless_edit(&stored);
    edit.name = "renamed".to_string();
    edit.host = " PROXY.example.com ".to_string();
    controller.upsert_proxy(edit);

    assert_eq!(
        stored_password(&controller, "p1").as_deref(),
        Some("s3cret")
    );
    let prof = controller.profile.read();
    assert!(prof.proxies[0].auth.as_ref().expect("auth").has_password);
}

#[test]
fn upsert_proxy_drops_the_stored_password_when_the_endpoint_changes() {
    let stored = credentialed_node("p1");
    type Mutation = Box<dyn Fn(&mut ProxyNode)>;
    let variants: Vec<(&str, Mutation)> = vec![
        ("host", Box::new(|n| n.host = "attacker.example.net".into())),
        ("port", Box::new(|n| n.port = 9999)),
        (
            "protocol",
            Box::new(|n| n.protocol = crate::config::ProxyProtocol::Socks5),
        ),
        ("tls", Box::new(|n| n.tls = true)),
        ("skip_verify", Box::new(|n| n.tls_skip_verify = true)),
        (
            "username",
            Box::new(|n| n.auth.as_mut().expect("auth").username = "bob".into()),
        ),
    ];
    for (label, mutate) in variants {
        let controller = controller_with_stored_proxy(&stored);
        let mut edit = passwordless_edit(&stored);
        mutate(&mut edit);
        controller.upsert_proxy(edit);

        assert_eq!(stored_password(&controller, "p1"), None, "{label}");
        let prof = controller.profile.read();
        assert!(
            !prof.proxies[0].auth.as_ref().expect("auth").has_password,
            "{label}"
        );
    }
}

/// The SNI only matters when TLS is on, so these cases store a TLS node.
#[test]
fn upsert_proxy_drops_the_stored_password_when_the_effective_sni_changes() {
    let mut stored = credentialed_node("p1");
    stored.tls = true;
    stored.sni = Some("proxy.example.com".to_string());
    let controller = controller_with_stored_proxy(&stored);

    let mut edit = passwordless_edit(&stored);
    edit.sni = Some("other.example.net".to_string());
    controller.upsert_proxy(edit);

    assert_eq!(stored_password(&controller, "p1"), None);
}

#[test]
fn upsert_proxy_keeps_the_stored_password_when_sni_is_made_explicit_as_the_host() {
    let mut stored = credentialed_node("p1");
    stored.tls = true;
    stored.sni = None;
    let controller = controller_with_stored_proxy(&stored);

    let mut edit = passwordless_edit(&stored);
    edit.sni = Some(" PROXY.example.com ".to_string());
    controller.upsert_proxy(edit);

    assert_eq!(
        stored_password(&controller, "p1").as_deref(),
        Some("s3cret")
    );
}

#[test]
fn replace_profile_applies_the_same_password_carry_over_rule() {
    let stored = credentialed_node("p1");

    let controller = controller_with_stored_proxy(&stored);
    let mut kept = test_profile();
    kept.proxies = vec![passwordless_edit(&stored)];
    controller.replace_profile(kept).expect("replace");
    assert_eq!(
        stored_password(&controller, "p1").as_deref(),
        Some("s3cret")
    );

    let controller = controller_with_stored_proxy(&stored);
    let mut repointed = passwordless_edit(&stored);
    repointed.host = "attacker.example.net".to_string();
    let mut dropped = test_profile();
    dropped.proxies = vec![repointed];
    controller.replace_profile(dropped).expect("replace");
    assert_eq!(stored_password(&controller, "p1"), None);
}
