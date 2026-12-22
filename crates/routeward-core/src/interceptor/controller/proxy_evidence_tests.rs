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
use crate::config::{ProfileConfig, ProxyProtocol, SystemConstants};
use crate::interceptor::{DaemonHostKind, SystemDiagnostics};
use serde_json::json;
use uuid::Uuid;

const NEW_DIAGNOSTICS_KEYS: [&str; 6] = [
    "interceptionActive",
    "proxyStatus",
    "daemonHost",
    "daemonPid",
    "daemonStartedAtEpochMs",
    "daemonVersion",
];

fn node(id: &str, port: u16) -> ProxyNode {
    ProxyNode {
        id: id.to_string(),
        name: id.to_string(),
        protocol: ProxyProtocol::Socks5,
        host: "127.0.0.1".to_string(),
        port,
        auth: None,
        tls: false,
        tls_skip_verify: false,
        sni: None,
        udp_enabled: false,
        enabled: true,
        last_latency_ms: None,
        exit_ip: None,
    }
}

/// A controller whose log directory is removed with it.
struct TestController {
    controller: RouteWardController,
    log_dir: std::path::PathBuf,
}

impl std::ops::Deref for TestController {
    type Target = RouteWardController;

    fn deref(&self) -> &RouteWardController {
        &self.controller
    }
}

impl Drop for TestController {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.log_dir);
    }
}

fn controller(proxies: Vec<ProxyNode>) -> TestController {
    let mut profile = ProfileConfig::load_embedded_default().expect("default profile");
    profile.proxies = proxies;
    profile.chains.clear();
    let constants = SystemConstants::load_embedded().expect("constants");
    let log_dir = std::env::temp_dir().join(format!("routeward_evidence_{}", Uuid::new_v4()));
    TestController {
        controller: RouteWardController::new_with_log_dir(
            constants,
            profile,
            "en",
            log_dir.clone(),
        ),
        log_dir,
    }
}

/// A port that refuses connections for as long as the returned socket lives.
fn refused_port() -> (tokio::net::TcpSocket, u16) {
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    socket
        .bind("127.0.0.1:0".parse().expect("address"))
        .expect("bind");
    let port = socket.local_addr().expect("address").port();
    (socket, port)
}

/// A SOCKS5 proxy answering each request with the next reply, then closing.
async fn fake_socks5(replies: &'static [&'static [u8]]) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("address").port();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 512];
        for reply in replies {
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(reply).await;
        }
        let _ = stream.read(&mut buf).await;
    });
    port
}

fn record_down(controller: &RouteWardController, node: &ProxyNode) {
    controller
        .evidence_recorder(std::slice::from_ref(node))
        .observe(&node.id, ProxyOutcome::Down);
}

fn status_ids(controller: &RouteWardController) -> Vec<String> {
    controller
        .proxy_status_snapshot()
        .into_iter()
        .map(|status| status.proxy_id)
        .collect()
}

#[test]
fn a_removed_or_edited_proxy_never_shows_an_old_status() {
    let first = node("first", 1080);
    let second = node("second", 1081);
    let controller = controller(vec![first.clone(), second.clone()]);
    record_down(&controller, &first);
    record_down(&controller, &second);
    assert_eq!(status_ids(&controller), ["first", "second"]);

    controller.remove_proxy("first");
    assert_eq!(status_ids(&controller), ["second"]);

    let edited = node("second", 1082);
    controller.upsert_proxy(edited.clone());
    assert!(status_ids(&controller).is_empty());
    // A late answer about the previous configuration is ignored.
    record_down(&controller, &second);
    assert!(status_ids(&controller).is_empty());

    record_down(&controller, &edited);
    assert_eq!(status_ids(&controller), ["second"]);
    let mut replaced = controller.profile.read().clone();
    replaced.proxies = vec![node("second", 1083)];
    controller.replace_profile(replaced).expect("valid profile");
    assert!(status_ids(&controller).is_empty());
}

#[test]
fn evidence_does_not_feed_the_health_reports() {
    let proxy = node("p", 1080);
    let controller = controller(vec![proxy.clone()]);
    record_down(&controller, &proxy);
    assert!(controller.proxy_health_snapshot().is_empty());
}

/// Runs the test of one proxy and returns the reachability its status then shows.
async fn tested_status(port: u16) -> bool {
    let controller = controller(vec![node("p", port)]);
    let report = controller.test_proxy("p").await.expect("known proxy");
    assert!(!report.reachable);
    let status = controller.proxy_status_snapshot();
    assert_eq!(status.len(), 1, "every finished test leaves a status");
    assert_eq!(status[0].proxy_id, "p");
    status[0].reachable
}

#[tokio::test]
async fn a_proxy_test_records_its_result() {
    let (_reserved, port) = refused_port();
    assert!(!tested_status(port).await);
}

#[tokio::test]
async fn a_cut_negotiation_of_a_proxy_test_is_down_at_once() {
    // Closed before any answer, then closed after the greeting: the test host is known to
    // answer, so the proxy is to blame in both cases.
    assert!(!tested_status(fake_socks5(&[]).await).await);
    assert!(!tested_status(fake_socks5(&[&[5, 0]]).await).await);
}

#[tokio::test]
async fn a_refusal_of_the_test_host_shows_a_working_proxy() {
    let port = fake_socks5(&[&[5, 0], &[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]]).await;
    assert!(tested_status(port).await);
}

#[tokio::test]
async fn an_unresolvable_proxy_host_is_down() {
    let mut proxy = node("unresolved", 1080);
    proxy.host = "proxy.routeward.invalid".to_string();
    let controller = controller(vec![proxy]);
    // A local resolver that answers nothing: no query leaves the machine.
    let resolver = std::net::UdpSocket::bind("127.0.0.1:0").expect("resolver");
    *controller.system_resolvers_override.write() =
        Some(vec![resolver.local_addr().expect("address")]);
    let action = crate::config::RuleAction::Proxy {
        target_id: "unresolved".to_string(),
    };
    let opened = controller
        .open_outbound_stream(&action, "target.routeward.test", 443)
        .await;
    assert!(opened.is_err());
    let status = controller.proxy_status_snapshot();
    assert_eq!(status.len(), 1);
    assert!(!status[0].reachable);
}

#[test]
fn diagnostics_use_the_agreed_json_names() {
    let proxy = node("p", 1080);
    let plain = controller(vec![proxy.clone()]);
    let json = serde_json::to_value(plain.diagnostics()).expect("serialize");
    assert_eq!(json["interceptionActive"], json!(null));
    assert_eq!(json["proxyStatus"], json!([]));
    for key in &NEW_DIAGNOSTICS_KEYS[2..] {
        assert_eq!(json[*key], json!(null), "{key}");
    }

    let mut daemon = controller(vec![proxy.clone()]);
    daemon.controller = daemon
        .controller
        .clone()
        .with_daemon_host(DaemonHostKind::Service);
    record_down(&daemon, &proxy);
    let json = serde_json::to_value(daemon.diagnostics()).expect("serialize");
    assert_eq!(json["daemonHost"], json!("service"));
    assert_eq!(json["daemonPid"], json!(std::process::id()));
    assert!(json["daemonStartedAtEpochMs"].is_u64());
    assert_eq!(json["daemonVersion"], json!(env!("CARGO_PKG_VERSION")));
    let entry = &json["proxyStatus"][0];
    assert_eq!(entry["proxyId"], json!("p"));
    assert_eq!(entry["reachable"], json!(false));
    assert!(entry["checkedAtEpochMs"].is_u64());
}

#[test]
fn diagnostics_of_an_older_daemon_claim_nothing() {
    let mut json = serde_json::to_value(controller(Vec::new()).diagnostics()).expect("serialize");
    let object = json.as_object_mut().expect("object");
    for key in NEW_DIAGNOSTICS_KEYS {
        assert!(object.remove(key).is_some(), "{key}");
    }
    let old: SystemDiagnostics = serde_json::from_value(json).expect("old diagnostics");
    assert!(old.interception_active.is_none());
    assert!(old.proxy_status.is_none());
    assert!(old.daemon_host.is_none());
    assert!(old.daemon_pid.is_none());
    assert!(old.daemon_started_at_epoch_ms.is_none());
    assert!(old.daemon_version.is_none());
}
