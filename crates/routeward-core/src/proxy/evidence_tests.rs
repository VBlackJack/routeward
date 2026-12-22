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
use crate::config::{ProxyCredentials, ProxyProtocol, SystemConstants};
use crate::proxy::test_support::http_test_node;
use crate::proxy::ProxyConnector;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct Recorder(Mutex<Vec<(String, ProxyOutcome)>>);

impl ProxyObserver for Recorder {
    fn observe(&self, proxy_id: &str, outcome: ProxyOutcome) {
        self.0.lock().push((proxy_id.to_string(), outcome));
    }
}

fn node(id: &str, protocol: ProxyProtocol, port: u16) -> ProxyNode {
    ProxyNode {
        protocol,
        port,
        ..http_test_node(id, false, false)
    }
}

/// A fake proxy answering each request it reads with the next reply, then closing.
async fn fake_proxy(replies: Vec<&'static [u8]>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let replies = replies.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                for reply in replies {
                    if stream.read(&mut buf).await.unwrap_or(0) == 0 {
                        return;
                    }
                    let _ = stream.write_all(reply).await;
                }
                // Read the request left unanswered so that the close is not a reset.
                let _ = stream.read(&mut buf).await;
            });
        }
    });
    port
}

async fn observe_single(node: &ProxyNode) -> Vec<(String, ProxyOutcome)> {
    let constants = SystemConstants::load_embedded().expect("constants");
    let recorder = Recorder::default();
    let _ = ProxyConnector::connect_single_observed(
        node,
        None,
        "target.routeward.test",
        443,
        &constants,
        &recorder,
    )
    .await;
    let observed = recorder.0.lock().clone();
    observed
}

fn only(id: &str, outcome: ProxyOutcome) -> Vec<(String, ProxyOutcome)> {
    vec![(id.to_string(), outcome)]
}

const SOCKS5_NO_AUTH: &[u8] = &[5, 0];
const SOCKS5_HOST_UNREACHABLE: &[u8] = &[5, 4, 0, 1, 0, 0, 0, 0, 0, 0];
const SOCKS5_GRANTED: &[u8] = &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0];
const SOCKS5_NO_ACCEPTABLE_METHOD: &[u8] = &[5, 0xFF];

#[tokio::test]
async fn a_refused_port_is_down() {
    // Bound but not listening: connections are refused and nobody else can take the port.
    let reserved = tokio::net::TcpSocket::new_v4().expect("socket");
    reserved
        .bind("127.0.0.1:0".parse().expect("address"))
        .expect("bind");
    let port = reserved.local_addr().expect("address").port();
    for protocol in [ProxyProtocol::Socks5, ProxyProtocol::Http] {
        let observed = observe_single(&node("closed", protocol, port)).await;
        assert_eq!(observed, only("closed", ProxyOutcome::Down));
    }
}

#[tokio::test]
async fn a_tls_failure_is_down() {
    let port = fake_proxy(vec![b"not a TLS server\r\n"]).await;
    let mut tls_node = node("tls", ProxyProtocol::Socks5, port);
    tls_node.tls = true;
    assert_eq!(
        observe_single(&tls_node).await,
        only("tls", ProxyOutcome::Down)
    );
}

#[tokio::test]
async fn an_opened_tunnel_and_a_refusal_for_the_target_are_up() {
    for reply in [SOCKS5_GRANTED, SOCKS5_HOST_UNREACHABLE] {
        let port = fake_proxy(vec![SOCKS5_NO_AUTH, reply]).await;
        let observed = observe_single(&node("socks", ProxyProtocol::Socks5, port)).await;
        assert_eq!(observed, only("socks", ProxyOutcome::Up));
    }
    let port = fake_proxy(vec![b"HTTP/1.1 403 Forbidden\r\n\r\n"]).await;
    let observed = observe_single(&node("http", ProxyProtocol::Http, port)).await;
    assert_eq!(observed, only("http", ProxyOutcome::Up));
}

#[tokio::test]
async fn rejected_authentication_is_down() {
    let port = fake_proxy(vec![SOCKS5_NO_ACCEPTABLE_METHOD]).await;
    let mut socks = node("socks", ProxyProtocol::Socks5, port);
    socks.auth = Some(ProxyCredentials::new("alice", "secret"));
    assert_eq!(
        observe_single(&socks).await,
        only("socks", ProxyOutcome::Down)
    );

    let port = fake_proxy(vec![
        b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x\"\r\nContent-Length: 0\r\n\r\n",
    ])
    .await;
    let observed = observe_single(&node("http", ProxyProtocol::Http, port)).await;
    assert_eq!(observed, only("http", ProxyOutcome::Down));
}

#[tokio::test]
async fn a_socks4_identity_refusal_is_down_and_a_plain_refusal_is_up() {
    for (reply, expected) in [
        (&[0, 91, 0, 0, 0, 0, 0, 0], ProxyOutcome::Up),
        (&[0, 92, 0, 0, 0, 0, 0, 0], ProxyOutcome::Down),
        (&[0, 93, 0, 0, 0, 0, 0, 0], ProxyOutcome::Down),
    ] {
        let port = fake_proxy(vec![reply]).await;
        let observed = observe_single(&node("socks4", ProxyProtocol::Socks4, port)).await;
        assert_eq!(observed, only("socks4", expected));
    }
}

#[test]
fn rejected_credentials_are_down_even_after_a_well_formed_answer() {
    let rejected = RouteWardError::AuthenticationRejected {
        key: crate::error::ERR_KEY_AUTH_REJECTED,
    };
    let trace = NegotiationTrace {
        request_sent: true,
        refusal_received: true,
        ..NegotiationTrace::default()
    };
    let request = Request {
        protocol: ProxyProtocol::Http,
        target_host: "target.routeward.test",
        target_port: 443,
        destination: Destination::Traffic,
    };
    assert_eq!(
        classify_negotiation(Err(&rejected), trace, request),
        Some(ProxyOutcome::Down)
    );
}

#[tokio::test]
async fn a_cut_or_unreadable_negotiation_is_ambiguous() {
    for protocol in [
        ProxyProtocol::Socks5,
        ProxyProtocol::Socks4,
        ProxyProtocol::Http,
    ] {
        let port = fake_proxy(Vec::new()).await;
        let observed = observe_single(&node("mute", protocol, port)).await;
        // Only the protocols that cannot blame the proxy remember the target.
        let by_target = protocol != ProxyProtocol::Socks5;
        assert!(
            matches!(
                observed.as_slice(),
                [(_, ProxyOutcome::Ambiguous { target })] if target.is_some() == by_target
            ),
            "{protocol:?}: {observed:?}"
        );
    }
    let port = fake_proxy(vec![b"garbage\r\n\r\n"]).await;
    let observed = observe_single(&node("garbage", ProxyProtocol::Http, port)).await;
    assert!(matches!(
        observed.as_slice(),
        [(_, ProxyOutcome::Ambiguous { .. })]
    ));
}

#[tokio::test]
async fn silence_after_the_socks5_greeting_is_about_the_target() {
    let port = fake_proxy(vec![SOCKS5_NO_AUTH]).await;
    let observed = observe_single(&node("socks", ProxyProtocol::Socks5, port)).await;
    assert_eq!(observed, only("socks", ProxyOutcome::Up));

    // In a chain the silent destination is another proxy: nothing is said about either.
    let constants = SystemConstants::load_embedded().expect("constants");
    let hops = [
        (node("first", ProxyProtocol::Socks5, port), None),
        (node("second", ProxyProtocol::Socks5, port), None),
    ];
    let recorder = Recorder::default();
    let result = ProxyConnector::connect_chain_observed(
        &hops,
        "target.routeward.test",
        443,
        &constants,
        &recorder,
    )
    .await;
    assert!(result.is_err());
    assert!(recorder.0.lock().is_empty());
}

#[test]
fn ambiguous_results_of_one_target_count_once() {
    let store = ProxyEvidenceStore::default();
    let record = |target| {
        let outcome = ProxyOutcome::Ambiguous {
            target: Some(target),
        };
        store.record("p", 1, outcome, 0)
    };
    for _ in 0..AMBIGUOUS_RESULTS_BEFORE_DOWN {
        record(1);
    }
    record(2);
    record(1);
    assert!(store.snapshot().is_empty());
    record(3);
    assert!(!store.snapshot()[0].reachable);

    // A continuing failure keeps the status recent, on a known or a new destination.
    for (target, now_ms) in [
        (3, CHECK_TIME_GRANULARITY_MS),
        (4, 2 * CHECK_TIME_GRANULARITY_MS),
    ] {
        let outcome = ProxyOutcome::Ambiguous {
            target: Some(target),
        };
        store.record("p", 1, outcome, now_ms);
        assert_eq!(store.snapshot()[0].checked_at_epoch_ms, now_ms);
    }
}

#[tokio::test]
async fn a_hop_that_is_not_reached_records_nothing() {
    let constants = SystemConstants::load_embedded().expect("constants");
    let port = fake_proxy(vec![SOCKS5_NO_AUTH, SOCKS5_HOST_UNREACHABLE]).await;
    let hops = [
        (node("first", ProxyProtocol::Socks5, port), None),
        (node("second", ProxyProtocol::Socks5, port), None),
    ];
    let recorder = Recorder::default();
    let result = ProxyConnector::connect_chain_observed(
        &hops,
        "target.routeward.test",
        443,
        &constants,
        &recorder,
    )
    .await;
    assert!(result.is_err());
    assert_eq!(*recorder.0.lock(), only("first", ProxyOutcome::Up));
}

#[test]
fn three_ambiguous_results_in_a_row_are_down_and_an_up_restarts_the_count() {
    let store = ProxyEvidenceStore::default();
    let record = |outcome| store.record("p", 1, outcome, 125_000);
    record(ProxyOutcome::Ambiguous { target: None });
    record(ProxyOutcome::Ambiguous { target: None });
    assert!(store.snapshot().is_empty());
    record(ProxyOutcome::Up);
    record(ProxyOutcome::Ambiguous { target: None });
    record(ProxyOutcome::Ambiguous { target: None });
    assert!(store.snapshot()[0].reachable);
    record(ProxyOutcome::Ambiguous { target: None });
    assert_eq!(
        store.snapshot(),
        vec![ProxyStatus {
            proxy_id: "p".to_string(),
            reachable: false,
            checked_at_epoch_ms: 120_000,
        }]
    );
}

#[test]
fn removal_and_a_change_of_identity_forget_the_evidence() {
    let original = node("p", ProxyProtocol::Socks5, 1080);
    let mut renamed = original.clone();
    renamed.name = "another name".to_string();
    assert_eq!(node_fingerprint(&original), node_fingerprint(&renamed));
    let changes: [fn(&mut ProxyNode); 4] = [
        |n| n.host = "127.0.0.2".to_string(),
        |n| n.port = 1081,
        |n| n.protocol = ProxyProtocol::Http,
        |n| n.auth = Some(ProxyCredentials::new("bob", "other")),
    ];
    for change in changes {
        let mut changed = original.clone();
        change(&mut changed);
        assert_ne!(node_fingerprint(&original), node_fingerprint(&changed));
    }

    let store = ProxyEvidenceStore::default();
    store.record("p", node_fingerprint(&original), ProxyOutcome::Down, 0);
    let current = |fingerprint| HashMap::from([("p".to_string(), fingerprint)]);
    store.retain_current(&current(node_fingerprint(&renamed)));
    assert_eq!(store.snapshot().len(), 1);
    store.retain_current(&current(node_fingerprint(&original) ^ 1));
    assert!(store.snapshot().is_empty());

    store.record("p", node_fingerprint(&original), ProxyOutcome::Down, 0);
    store.retain_current(&HashMap::new());
    assert!(store.snapshot().is_empty());
}
