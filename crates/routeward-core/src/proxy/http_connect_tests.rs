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
use crate::config::{ProxyCredentials, ProxyNode, ProxyProtocol};
use crate::proxy::test_support::http_test_node;
use tokio::io::{duplex, AsyncWriteExt};

#[tokio::test]
async fn http_connect_rejects_oversized_unterminated_header() {
    let node = ProxyNode {
        id: "test-http".to_string(),
        name: "HTTP".to_string(),
        protocol: ProxyProtocol::Http,
        host: "127.0.0.1".to_string(),
        port: 8080,
        auth: None,
        tls: false,
        tls_skip_verify: false,
        sni: None,
        udp_enabled: false,
        enabled: true,
        last_latency_ms: None,
        exit_ip: None,
    };
    let (mut client, mut server) = duplex(16384);
    tokio::spawn(async move {
        let mut drain = [0u8; 256];
        let _ = tokio::io::AsyncReadExt::read(&mut server, &mut drain).await;
        let payload = vec![b'X'; MAX_HTTP_RESPONSE_HEADER_BYTES + 16];
        let _ = server.write_all(&payload).await;
    });

    let err = ProxyConnector::negotiate_http_connect(&mut client, &node, "example.com", 443)
        .await
        .expect_err("unterminated header exceeding limit must error");
    assert!(err.to_string().contains("exceeded maximum allowed size"));
}

#[tokio::test]
async fn brackets_ipv6_literals_in_proxy_addrs_and_http_connect() {
    assert_eq!(ProxyConnector::format_host_port("::1", 1080), "[::1]:1080");
    assert_eq!(
        ProxyConnector::format_host_port("[::1]", 1080),
        "[::1]:1080"
    );
    assert_eq!(
        ProxyConnector::format_host_port("127.0.0.1", 1080),
        "127.0.0.1:1080"
    );

    let node = ProxyNode {
        id: "test-http-v6".to_string(),
        name: "HTTPv6".to_string(),
        protocol: ProxyProtocol::Http,
        host: "::1".to_string(),
        port: 8080,
        auth: None,
        tls: false,
        tls_skip_verify: false,
        sni: None,
        udp_enabled: false,
        enabled: true,
        last_latency_ms: None,
        exit_ip: None,
    };
    let (mut client, mut server) = duplex(1024);
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let n = tokio::io::AsyncReadExt::read(&mut server, &mut buf)
            .await
            .unwrap();
        let req = String::from_utf8_lossy(&buf[..n]).to_string();
        server
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
        req
    });

    ProxyConnector::negotiate_http_connect(&mut client, &node, "2001:db8::1", 443)
        .await
        .expect("HTTP CONNECT over IPv6 target literal should succeed");
    let sent_req = server_task.await.unwrap();
    assert!(
        sent_req.starts_with("CONNECT [2001:db8::1]:443 HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n")
    );
}

#[tokio::test]
async fn http_connect_drains_407_chunked_body_and_handles_200_keepalive() {
    let resp = ParsedHttpResponse {
        status_code: 407,
        status_line: "HTTP/1.1 407 Proxy Authentication Required".to_string(),
        proxy_auth_challenges: vec!["NTLM".to_string()],
        content_length: None,
        is_chunked: true,
        connection_close: false,
    };
    let (mut client, mut server) = duplex(512);
    tokio::spawn(async move {
        let _ = server.write_all(b"5\r\nhello\r\n0\r\n\r\nNEXT").await;
    });
    drain_http_body(&mut client, &resp)
        .await
        .expect("drain chunked 407 body cleanly");
    let mut tail = [0u8; 4];
    client.read_exact(&mut tail).await.unwrap();
    assert_eq!(&tail, b"NEXT");
}

async fn read_request_head<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> String {
    let mut collected = Vec::new();
    let mut byte = [0u8; 1];
    while !collected.ends_with(b"\r\n\r\n") {
        if reader.read_exact(&mut byte).await.is_err() {
            break;
        }
        collected.push(byte[0]);
    }
    String::from_utf8_lossy(&collected).into_owned()
}

#[tokio::test]
async fn plaintext_proxy_receives_no_authorization_on_first_request() {
    let node = http_test_node("plain-first-request", false, true);
    let (mut client, mut server) = duplex(2048);
    let server_task = tokio::spawn(async move {
        let head = read_request_head(&mut server).await;
        server
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
        head
    });

    ProxyConnector::negotiate_http_connect(&mut client, &node, "example.com", 443)
        .await
        .expect("CONNECT without challenge succeeds");
    let head = server_task.await.unwrap();
    assert!(head.starts_with("CONNECT example.com:443 HTTP/1.1"));
    assert!(
        !head.to_ascii_lowercase().contains("proxy-authorization"),
        "no credentials may be sent before a 407 challenge: {head}"
    );
}

#[tokio::test]
async fn basic_only_407_is_answered_with_basic_and_succeeds() {
    let node = http_test_node("basic-only-reactive", false, true);
    let (mut client, mut server) = duplex(4096);
    let server_task = tokio::spawn(async move {
        let first = read_request_head(&mut server).await;
        server
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        let second = read_request_head(&mut server).await;
        server
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
        (first, second)
    });

    ProxyConnector::negotiate_http_connect(&mut client, &node, "example.com", 443)
        .await
        .expect("Basic-only proxy must be served after the 407");
    let (first, second) = server_task.await.unwrap();
    assert!(!first.to_ascii_lowercase().contains("proxy-authorization"));
    let expected_token = BASE64_STANDARD.encode("alice:secret");
    assert!(
        second.contains(&format!("Proxy-Authorization: Basic {expected_token}")),
        "second request must carry Basic credentials: {second}"
    );
}

#[tokio::test]
async fn basic_rejected_after_basic_does_not_loop() {
    let node = http_test_node("basic-rejected", false, true);
    let (mut client, mut server) = duplex(4096);
    let server_task = tokio::spawn(async move {
        for _ in 0..2 {
            let _ = read_request_head(&mut server).await;
            server
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\r\n",
                )
                .await
                .unwrap();
        }
    });

    let err = ProxyConnector::negotiate_http_connect(&mut client, &node, "example.com", 443)
        .await
        .expect_err("wrong Basic credentials must be rejected");
    assert!(matches!(err, RouteWardError::AuthenticationRejected { .. }));
    server_task.await.unwrap();
}

#[tokio::test]
async fn ntlm_challenge_never_triggers_basic() {
    let node = http_test_node("ntlm-never-basic", false, true);
    let (mut client, mut server) = duplex(4096);
    let server_task = tokio::spawn(async move {
        let mut seen = read_request_head(&mut server).await;
        server
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        // Whatever follows (an NTLM Type 1 token, or nothing when SSPI is unavailable) is
        // recorded; the stream is then closed.
        let mut rest = Vec::new();
        let _ =
            tokio::time::timeout(Duration::from_millis(500), server.read_to_end(&mut rest)).await;
        seen.push_str(&String::from_utf8_lossy(&rest));
        seen
    });

    let _ = ProxyConnector::negotiate_http_connect(&mut client, &node, "example.com", 443).await;
    drop(client);
    let seen = server_task.await.unwrap();
    assert!(
        !seen.contains("Basic "),
        "Basic credentials must never answer an NTLM challenge: {seen}"
    );
}

#[tokio::test]
async fn basic_offered_alongside_ntlm_prefers_ntlm() {
    let challenges = vec!["Basic realm=\"x\"".to_string(), "NTLM".to_string()];
    assert!(select_sspi_scheme(&challenges).is_some());
    assert!(challenges_offer_basic(&challenges));
    assert!(!challenges_offer_basic(&["NTLM".to_string()]));
    assert!(challenges_offer_basic(&["basic realm=\"y\"".to_string()]));
}

#[test]
fn tls_hop_keeps_preemptive_basic_and_plaintext_does_not() {
    let tls_node = http_test_node("preemptive-tls", true, true);
    let header = initial_basic_auth_header(&tls_node).expect("TLS keeps pre-emptive Basic");
    assert!(header.starts_with(BASIC_AUTH_HEADER_PREFIX));

    let plain_node = http_test_node("preemptive-plain", false, true);
    assert!(initial_basic_auth_header(&plain_node).is_none());

    remember_basic_accepted(&plain_node);
    assert!(initial_basic_auth_header(&plain_node).is_some());
    forget_basic_accepted(&plain_node);
    assert!(initial_basic_auth_header(&plain_node).is_none());
}

#[test]
fn basic_cache_key_changes_with_username_and_never_contains_credentials() {
    let alice = http_test_node("key-user", false, true);
    let mut bob = alice.clone();
    bob.auth = Some(ProxyCredentials::new("bob", "secret"));
    let mut other_password = alice.clone();
    other_password.auth = Some(ProxyCredentials::new("alice", "different"));

    assert_ne!(basic_cache_key(&alice), basic_cache_key(&bob));
    assert_eq!(basic_cache_key(&alice), basic_cache_key(&other_password));
    let key = basic_cache_key(&alice);
    assert!(!key.contains("alice") && !key.contains("secret"));

    remember_basic_accepted(&alice);
    assert!(is_basic_known_accepted(&alice));
    assert!(!is_basic_known_accepted(&bob));
    forget_basic_accepted(&alice);
}

#[tokio::test]
async fn known_basic_proxy_skips_the_extra_round_trip() {
    let node = http_test_node("basic-cache-hit", false, true);
    remember_basic_accepted(&node);
    let (mut client, mut server) = duplex(2048);
    let server_task = tokio::spawn(async move {
        let head = read_request_head(&mut server).await;
        server
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
        head
    });
    ProxyConnector::negotiate_http_connect(&mut client, &node, "example.com", 443)
        .await
        .expect("cached Basic proxy succeeds first try");
    let head = server_task.await.unwrap();
    assert!(head.contains(BASIC_AUTH_HEADER_PREFIX));
    forget_basic_accepted(&node);
}

#[tokio::test]
async fn http_connect_refuses_target_with_crlf_injection() {
    let node = http_test_node("crlf-target", false, false);
    let (mut client, _server) = duplex(1024);
    let err = ProxyConnector::negotiate_http_connect(
        &mut client,
        &node,
        "a.com HTTP/1.1\r\nX-Injected: 1\r\n\r\nGET /",
        443,
    )
    .await
    .expect_err("CRLF in target host must be refused");
    assert!(err.to_string().contains("Refusing target host"));
}
