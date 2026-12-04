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
use crate::config::{ProxyCredentials, ProxyNode, ProxyProtocol, SystemConstants};
use crate::error::ERR_KEY_HANDSHAKE_FAILED;
use crate::proxy::test_support::http_test_node;
use tokio::io::{duplex, AsyncWriteExt};

#[tokio::test]
async fn socks5_rejects_credentials_longer_than_255_bytes() {
    let proto = SystemConstants::load_embedded().unwrap().protocols;
    let node = ProxyNode {
        id: "test-socks5".to_string(),
        name: "Test".to_string(),
        protocol: ProxyProtocol::Socks5,
        host: "127.0.0.1".to_string(),
        port: 1080,
        auth: Some(ProxyCredentials::new("u".repeat(256), "secret")),
        tls: false,
        tls_skip_verify: false,
        sni: None,
        udp_enabled: false,
        enabled: true,
        last_latency_ms: None,
        exit_ip: None,
    };
    let (mut client, mut server) = duplex(64);
    tokio::spawn(async move {
        let mut req = [0u8; 4];
        let _ = tokio::io::AsyncReadExt::read_exact(&mut server, &mut req).await;
        let _ = server
            .write_all(&[proto.socks5_version, proto.socks5_auth_password])
            .await;
    });

    let err = ProxyConnector::negotiate_socks5(
        &mut client,
        &node,
        "example.com",
        443,
        proto.socks5_cmd_connect,
        &proto,
    )
    .await
    .expect_err("username >255 bytes must fail RFC 1929 validation");
    assert!(err.to_string().contains("1..=255"));
}

#[tokio::test]
async fn socks5_unknown_reply_address_type_is_a_handshake_error() {
    let proto = SystemConstants::load_embedded().unwrap().protocols;
    let node = ProxyNode {
        id: "test-socks5-atyp".to_string(),
        name: "Test".to_string(),
        protocol: ProxyProtocol::Socks5,
        host: "127.0.0.1".to_string(),
        port: 1080,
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
    tokio::spawn(async move {
        let _ = server
            .write_all(&[
                proto.socks5_version,
                proto.socks5_auth_none,
                proto.socks5_version,
                proto.socks5_reply_succeeded,
                0x00,
                0x09,
            ])
            .await;
        // Keep the stream open so the client fails on the ATYP, not on EOF.
        tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    });

    let err = ProxyConnector::negotiate_socks5(
        &mut client,
        &node,
        "example.com",
        443,
        proto.socks5_cmd_connect,
        &proto,
    )
    .await
    .expect_err("unknown ATYP must fail the handshake");
    assert!(
        matches!(
            err,
            RouteWardError::ProtocolHandshake {
                key: ERR_KEY_HANDSHAKE_FAILED,
                ..
            }
        ),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn socks4_and_socks4a_wire_handshake_and_ipv6_rejection() {
    let proto = SystemConstants::load_embedded().unwrap().protocols;
    let node = ProxyNode {
        id: "test-socks4".to_string(),
        name: "SOCKS4".to_string(),
        protocol: ProxyProtocol::Socks4,
        host: "127.0.0.1".to_string(),
        port: 1080,
        auth: Some(ProxyCredentials::new("edgeuser", "")),
        tls: false,
        tls_skip_verify: false,
        sni: None,
        udp_enabled: false,
        enabled: true,
        last_latency_ms: None,
        exit_ip: None,
    };

    let (mut client, mut server) = duplex(256);
    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let n = tokio::io::AsyncReadExt::read(&mut server, &mut buf)
            .await
            .unwrap();
        server
            .write_all(&[0x00, 90, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        buf[..n].to_vec()
    });

    ProxyConnector::negotiate_socks4(&mut client, &node, "edge.example.com", 443, &proto)
        .await
        .expect("SOCKS4a domain connect should succeed");
    let packet = server_task.await.unwrap();
    assert_eq!(packet[0], 4);
    assert_eq!(packet[1], 1);
    assert_eq!(&packet[2..4], &443u16.to_be_bytes());
    assert_eq!(&packet[4..8], &[0, 0, 0, 1]);
    assert!(packet[8..].starts_with(b"edgeuser\0edge.example.com\0"));

    let (mut c6, _) = duplex(64);
    let err = ProxyConnector::negotiate_socks4(&mut c6, &node, "2001:db8::1", 443, &proto)
        .await
        .expect_err("SOCKS4 must reject IPv6 targets");
    assert!(err.to_string().contains("IPv6"));
}

#[tokio::test]
async fn socks5_refuses_domains_over_255_bytes_instead_of_truncating() {
    let proto = SystemConstants::load_embedded().unwrap().protocols;
    let mut buf = Vec::new();
    let long = "a".repeat(300);
    assert!(ProxyConnector::encode_socks5_address(&mut buf, &long, 443, &proto).is_err());
    assert!(buf.is_empty());

    let mut ok_buf = Vec::new();
    ProxyConnector::encode_socks5_address(&mut ok_buf, &"b".repeat(255), 443, &proto)
        .expect("255 bytes fits the one-byte length");
    assert_eq!(ok_buf[1], 255);

    let node = http_test_node("socks5-long", false, false);
    let (mut client, _server) = duplex(1024);
    let err = ProxyConnector::negotiate_socks5(
        &mut client,
        &node,
        &long,
        443,
        proto.socks5_cmd_connect,
        &proto,
    )
    .await
    .expect_err("overlong SOCKS5 domain must be refused before any write");
    assert!(err.to_string().contains("Refusing target host"));

    let (mut client2, _server2) = duplex(1024);
    let err = ProxyConnector::negotiate_socks5(
        &mut client2,
        &node,
        "evil.com\r\nx",
        443,
        proto.socks5_cmd_connect,
        &proto,
    )
    .await
    .expect_err("control characters in SOCKS5 domain must be refused");
    assert!(err.to_string().contains("Refusing target host"));
}
