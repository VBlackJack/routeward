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

use super::checksum::{ipv6_pseudo_header_sum, ones_complement_checksum};
use super::test_support::build_sample_ipv4_tcp_syn;
use super::*;
use crate::config::RuleAction;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::time::Instant;

#[test]
fn streamdump_reflection_rewrites_addresses_ports_and_valid_checksums() {
    let client_ip = Ipv4Addr::new(10, 0, 0, 15);
    let orig_dst_ip = Ipv4Addr::new(93, 184, 215, 14);
    let client_port = 54321;
    let orig_dst_port = 443;
    let relay_port = 10810;

    let mut syn_pkt = build_sample_ipv4_tcp_syn(client_ip, orig_dst_ip, client_port, orig_dst_port);
    let meta_before = parse_ipv4_tcp_meta(&syn_pkt).expect("valid IPv4 TCP packet");
    assert!(meta_before.is_syn_only());

    assert!(reflect_outbound_to_local_relay(&mut syn_pkt, relay_port));
    let meta_reflected = parse_ipv4_tcp_meta(&syn_pkt).expect("valid reflected packet");
    assert_eq!(meta_reflected.src_ip, orig_dst_ip);
    assert_eq!(meta_reflected.dst_ip, client_ip);
    assert_eq!(meta_reflected.src_port, client_port);
    assert_eq!(meta_reflected.dst_port, relay_port);
    assert_eq!(ones_complement_checksum(&syn_pkt[..20], 0), 0);

    let session = NatSessionEntry {
        client_ip: IpAddr::V4(client_ip),
        client_port,
        orig_dst_ip: IpAddr::V4(orig_dst_ip),
        orig_dst_port,
        pid: 8888,
        process_name: "curl.exe".to_string(),
        process_path: "C:\\Windows\\System32\\curl.exe".to_string(),
        resolution_source: PidResolutionSource::SocketLayer,
        action: RuleAction::Proxy {
            target_id: "proxy-socks5-primary".to_string(),
        },
        matched_rule_name: "CLI Tools via SOCKS5 Proxy".to_string(),
        created_at: Instant::now(),
    };

    let mut reply_pkt = build_sample_ipv4_tcp_syn(client_ip, orig_dst_ip, relay_port, client_port);
    assert!(reflect_relay_reply_to_client(&mut reply_pkt, &session));
    let meta_restored = parse_ipv4_tcp_meta(&reply_pkt).expect("valid restored packet");
    assert_eq!(meta_restored.src_ip, orig_dst_ip);
    assert_eq!(meta_restored.dst_ip, client_ip);
    assert_eq!(meta_restored.src_port, orig_dst_port);
    assert_eq!(meta_restored.dst_port, client_port);
    assert_eq!(ones_complement_checksum(&reply_pkt[..20], 0), 0);
}

#[test]
fn builds_and_parses_forged_ipv4_udp_dns_reply_and_ipv6_meta() {
    let server_ip = Ipv4Addr::new(1, 1, 1, 1);
    let client_ip = Ipv4Addr::new(10, 0, 0, 15);
    let payload = b"\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00";

    let pkt = build_forged_ipv4_udp_reply(server_ip, 53, client_ip, 53111, payload)
        .expect("build forged UDP packet");
    let meta = parse_ipv4_udp_meta(&pkt).expect("parse forged UDP packet");
    assert_eq!(meta.src_ip, server_ip);
    assert_eq!(meta.dst_ip, client_ip);
    assert_eq!(meta.src_port, 53);
    assert_eq!(meta.dst_port, 53111);
    assert_eq!(
        &pkt[meta.payload_offset..meta.payload_offset + meta.payload_len],
        payload
    );
    assert_eq!(ones_complement_checksum(&pkt[..20], 0), 0);

    // SelfPortGuard registration and drop cleanup
    let nat = TransparentNatTable::new(1234, 10810, 10808, 10809);
    {
        let _udp_guard = nat.register_self_udp_port(61234);
        assert!(nat.is_self_udp_port(61234));
        let _tcp_guard = nat.register_self_tcp_port(61235);
        assert!(nat.is_self_tcp_port(61235));
        assert!(nat.is_loop_or_excluded(None, client_ip, 61235, server_ip, 53));
    }
    assert!(!nat.is_self_udp_port(61234));
    assert!(!nat.is_self_tcp_port(61235));

    // IPv6 UDP 53 packet parsing
    let mut v6_pkt = vec![0u8; 48];
    v6_pkt[0] = 0x60;
    v6_pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
    v6_pkt[6] = IPPROTO_UDP;
    v6_pkt[7] = 64;
    v6_pkt[40..42].copy_from_slice(&54321u16.to_be_bytes());
    v6_pkt[42..44].copy_from_slice(&53u16.to_be_bytes());
    v6_pkt[44..46].copy_from_slice(&8u16.to_be_bytes());
    let v6_meta = parse_ipv6_transport_meta(&v6_pkt).expect("parse IPv6 UDP meta");
    assert_eq!(v6_meta.next_header, IPPROTO_UDP);
    assert_eq!(v6_meta.src_port, 54321);
    assert_eq!(v6_meta.dst_port, 53);
}

#[test]
fn builds_valid_icmpv4_port_unreachable_and_detects_ipv4_fragmentation() {
    let client_ip = Ipv4Addr::new(192, 168, 1, 25);
    let target_ip = Ipv4Addr::new(93, 184, 215, 14);
    let quic_payload = b"\xc0\x00\x00\x00\x01\x08\x01\x02\x03\x04\x05\x06\x07\x08";

    let orig_udp = build_forged_ipv4_udp_reply(client_ip, 55443, target_ip, 443, quic_payload)
        .expect("build outbound QUIC UDP packet");
    assert!(!is_ipv4_packet_fragmented(&orig_udp));

    let icmp_pkt =
        build_forged_ipv4_icmp_port_unreachable(&orig_udp).expect("build ICMPv4 Port Unreachable");
    // Total length: 20 (outer IPv4) + 8 (ICMP header) + 20 (orig IPv4) + 8 (orig UDP header) = 56 bytes
    assert_eq!(icmp_pkt.len(), 56);
    assert_eq!(icmp_pkt[0], 0x45);
    assert_eq!(icmp_pkt[9], IPPROTO_ICMP);
    assert_eq!(&icmp_pkt[12..16], &target_ip.octets());
    assert_eq!(&icmp_pkt[16..20], &client_ip.octets());
    // Outer IPv4 header checksum verifies to 0
    assert_eq!(ones_complement_checksum(&icmp_pkt[..20], 0), 0);

    // ICMPv4 Type = 3 (Dest Unreachable), Code = 3 (Port Unreachable), checksum verifies to 0
    assert_eq!(icmp_pkt[20], ICMPV4_TYPE_DEST_UNREACHABLE);
    assert_eq!(icmp_pkt[21], ICMPV4_CODE_PORT_UNREACHABLE);
    assert_eq!(ones_complement_checksum(&icmp_pkt[20..], 0), 0);
    // Embedded payload matches original IPv4 header + first 8 bytes of UDP header
    assert_eq!(&icmp_pkt[28..56], &orig_udp[..28]);

    // Fragmentation detection: More Fragments (MF = 0x2000) and non-zero fragment offset
    let mut frag_mf = orig_udp.clone();
    frag_mf[6] = 0x20;
    frag_mf[7] = 0x00;
    assert!(is_ipv4_packet_fragmented(&frag_mf));

    let mut frag_offset = orig_udp.clone();
    frag_offset[6] = 0x00;
    frag_offset[7] = 0x10;
    assert!(is_ipv4_packet_fragmented(&frag_offset));

    // Private / local IPv4 check for NetBIOS-NS 137 filtering
    assert!(is_private_or_local_ipv4(Ipv4Addr::new(192, 168, 1, 255)));
    assert!(is_private_or_local_ipv4(Ipv4Addr::new(10, 0, 0, 1)));
    assert!(is_private_or_local_ipv4(Ipv4Addr::new(169, 254, 10, 20)));
    assert!(is_private_or_local_ipv4(Ipv4Addr::new(255, 255, 255, 255)));
    assert!(!is_private_or_local_ipv4(target_ip));
}

#[test]
fn parses_ip_origdstaddr_cmsg_bytes_and_verifies_raw_udp_checksum() {
    let mut raw_sockaddr_in = [0u8; 16];
    raw_sockaddr_in[0..2].copy_from_slice(&2u16.to_ne_bytes()); // AF_INET
    raw_sockaddr_in[2..4].copy_from_slice(&8853u16.to_be_bytes());
    raw_sockaddr_in[4..8].copy_from_slice(&[198, 18, 0, 42]);

    let parsed = parse_ipv4_origdstaddr_bytes(&raw_sockaddr_in).expect("valid IP_ORIGDSTADDR");
    assert_eq!(parsed.ip(), &Ipv4Addr::new(198, 18, 0, 42));
    assert_eq!(parsed.port(), 8853);

    // Wrong family (AF_INET6 = 10) or port 0 or truncated slice must return None
    let mut bad_family = raw_sockaddr_in;
    bad_family[0..2].copy_from_slice(&10u16.to_ne_bytes());
    assert!(parse_ipv4_origdstaddr_bytes(&bad_family).is_none());
    assert!(parse_ipv4_origdstaddr_bytes(&raw_sockaddr_in[..4]).is_none());

    // Verify RFC 768 UDP pseudo-header + payload checksum on raw forged IPv4+UDP reply
    let src_ip = Ipv4Addr::new(198, 18, 0, 42);
    let dst_ip = Ipv4Addr::new(10, 200, 1, 2);
    let payload = b"TPROXY-RAW-REPLY-PAYLOAD-42";
    let raw_pkt =
        build_forged_ipv4_udp_reply(src_ip, 8853, dst_ip, 54321, payload).expect("raw pkt");
    assert_eq!(ones_complement_checksum(&raw_pkt[..20], 0), 0);
    let udp_len = (raw_pkt.len() - 20) as u32;
    let mut pseudo_sum: u32 = 0;
    let mut addr_idx = 12;
    while addr_idx < 20 {
        pseudo_sum += u16::from_be_bytes([raw_pkt[addr_idx], raw_pkt[addr_idx + 1]]) as u32;
        addr_idx += 2;
    }
    pseudo_sum += (IPPROTO_UDP as u32) + udp_len;
    assert_eq!(ones_complement_checksum(&raw_pkt[20..], pseudo_sum), 0);
}

#[test]
fn ipv6_reflection_udp_checksum_and_icmpv6_unreachable_work_cleanly() {
    let client_ip: Ipv6Addr = "2001:db8::10".parse().unwrap();
    let server_ip: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
    let client_port = 51234u16;
    let server_port = 443u16;
    let relay_port = 10810u16;

    // IPv6 + Hop-by-Hop ext (8 bytes) + TCP SYN
    let mut syn_v6 = vec![0u8; 40 + 8 + 20];
    syn_v6[0] = 0x60;
    syn_v6[4..6].copy_from_slice(&28u16.to_be_bytes());
    syn_v6[6] = 0; // Hop-by-Hop Options
    syn_v6[7] = 64;
    syn_v6[8..24].copy_from_slice(&client_ip.octets());
    syn_v6[24..40].copy_from_slice(&server_ip.octets());
    syn_v6[40] = IPPROTO_TCP;
    syn_v6[41] = 0; // 8 bytes total
    syn_v6[48..50].copy_from_slice(&client_port.to_be_bytes());
    syn_v6[50..52].copy_from_slice(&server_port.to_be_bytes());
    syn_v6[60] = 0x50;
    syn_v6[61] = TCP_FLAG_SYN;
    recompute_ipv6_and_tcp_checksums(&mut syn_v6, 48);

    let meta = parse_ipv6_tcp_meta(&syn_v6).expect("parse IPv6 TCP SYN with ext header");
    assert!(meta.is_syn_only());
    assert_eq!(meta.ip_header_len, 48);

    assert!(reflect_outbound_ipv6_to_local_relay(
        &mut syn_v6,
        relay_port
    ));
    let reflected = parse_ipv6_tcp_meta(&syn_v6).expect("reflected IPv6 TCP");
    assert_eq!(reflected.src_ip, server_ip);
    assert_eq!(reflected.dst_ip, client_ip);
    assert_eq!(reflected.src_port, client_port);
    assert_eq!(reflected.dst_port, relay_port);

    let session = NatSessionEntry {
        client_ip: IpAddr::V6(client_ip),
        client_port,
        orig_dst_ip: IpAddr::V6(server_ip),
        orig_dst_port: server_port,
        pid: 9001,
        process_name: "curl".to_string(),
        process_path: "/usr/bin/curl".to_string(),
        resolution_source: PidResolutionSource::SocketLayer,
        action: RuleAction::Direct,
        matched_rule_name: "Direct".to_string(),
        created_at: Instant::now(),
    };
    let nat = TransparentNatTable::new(1, relay_port, 10808, 10809);
    nat.insert_session(session.clone());
    assert!(nat
        .validate_relay_peer_addr(SocketAddr::new(IpAddr::V6(server_ip), client_port))
        .is_some());

    assert!(reflect_relay_reply_ipv6_to_client(&mut syn_v6, &session));
    let restored = parse_ipv6_tcp_meta(&syn_v6).expect("restored IPv6 TCP");
    assert_eq!(restored.src_ip, server_ip);
    assert_eq!(restored.dst_ip, client_ip);
    assert_eq!(restored.src_port, server_port);
    assert_eq!(restored.dst_port, client_port);

    // IPv6 UDP forged reply & ICMPv6 Port Unreachable
    let udp_pkt = build_forged_ipv6_udp_reply(client_ip, 55000, server_ip, 443, b"QUIC-V6")
        .expect("forged IPv6 UDP");
    let udp_meta = parse_ipv6_udp_meta(&udp_pkt).expect("parse IPv6 UDP");
    assert_eq!(
        &udp_pkt[udp_meta.payload_offset..udp_meta.payload_offset + udp_meta.payload_len],
        b"QUIC-V6"
    );
    let icmp6 =
        build_forged_ipv6_icmpv6_port_unreachable(&udp_pkt).expect("build ICMPv6 Port Unreachable");
    assert_eq!(icmp6[6], IPPROTO_ICMPV6);
    assert_eq!(icmp6[40], ICMPV6_TYPE_DEST_UNREACHABLE);
    assert_eq!(icmp6[41], ICMPV6_CODE_PORT_UNREACHABLE);
    let sum = ipv6_pseudo_header_sum(&icmp6, (icmp6.len() - 40) as u32, IPPROTO_ICMPV6);
    assert_eq!(ones_complement_checksum(&icmp6[40..], sum), 0);

    // IPV6_ORIGDSTADDR decoding
    let mut raw_sa6 = [0u8; 28];
    raw_sa6[0..2].copy_from_slice(&10u16.to_ne_bytes());
    raw_sa6[2..4].copy_from_slice(&8853u16.to_be_bytes());
    raw_sa6[8..24].copy_from_slice(&server_ip.octets());
    let sa6 = parse_ipv6_origdstaddr_bytes(&raw_sa6).expect("parse IPV6_ORIGDSTADDR");
    assert_eq!(*sa6.ip(), server_ip);
    assert_eq!(sa6.port(), 8853);
}

fn ipv4_header_checksum_is_valid(pkt: &[u8]) -> bool {
    ones_complement_checksum(&pkt[..IPV4_MIN_HEADER_LEN], 0) == 0
}

fn ipv4_tcp_checksum_is_valid(pkt: &[u8]) -> bool {
    let tcp_len = pkt.len() - IPV4_MIN_HEADER_LEN;
    let mut sum: u32 = 0;
    for idx in (12..20).step_by(2) {
        sum += u16::from_be_bytes([pkt[idx], pkt[idx + 1]]) as u32;
    }
    sum += IPPROTO_TCP as u32 + tcp_len as u32;
    ones_complement_checksum(&pkt[IPV4_MIN_HEADER_LEN..], sum) == 0
}

fn build_sample_ipv6_tcp_syn(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let tcp_len = TCP_MIN_HEADER_LEN + payload.len();
    let mut pkt = vec![0u8; IPV6_HEADER_LEN + tcp_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
    pkt[6] = IPPROTO_TCP;
    pkt[7] = 128;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..42].copy_from_slice(&50000u16.to_be_bytes());
    pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
    pkt[44..48].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    pkt[52] = 0x50;
    pkt[53] = TCP_FLAG_SYN;
    pkt[60..].copy_from_slice(payload);
    recompute_ipv6_and_tcp_checksums(&mut pkt, IPV6_HEADER_LEN);
    pkt
}

#[test]
fn forged_ipv4_tcp_rst_swaps_tuple_acks_isn_plus_one_and_has_valid_checksums() {
    let client = Ipv4Addr::new(192, 168, 1, 25);
    let server = Ipv4Addr::new(93, 184, 215, 14);
    let mut syn = build_sample_ipv4_tcp_syn(client, server, 50000, 443);
    syn[24..28].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
    recompute_ipv4_and_tcp_checksums(&mut syn, IPV4_MIN_HEADER_LEN);

    let rst = build_forged_ipv4_tcp_rst(&syn).expect("RST for plain SYN");
    assert_eq!(rst.len(), 40);
    assert_eq!(&rst[12..16], &server.octets());
    assert_eq!(&rst[16..20], &client.octets());
    assert_eq!(rst[9], IPPROTO_TCP);
    assert_eq!(rst[8], 64);
    assert_eq!(&rst[20..22], &443u16.to_be_bytes());
    assert_eq!(&rst[22..24], &50000u16.to_be_bytes());
    assert_eq!(&rst[24..28], &[0, 0, 0, 0]);
    // ISN 0xFFFFFFFF + 1 wraps to 0.
    assert_eq!(&rst[28..32], &0u32.to_be_bytes());
    assert_eq!(rst[33], 0x14);
    assert_eq!(&rst[34..36], &[0, 0]);
    assert!(ipv4_header_checksum_is_valid(&rst));
    assert!(ipv4_tcp_checksum_is_valid(&rst));
}

#[test]
fn forged_ipv4_tcp_rst_accounts_for_fast_open_payload() {
    let mut syn = build_sample_ipv4_tcp_syn(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(1, 1, 1, 1),
        40000,
        443,
    );
    syn.extend_from_slice(b"hello");
    let total = syn.len() as u16;
    syn[2..4].copy_from_slice(&total.to_be_bytes());
    syn[24..28].copy_from_slice(&1000u32.to_be_bytes());
    recompute_ipv4_and_tcp_checksums(&mut syn, IPV4_MIN_HEADER_LEN);

    let rst = build_forged_ipv4_tcp_rst(&syn).expect("RST for TFO SYN");
    assert_eq!(&rst[28..32], &1006u32.to_be_bytes());
}

#[test]
fn forged_ipv4_tcp_rst_rejects_non_syn_and_short_packets() {
    let syn = build_sample_ipv4_tcp_syn(
        Ipv4Addr::new(10, 0, 0, 2),
        Ipv4Addr::new(1, 1, 1, 1),
        40000,
        443,
    );
    let mut syn_ack = syn.clone();
    syn_ack[33] = TCP_FLAG_SYN | TCP_FLAG_ACK;
    assert!(build_forged_ipv4_tcp_rst(&syn_ack).is_none());
    let mut plain_ack = syn.clone();
    plain_ack[33] = TCP_FLAG_ACK;
    assert!(build_forged_ipv4_tcp_rst(&plain_ack).is_none());
    assert!(build_forged_ipv4_tcp_rst(&syn[..30]).is_none());
    assert!(build_forged_ipv4_tcp_rst(&[]).is_none());
}

#[test]
fn forged_ipv6_tcp_rst_swaps_tuple_acks_isn_plus_one_and_has_valid_checksum() {
    let client: Ipv6Addr = "fd00::25".parse().unwrap();
    let server: Ipv6Addr = "2606:4700::1111".parse().unwrap();
    let syn = build_sample_ipv6_tcp_syn(client, server, b"");
    let rst = build_forged_ipv6_tcp_rst(&syn).expect("RST for plain SYN");
    assert_eq!(rst.len(), 60);
    assert_eq!(&rst[8..24], &server.octets());
    assert_eq!(&rst[24..40], &client.octets());
    assert_eq!(rst[6], IPPROTO_TCP);
    assert_eq!(rst[7], 64);
    assert_eq!(&rst[40..42], &443u16.to_be_bytes());
    assert_eq!(&rst[42..44], &50000u16.to_be_bytes());
    assert_eq!(&rst[44..48], &[0, 0, 0, 0]);
    assert_eq!(&rst[48..52], &0x0102_0305u32.to_be_bytes());
    assert_eq!(rst[53], 0x14);
    let sum = ipv6_pseudo_header_sum(&rst, TCP_MIN_HEADER_LEN as u32, IPPROTO_TCP);
    assert_eq!(ones_complement_checksum(&rst[IPV6_HEADER_LEN..], sum), 0);

    let tfo = build_sample_ipv6_tcp_syn(client, server, b"abc");
    let rst_tfo = build_forged_ipv6_tcp_rst(&tfo).expect("RST for TFO SYN");
    assert_eq!(&rst_tfo[48..52], &0x0102_0308u32.to_be_bytes());
}

#[test]
fn forged_ipv6_tcp_rst_rejects_non_syn_and_short_packets() {
    let client: Ipv6Addr = "fd00::25".parse().unwrap();
    let server: Ipv6Addr = "2606:4700::1111".parse().unwrap();
    let mut syn_ack = build_sample_ipv6_tcp_syn(client, server, b"");
    syn_ack[53] = TCP_FLAG_SYN | TCP_FLAG_ACK;
    assert!(build_forged_ipv6_tcp_rst(&syn_ack).is_none());
    assert!(build_forged_ipv6_tcp_rst(&syn_ack[..50]).is_none());
}

#[test]
fn forged_icmp_builders_stay_silent_toward_multicast_and_broadcast() {
    let client = Ipv4Addr::new(192, 168, 1, 25);
    for dst in [
        Ipv4Addr::new(224, 0, 0, 251),
        Ipv4Addr::new(224, 0, 0, 252),
        Ipv4Addr::new(255, 255, 255, 255),
    ] {
        let udp = build_forged_ipv4_udp_reply(client, 55000, dst, 5353, b"q").expect("udp");
        assert!(build_forged_ipv4_icmp_port_unreachable(&udp).is_none());
    }
    let unicast = build_forged_ipv4_udp_reply(client, 55000, Ipv4Addr::new(8, 8, 8, 8), 853, b"q")
        .expect("udp");
    assert!(build_forged_ipv4_icmp_port_unreachable(&unicast).is_some());

    let client6: Ipv6Addr = "fd00::25".parse().unwrap();
    let mdns6: Ipv6Addr = "ff02::fb".parse().unwrap();
    let udp6 = build_forged_ipv6_udp_reply(client6, 55000, mdns6, 5353, b"q").expect("udp6");
    assert!(build_forged_ipv6_icmpv6_port_unreachable(&udp6).is_none());
    let unicast6: Ipv6Addr = "2606:4700::1111".parse().unwrap();
    let udp6u = build_forged_ipv6_udp_reply(client6, 55000, unicast6, 853, b"q").expect("udp6");
    assert!(build_forged_ipv6_icmpv6_port_unreachable(&udp6u).is_some());
}
