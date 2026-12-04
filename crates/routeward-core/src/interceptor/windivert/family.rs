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

//! Address-family adapters for the WinDivert reflection worker.
//!
//! The IPv4 and IPv6 packet metadata types expose the same operations through different builder
//! and reflection functions of `interceptor/nat/`. These traits give the worker one call per operation, so a
//! helper written once serves both families while each family keeps its own entry points.
//! Kept OS-independent under `#[cfg(any(windows, test))]` so both Linux and Windows CI exercise it.

use crate::interceptor::nat::{
    build_forged_ipv4_icmp_port_unreachable, build_forged_ipv4_udp_reply,
    build_forged_ipv6_icmpv6_port_unreachable, build_forged_ipv6_udp_reply,
    reflect_outbound_ipv6_to_local_relay, reflect_outbound_to_local_relay,
    reflect_relay_reply_ipv6_to_client, reflect_relay_reply_to_client, Ipv4TcpPacketMeta,
    Ipv4UdpPacketMeta, Ipv6TransportPacketMeta, NatSessionEntry, OutboundFlowKey, SocketKey,
    IPPROTO_TCP,
};
use crate::proxy::udp::Socks5UdpTarget;
use std::net::{IpAddr, SocketAddr};
use std::ops::Range;

/// Packet metadata that names the two endpoints of a flow.
pub(super) trait FlowMeta: Copy {
    /// `true` for the IPv6 family. The worker branches on it where the two families differ on
    /// purpose (log text, ordering, Fake-IP support).
    const IS_IPV6: bool;

    /// `(source, destination)` socket addresses of the packet.
    fn endpoints(&self) -> (SocketAddr, SocketAddr);
}

/// Metadata of an outbound TCP packet.
pub(super) trait TcpFlowMeta: FlowMeta {
    /// `true` for an initial SYN (SYN set, ACK clear).
    fn syn_only(&self) -> bool;

    /// Outbound 4-tuple key of the flow.
    fn flow_key(&self) -> OutboundFlowKey;

    /// Key of the TCP socket that sent the packet in the PID cache.
    fn tcp_socket_key(&self) -> SocketKey;

    /// Rewrites an outbound client packet so that it reaches the local transparent relay.
    fn reflect_outbound(&self, packet: &mut [u8], relay_port: u16) -> bool;

    /// Rewrites an outbound relay reply so that it reaches the original client socket.
    fn reflect_relay_reply(&self, packet: &mut [u8], session: &NatSessionEntry) -> bool;
}

/// Metadata of an outbound UDP datagram.
pub(super) trait UdpFlowMeta: FlowMeta {
    /// Byte range of the UDP payload inside the packet.
    fn payload_range(&self) -> Range<usize>;

    /// Builds an inbound reply `payload` that appears to come from the datagram destination.
    fn forged_udp_reply(&self, payload: &[u8]) -> Option<Vec<u8>>;

    /// Builds the ICMP (IPv4) or ICMPv6 (IPv6) Port Unreachable answering `packet`.
    fn forged_port_unreachable(&self, packet: &[u8]) -> Option<Vec<u8>>;

    /// SOCKS5 UDP target addressing the datagram destination.
    fn socks_target(&self) -> Socks5UdpTarget;
}

impl FlowMeta for Ipv4TcpPacketMeta {
    const IS_IPV6: bool = false;

    fn endpoints(&self) -> (SocketAddr, SocketAddr) {
        (
            SocketAddr::new(IpAddr::V4(self.src_ip), self.src_port),
            SocketAddr::new(IpAddr::V4(self.dst_ip), self.dst_port),
        )
    }
}

impl FlowMeta for Ipv4UdpPacketMeta {
    const IS_IPV6: bool = false;

    fn endpoints(&self) -> (SocketAddr, SocketAddr) {
        (
            SocketAddr::new(IpAddr::V4(self.src_ip), self.src_port),
            SocketAddr::new(IpAddr::V4(self.dst_ip), self.dst_port),
        )
    }
}

impl FlowMeta for Ipv6TransportPacketMeta {
    const IS_IPV6: bool = true;

    fn endpoints(&self) -> (SocketAddr, SocketAddr) {
        (
            SocketAddr::new(IpAddr::V6(self.src_ip), self.src_port),
            SocketAddr::new(IpAddr::V6(self.dst_ip), self.dst_port),
        )
    }
}

impl TcpFlowMeta for Ipv4TcpPacketMeta {
    fn syn_only(&self) -> bool {
        self.is_syn_only()
    }

    fn flow_key(&self) -> OutboundFlowKey {
        self.outbound_flow_key()
    }

    fn tcp_socket_key(&self) -> SocketKey {
        SocketKey::new(IPPROTO_TCP, false, self.src_port)
    }

    fn reflect_outbound(&self, packet: &mut [u8], relay_port: u16) -> bool {
        reflect_outbound_to_local_relay(packet, relay_port)
    }

    fn reflect_relay_reply(&self, packet: &mut [u8], session: &NatSessionEntry) -> bool {
        reflect_relay_reply_to_client(packet, session)
    }
}

impl TcpFlowMeta for Ipv6TransportPacketMeta {
    fn syn_only(&self) -> bool {
        self.is_syn_only()
    }

    fn flow_key(&self) -> OutboundFlowKey {
        self.outbound_flow_key()
    }

    fn tcp_socket_key(&self) -> SocketKey {
        SocketKey::new(IPPROTO_TCP, true, self.src_port)
    }

    fn reflect_outbound(&self, packet: &mut [u8], relay_port: u16) -> bool {
        reflect_outbound_ipv6_to_local_relay(packet, relay_port)
    }

    fn reflect_relay_reply(&self, packet: &mut [u8], session: &NatSessionEntry) -> bool {
        reflect_relay_reply_ipv6_to_client(packet, session)
    }
}

impl UdpFlowMeta for Ipv4UdpPacketMeta {
    fn payload_range(&self) -> Range<usize> {
        self.payload_offset..self.payload_offset + self.payload_len
    }

    fn forged_udp_reply(&self, payload: &[u8]) -> Option<Vec<u8>> {
        build_forged_ipv4_udp_reply(
            self.dst_ip,
            self.dst_port,
            self.src_ip,
            self.src_port,
            payload,
        )
    }

    fn forged_port_unreachable(&self, packet: &[u8]) -> Option<Vec<u8>> {
        build_forged_ipv4_icmp_port_unreachable(packet)
    }

    fn socks_target(&self) -> Socks5UdpTarget {
        Socks5UdpTarget::Ipv4(self.dst_ip, self.dst_port)
    }
}

impl UdpFlowMeta for Ipv6TransportPacketMeta {
    fn payload_range(&self) -> Range<usize> {
        self.payload_offset..self.payload_offset + self.payload_len
    }

    fn forged_udp_reply(&self, payload: &[u8]) -> Option<Vec<u8>> {
        build_forged_ipv6_udp_reply(
            self.dst_ip,
            self.dst_port,
            self.src_ip,
            self.src_port,
            payload,
        )
    }

    fn forged_port_unreachable(&self, packet: &[u8]) -> Option<Vec<u8>> {
        build_forged_ipv6_icmpv6_port_unreachable(packet)
    }

    fn socks_target(&self) -> Socks5UdpTarget {
        Socks5UdpTarget::Ipv6(self.dst_ip, self.dst_port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RuleAction;
    use crate::interceptor::nat::{
        parse_ipv4_tcp_meta, parse_ipv4_udp_meta, parse_ipv6_transport_meta, PidResolutionSource,
        IPPROTO_UDP,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Instant;

    const SRC_PORT: u16 = 50_000;
    const DST_PORT: u16 = 8_443;
    const RELAY_PORT: u16 = 41_000;
    const TCP_FLAG_SYN_BIT: u8 = 0x02;
    const TCP_FLAG_ACK_BIT: u8 = 0x10;
    const TCP_HEADER_LEN: usize = 20;
    const UDP_HEADER_LEN: usize = 8;
    const IPV4_HEADER_LEN: usize = 20;
    const IPV6_HEADER_LEN: usize = 40;
    const IPV4_PROTOCOL_ICMP: u8 = 1;
    const IPV6_NEXT_HEADER_ICMPV6: u8 = 58;
    const UDP_PAYLOAD: [u8; 4] = [1, 2, 3, 4];
    const IPV4_VERSION_IHL_BYTE: u8 = 0x45;
    const IPV6_VERSION_BYTE: u8 = 0x60;
    const IPV4_VERSION: u8 = 4;
    const IPV6_VERSION: u8 = 6;
    const VERSION_SHIFT: u32 = 4;
    const TTL: u8 = 64;
    const TCP_DATA_OFFSET_BYTE: u8 = 0x50;
    const IPV4_TOTAL_LEN_OFFSET: usize = 2;
    const IPV4_TTL_OFFSET: usize = 8;
    const IPV4_PROTOCOL_OFFSET: usize = 9;
    const IPV4_SRC_OFFSET: usize = 12;
    const IPV4_DST_OFFSET: usize = 16;
    const IPV4_TCP_SRC_PORT_OFFSET: usize = 20;
    const IPV4_TCP_DST_PORT_OFFSET: usize = 22;
    const IPV4_TCP_DATA_OFFSET_OFFSET: usize = 32;
    const IPV4_TCP_FLAGS_OFFSET: usize = 33;
    const IPV6_PAYLOAD_LEN_OFFSET: usize = 4;
    const IPV6_NEXT_HEADER_OFFSET: usize = 6;
    const IPV6_HOP_LIMIT_OFFSET: usize = 7;
    const IPV6_SRC_OFFSET: usize = 8;
    const IPV6_DST_OFFSET: usize = 24;
    const IPV6_TCP_SRC_PORT_OFFSET: usize = 40;
    const IPV6_TCP_DST_PORT_OFFSET: usize = 42;
    const IPV6_TCP_DATA_OFFSET_OFFSET: usize = 52;
    const IPV6_TCP_FLAGS_OFFSET: usize = 53;

    fn v4_src() -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, 5)
    }

    fn v4_dst() -> Ipv4Addr {
        Ipv4Addr::new(93, 184, 216, 34)
    }

    fn v6_src() -> Ipv6Addr {
        "2001:db8::5".parse().unwrap()
    }

    fn v6_dst() -> Ipv6Addr {
        "2001:db8:ffff::34".parse().unwrap()
    }

    fn v4_tcp_packet(flags: u8) -> Vec<u8> {
        let total = IPV4_HEADER_LEN + TCP_HEADER_LEN;
        let mut p = vec![0u8; total];
        p[0] = IPV4_VERSION_IHL_BYTE;
        p[IPV4_TOTAL_LEN_OFFSET..IPV4_TOTAL_LEN_OFFSET + 2]
            .copy_from_slice(&(total as u16).to_be_bytes());
        p[IPV4_TTL_OFFSET] = TTL;
        p[IPV4_PROTOCOL_OFFSET] = IPPROTO_TCP;
        p[IPV4_SRC_OFFSET..IPV4_SRC_OFFSET + 4].copy_from_slice(&v4_src().octets());
        p[IPV4_DST_OFFSET..IPV4_DST_OFFSET + 4].copy_from_slice(&v4_dst().octets());
        p[IPV4_TCP_SRC_PORT_OFFSET..IPV4_TCP_SRC_PORT_OFFSET + 2]
            .copy_from_slice(&SRC_PORT.to_be_bytes());
        p[IPV4_TCP_DST_PORT_OFFSET..IPV4_TCP_DST_PORT_OFFSET + 2]
            .copy_from_slice(&DST_PORT.to_be_bytes());
        p[IPV4_TCP_DATA_OFFSET_OFFSET] = TCP_DATA_OFFSET_BYTE;
        p[IPV4_TCP_FLAGS_OFFSET] = flags;
        p
    }

    fn v6_tcp_packet(flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; IPV6_HEADER_LEN + TCP_HEADER_LEN];
        p[0] = IPV6_VERSION_BYTE;
        p[IPV6_PAYLOAD_LEN_OFFSET..IPV6_PAYLOAD_LEN_OFFSET + 2]
            .copy_from_slice(&(TCP_HEADER_LEN as u16).to_be_bytes());
        p[IPV6_NEXT_HEADER_OFFSET] = IPPROTO_TCP;
        p[IPV6_HOP_LIMIT_OFFSET] = TTL;
        p[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16].copy_from_slice(&v6_src().octets());
        p[IPV6_DST_OFFSET..IPV6_DST_OFFSET + 16].copy_from_slice(&v6_dst().octets());
        p[IPV6_TCP_SRC_PORT_OFFSET..IPV6_TCP_SRC_PORT_OFFSET + 2]
            .copy_from_slice(&SRC_PORT.to_be_bytes());
        p[IPV6_TCP_DST_PORT_OFFSET..IPV6_TCP_DST_PORT_OFFSET + 2]
            .copy_from_slice(&DST_PORT.to_be_bytes());
        p[IPV6_TCP_DATA_OFFSET_OFFSET] = TCP_DATA_OFFSET_BYTE;
        p[IPV6_TCP_FLAGS_OFFSET] = flags;
        p
    }

    fn v4_udp_packet() -> Vec<u8> {
        build_forged_ipv4_udp_reply(v4_src(), SRC_PORT, v4_dst(), DST_PORT, &UDP_PAYLOAD).unwrap()
    }

    fn v6_udp_packet() -> Vec<u8> {
        build_forged_ipv6_udp_reply(v6_src(), SRC_PORT, v6_dst(), DST_PORT, &UDP_PAYLOAD).unwrap()
    }

    fn v4_tcp_meta(flags: u8) -> Ipv4TcpPacketMeta {
        parse_ipv4_tcp_meta(&v4_tcp_packet(flags)).unwrap()
    }

    fn v6_tcp_meta(flags: u8) -> Ipv6TransportPacketMeta {
        parse_ipv6_transport_meta(&v6_tcp_packet(flags)).unwrap()
    }

    fn v4_udp_meta() -> Ipv4UdpPacketMeta {
        parse_ipv4_udp_meta(&v4_udp_packet()).unwrap()
    }

    fn v6_udp_meta() -> Ipv6TransportPacketMeta {
        parse_ipv6_transport_meta(&v6_udp_packet()).unwrap()
    }

    fn session(client: IpAddr, orig_dst: IpAddr) -> NatSessionEntry {
        NatSessionEntry {
            client_ip: client,
            client_port: SRC_PORT,
            orig_dst_ip: orig_dst,
            orig_dst_port: DST_PORT,
            pid: 1,
            process_name: "app.exe".to_string(),
            process_path: "C:\\app.exe".to_string(),
            resolution_source: PidResolutionSource::SocketLayer,
            action: RuleAction::Direct,
            matched_rule_name: "test".to_string(),
            created_at: Instant::now(),
        }
    }

    #[test]
    fn endpoints_report_source_then_destination_for_both_families() {
        let (src, dst) = v4_tcp_meta(TCP_FLAG_SYN_BIT).endpoints();
        assert_eq!(src, SocketAddr::new(IpAddr::V4(v4_src()), SRC_PORT));
        assert_eq!(dst, SocketAddr::new(IpAddr::V4(v4_dst()), DST_PORT));

        let (src, dst) = v4_udp_meta().endpoints();
        assert_eq!(src, SocketAddr::new(IpAddr::V4(v4_src()), SRC_PORT));
        assert_eq!(dst, SocketAddr::new(IpAddr::V4(v4_dst()), DST_PORT));

        let (src, dst) = v6_tcp_meta(TCP_FLAG_SYN_BIT).endpoints();
        assert_eq!(src, SocketAddr::new(IpAddr::V6(v6_src()), SRC_PORT));
        assert_eq!(dst, SocketAddr::new(IpAddr::V6(v6_dst()), DST_PORT));
    }

    #[test]
    fn is_ipv6_follows_the_family() {
        const { assert!(!<Ipv4TcpPacketMeta as FlowMeta>::IS_IPV6) };
        const { assert!(!<Ipv4UdpPacketMeta as FlowMeta>::IS_IPV6) };
        const { assert!(<Ipv6TransportPacketMeta as FlowMeta>::IS_IPV6) };
    }

    #[test]
    fn syn_only_requires_syn_without_ack() {
        assert!(v4_tcp_meta(TCP_FLAG_SYN_BIT).syn_only());
        assert!(!v4_tcp_meta(TCP_FLAG_SYN_BIT | TCP_FLAG_ACK_BIT).syn_only());
        assert!(v6_tcp_meta(TCP_FLAG_SYN_BIT).syn_only());
        assert!(!v6_tcp_meta(TCP_FLAG_SYN_BIT | TCP_FLAG_ACK_BIT).syn_only());
        // An IPv6 UDP datagram is never a SYN, whatever its metadata flags say.
        let udp_with_syn_bits = Ipv6TransportPacketMeta {
            tcp_flags: TCP_FLAG_SYN_BIT,
            ..v6_udp_meta()
        };
        assert!(!udp_with_syn_bits.syn_only());
    }

    #[test]
    fn flow_key_and_socket_key_follow_the_family() {
        let key4 = v4_tcp_meta(TCP_FLAG_SYN_BIT).flow_key();
        assert_eq!(key4.local_ip, IpAddr::V4(v4_src()));
        assert_eq!(key4.remote_ip, IpAddr::V4(v4_dst()));
        assert_eq!(key4.local_port, SRC_PORT);
        assert_eq!(key4.remote_port, DST_PORT);
        let sock4 = v4_tcp_meta(TCP_FLAG_SYN_BIT).tcp_socket_key();
        assert_eq!(sock4, SocketKey::new(IPPROTO_TCP, false, SRC_PORT));

        let key6 = v6_tcp_meta(TCP_FLAG_SYN_BIT).flow_key();
        assert_eq!(key6.local_ip, IpAddr::V6(v6_src()));
        assert_eq!(key6.remote_ip, IpAddr::V6(v6_dst()));
        let sock6 = v6_tcp_meta(TCP_FLAG_SYN_BIT).tcp_socket_key();
        assert_eq!(sock6, SocketKey::new(IPPROTO_TCP, true, SRC_PORT));
    }

    #[test]
    fn reflect_outbound_points_the_packet_at_the_relay_for_both_families() {
        let mut p4 = v4_tcp_packet(TCP_FLAG_SYN_BIT);
        let m4 = v4_tcp_meta(TCP_FLAG_SYN_BIT);
        assert!(m4.reflect_outbound(&mut p4, RELAY_PORT));
        let reflected = parse_ipv4_tcp_meta(&p4).unwrap();
        assert_eq!(reflected.dst_port, RELAY_PORT);
        assert_eq!(reflected.src_ip, v4_dst());
        assert_eq!(reflected.dst_ip, v4_src());

        let mut p6 = v6_tcp_packet(TCP_FLAG_SYN_BIT);
        let m6 = v6_tcp_meta(TCP_FLAG_SYN_BIT);
        assert!(m6.reflect_outbound(&mut p6, RELAY_PORT));
        let reflected = parse_ipv6_transport_meta(&p6).unwrap();
        assert_eq!(reflected.dst_port, RELAY_PORT);
        assert_eq!(reflected.src_ip, v6_dst());
        assert_eq!(reflected.dst_ip, v6_src());
    }

    #[test]
    fn reflect_outbound_refuses_a_packet_that_is_not_tcp() {
        let m4 = v4_tcp_meta(TCP_FLAG_SYN_BIT);
        let mut udp4 = v4_udp_packet();
        assert!(!m4.reflect_outbound(&mut udp4, RELAY_PORT));
        let m6 = v6_tcp_meta(TCP_FLAG_SYN_BIT);
        let mut udp6 = v6_udp_packet();
        assert!(!m6.reflect_outbound(&mut udp6, RELAY_PORT));
    }

    #[test]
    fn reflect_relay_reply_requires_a_session_of_the_same_family() {
        // A relay reply `A:relay -> B:C` is rewritten to `orig_dst:orig_port -> client:port`.
        let mut reply4 = v4_tcp_packet(TCP_FLAG_ACK_BIT);
        let m4 = v4_tcp_meta(TCP_FLAG_ACK_BIT);
        let s4 = session(IpAddr::V4(v4_src()), IpAddr::V4(v4_dst()));
        assert!(m4.reflect_relay_reply(&mut reply4, &s4));
        let out4 = parse_ipv4_tcp_meta(&reply4).unwrap();
        assert_eq!(out4.src_port, DST_PORT);
        assert_eq!(out4.dst_port, SRC_PORT);
        let wrong_family4 = session(IpAddr::V6(v6_src()), IpAddr::V6(v6_dst()));
        assert!(!m4.reflect_relay_reply(&mut v4_tcp_packet(TCP_FLAG_ACK_BIT), &wrong_family4));

        let mut reply6 = v6_tcp_packet(TCP_FLAG_ACK_BIT);
        let m6 = v6_tcp_meta(TCP_FLAG_ACK_BIT);
        let s6 = session(IpAddr::V6(v6_src()), IpAddr::V6(v6_dst()));
        assert!(m6.reflect_relay_reply(&mut reply6, &s6));
        let out6 = parse_ipv6_transport_meta(&reply6).unwrap();
        assert_eq!(out6.src_port, DST_PORT);
        assert_eq!(out6.dst_port, SRC_PORT);
        let wrong_family6 = session(IpAddr::V4(v4_src()), IpAddr::V4(v4_dst()));
        assert!(!m6.reflect_relay_reply(&mut v6_tcp_packet(TCP_FLAG_ACK_BIT), &wrong_family6));
    }

    #[test]
    fn payload_range_covers_exactly_the_udp_payload() {
        let p4 = v4_udp_packet();
        assert_eq!(&p4[v4_udp_meta().payload_range()], &UDP_PAYLOAD);
        let p6 = v6_udp_packet();
        assert_eq!(&p6[v6_udp_meta().payload_range()], &UDP_PAYLOAD);
        assert_eq!(
            v4_udp_meta().payload_range().start,
            IPV4_HEADER_LEN + UDP_HEADER_LEN
        );
        assert_eq!(
            v6_udp_meta().payload_range().start,
            IPV6_HEADER_LEN + UDP_HEADER_LEN
        );
    }

    #[test]
    fn forged_udp_reply_comes_from_the_destination_back_to_the_source() {
        let reply4 = v4_udp_meta().forged_udp_reply(&UDP_PAYLOAD).unwrap();
        let parsed4 = parse_ipv4_udp_meta(&reply4).unwrap();
        assert_eq!(parsed4.src_ip, v4_dst());
        assert_eq!(parsed4.src_port, DST_PORT);
        assert_eq!(parsed4.dst_ip, v4_src());
        assert_eq!(parsed4.dst_port, SRC_PORT);
        assert_eq!(&reply4[parsed4.payload_offset..], &UDP_PAYLOAD);

        let reply6 = v6_udp_meta().forged_udp_reply(&UDP_PAYLOAD).unwrap();
        let parsed6 = parse_ipv6_transport_meta(&reply6).unwrap();
        assert_eq!(parsed6.next_header, IPPROTO_UDP);
        assert_eq!(parsed6.src_ip, v6_dst());
        assert_eq!(parsed6.src_port, DST_PORT);
        assert_eq!(parsed6.dst_ip, v6_src());
        assert_eq!(parsed6.dst_port, SRC_PORT);
        assert_eq!(&reply6[parsed6.payload_offset..], &UDP_PAYLOAD);
    }

    #[test]
    fn forged_port_unreachable_uses_the_icmp_protocol_of_the_family() {
        let icmp4 = v4_udp_meta()
            .forged_port_unreachable(&v4_udp_packet())
            .unwrap();
        assert_eq!(icmp4[0] >> VERSION_SHIFT, IPV4_VERSION);
        assert_eq!(icmp4[IPV4_PROTOCOL_OFFSET], IPV4_PROTOCOL_ICMP);

        let icmp6 = v6_udp_meta()
            .forged_port_unreachable(&v6_udp_packet())
            .unwrap();
        assert_eq!(icmp6[0] >> VERSION_SHIFT, IPV6_VERSION);
        assert_eq!(icmp6[IPV6_NEXT_HEADER_OFFSET], IPV6_NEXT_HEADER_ICMPV6);
    }

    #[test]
    fn socks_target_addresses_the_destination() {
        assert_eq!(
            v4_udp_meta().socks_target(),
            Socks5UdpTarget::Ipv4(v4_dst(), DST_PORT)
        );
        assert_eq!(
            v6_udp_meta().socks_target(),
            Socks5UdpTarget::Ipv6(v6_dst(), DST_PORT)
        );
    }
}
