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

use super::flow::{Ipv4TcpPacketMeta, Ipv4UdpPacketMeta, Ipv6TransportPacketMeta};
use super::{
    IPPROTO_TCP, IPPROTO_UDP, IPV4_MIN_HEADER_LEN, IPV4_VERSION,
    IPV6_EXT_HEADER_DESTINATION_OPTIONS, IPV6_EXT_HEADER_FRAGMENT, IPV6_EXT_HEADER_HOP_BY_HOP,
    IPV6_EXT_HEADER_ROUTING, IPV6_FRAGMENT_HEADER_LEN, IPV6_FRAG_OFFSET_MASK, IPV6_HEADER_LEN,
    IPV6_TRANSPORT_META_MAX_EXT_HEADERS, IPV6_VERSION, TCP_MIN_HEADER_LEN, UDP_HEADER_LEN,
};
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddrV4;
use std::net::SocketAddrV6;

/// Parses an IPv4 + TCP packet buffer and returns its 5-tuple and TCP flags.
pub fn parse_ipv4_tcp_meta(packet: &[u8]) -> Option<Ipv4TcpPacketMeta> {
    if packet.len() < IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN {
        return None;
    }
    let version = packet[0] >> 4;
    if version != IPV4_VERSION {
        return None;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || packet.len() < ihl + TCP_MIN_HEADER_LEN {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl + TCP_MIN_HEADER_LEN || total_len > packet.len() {
        return None;
    }
    if packet[9] != IPPROTO_TCP {
        return None;
    }

    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    let tcp_flags = packet[ihl + 13];

    Some(Ipv4TcpPacketMeta {
        ip_header_len: ihl,
        total_len,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        tcp_flags,
    })
}

/// Parses an IPv4 + UDP packet buffer and returns its 5-tuple and UDP payload slice bounds.
pub fn parse_ipv4_udp_meta(packet: &[u8]) -> Option<Ipv4UdpPacketMeta> {
    if packet.len() < IPV4_MIN_HEADER_LEN + UDP_HEADER_LEN {
        return None;
    }
    let version = packet[0] >> 4;
    if version != IPV4_VERSION {
        return None;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || packet.len() < ihl + UDP_HEADER_LEN {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl + UDP_HEADER_LEN || total_len > packet.len() {
        return None;
    }
    if packet[9] != IPPROTO_UDP {
        return None;
    }

    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let src_port = u16::from_be_bytes([packet[ihl], packet[ihl + 1]]);
    let dst_port = u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]]);
    let udp_len = u16::from_be_bytes([packet[ihl + 4], packet[ihl + 5]]) as usize;
    if udp_len < UDP_HEADER_LEN || ihl + udp_len > total_len {
        return None;
    }

    Some(Ipv4UdpPacketMeta {
        ip_header_len: ihl,
        total_len,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        payload_offset: ihl + UDP_HEADER_LEN,
        payload_len: udp_len - UDP_HEADER_LEN,
    })
}

/// Parses an IPv6 packet with a TCP or UDP transport header, skipping standard IPv6 extension headers.
pub fn parse_ipv6_transport_meta(packet: &[u8]) -> Option<Ipv6TransportPacketMeta> {
    if packet.len() < IPV6_HEADER_LEN + UDP_HEADER_LEN {
        return None;
    }
    if (packet[0] >> 4) != IPV6_VERSION {
        return None;
    }

    let ipv6_payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let total_len = IPV6_HEADER_LEN.checked_add(ipv6_payload_len)?;
    if packet.len() < total_len {
        return None;
    }

    let mut src_octets = [0u8; 16];
    src_octets.copy_from_slice(&packet[8..24]);
    let mut dst_octets = [0u8; 16];
    dst_octets.copy_from_slice(&packet[24..40]);

    let mut next_header = packet[6];
    let mut offset = IPV6_HEADER_LEN;

    // Walk up to IPV6_TRANSPORT_META_MAX_EXT_HEADERS standard IPv6 extension headers
    // (Hop-by-Hop=0, Routing=43, Fragment=44, DestOpts=60)
    for _ in 0..IPV6_TRANSPORT_META_MAX_EXT_HEADERS {
        match next_header {
            IPPROTO_TCP => {
                if total_len < offset + TCP_MIN_HEADER_LEN {
                    return None;
                }
                let data_offset = ((packet[offset + 12] >> 4) as usize) * 4;
                if data_offset < TCP_MIN_HEADER_LEN || offset + data_offset > total_len {
                    return None;
                }
                let src_port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
                let dst_port = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                let tcp_flags = packet[offset + 13];
                let payload_offset = offset + data_offset;
                let payload_len = total_len - payload_offset;
                return Some(Ipv6TransportPacketMeta {
                    next_header,
                    ip_header_len: offset,
                    total_len,
                    src_ip: Ipv6Addr::from(src_octets),
                    dst_ip: Ipv6Addr::from(dst_octets),
                    src_port,
                    dst_port,
                    payload_offset,
                    payload_len,
                    tcp_flags,
                });
            }
            IPPROTO_UDP => {
                if total_len < offset + UDP_HEADER_LEN {
                    return None;
                }
                let src_port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
                let dst_port = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                let udp_len = u16::from_be_bytes([packet[offset + 4], packet[offset + 5]]) as usize;
                if udp_len < UDP_HEADER_LEN || offset + udp_len > total_len {
                    return None;
                }
                let payload_offset = offset + UDP_HEADER_LEN;
                let payload_len = udp_len - UDP_HEADER_LEN;
                return Some(Ipv6TransportPacketMeta {
                    next_header,
                    ip_header_len: offset,
                    total_len,
                    src_ip: Ipv6Addr::from(src_octets),
                    dst_ip: Ipv6Addr::from(dst_octets),
                    src_port,
                    dst_port,
                    payload_offset,
                    payload_len,
                    tcp_flags: 0,
                });
            }
            IPV6_EXT_HEADER_HOP_BY_HOP
            | IPV6_EXT_HEADER_ROUTING
            | IPV6_EXT_HEADER_DESTINATION_OPTIONS => {
                let hdr = packet.get(offset..offset + 2)?;
                let ext_len = ((hdr[1] as usize) + 1) * 8;
                next_header = hdr[0];
                offset = offset.checked_add(ext_len)?;
                if offset > total_len {
                    return None;
                }
            }
            IPV6_EXT_HEADER_FRAGMENT => {
                let hdr = packet.get(offset..offset + IPV6_FRAGMENT_HEADER_LEN)?;
                let frag_offset = u16::from_be_bytes([hdr[2], hdr[3]]) & IPV6_FRAG_OFFSET_MASK;
                if frag_offset != 0 {
                    return None;
                }
                next_header = hdr[0];
                offset = offset.checked_add(IPV6_FRAGMENT_HEADER_LEN)?;
                if offset > total_len {
                    return None;
                }
            }
            _ => return None,
        }
    }

    None
}

/// Parses an IPv6 + TCP packet buffer and returns its metadata.
pub fn parse_ipv6_tcp_meta(packet: &[u8]) -> Option<Ipv6TransportPacketMeta> {
    let meta = parse_ipv6_transport_meta(packet)?;
    (meta.next_header == IPPROTO_TCP).then_some(meta)
}

/// Parses an IPv6 + UDP packet buffer and returns its metadata.
pub fn parse_ipv6_udp_meta(packet: &[u8]) -> Option<Ipv6TransportPacketMeta> {
    let meta = parse_ipv6_transport_meta(packet)?;
    (meta.next_header == IPPROTO_UDP).then_some(meta)
}

/// Returns `true` if `ip` is a local, RFC 1918 private, link-local, multicast, or broadcast IPv4 address
/// (used to restrict NetBIOS-NS `UDP 137` to local networks and block public IP destinations).
pub fn is_private_or_local_ipv4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
}

/// Parses a raw 8-byte (or 16-byte) `sockaddr_in` payload from a Linux `IP_ORIGDSTADDR` (`SOL_IP`, `20`)
/// ancillary control message (`CMSG_DATA`) into `SocketAddrV4`.
pub fn parse_ipv4_origdstaddr_bytes(cmsg_data: &[u8]) -> Option<SocketAddrV4> {
    if cmsg_data.len() < 8 {
        return None;
    }
    let family = u16::from_ne_bytes([cmsg_data[0], cmsg_data[1]]);
    if family != 2 {
        return None;
    }
    let port = u16::from_be_bytes([cmsg_data[2], cmsg_data[3]]);
    if port == 0 {
        return None;
    }
    let ip = Ipv4Addr::new(cmsg_data[4], cmsg_data[5], cmsg_data[6], cmsg_data[7]);
    Some(SocketAddrV4::new(ip, port))
}

/// Parses a raw 28-byte Linux `sockaddr_in6` payload from an `IPV6_ORIGDSTADDR` (`SOL_IPV6`, `74`)
/// ancillary control message (`CMSG_DATA`) into `SocketAddrV6`.
pub fn parse_ipv6_origdstaddr_bytes(cmsg_data: &[u8]) -> Option<SocketAddrV6> {
    if cmsg_data.len() < 28 {
        return None;
    }
    let family = u16::from_ne_bytes([cmsg_data[0], cmsg_data[1]]);
    if family != 10 {
        return None;
    }
    let port = u16::from_be_bytes([cmsg_data[2], cmsg_data[3]]);
    if port == 0 {
        return None;
    }
    let flowinfo = u32::from_ne_bytes([cmsg_data[4], cmsg_data[5], cmsg_data[6], cmsg_data[7]]);
    let mut addr_bytes = [0u8; 16];
    addr_bytes.copy_from_slice(&cmsg_data[8..24]);
    let scope_id = u32::from_ne_bytes([cmsg_data[24], cmsg_data[25], cmsg_data[26], cmsg_data[27]]);
    Some(SocketAddrV6::new(
        Ipv6Addr::from(addr_bytes),
        port,
        flowinfo,
        scope_id,
    ))
}
