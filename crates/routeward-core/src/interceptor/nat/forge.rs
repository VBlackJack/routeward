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

use super::checksum::{
    ipv6_pseudo_header_sum, ones_complement_checksum, recompute_ipv4_and_tcp_checksums,
    recompute_ipv4_and_udp_checksums, recompute_ipv6_and_tcp_checksums,
    recompute_ipv6_and_udp_checksums,
};
use super::{
    ICMPV4_CODE_PORT_UNREACHABLE, ICMPV4_HEADER_LEN, ICMPV4_TYPE_DEST_UNREACHABLE,
    ICMPV6_CODE_PORT_UNREACHABLE, ICMPV6_HEADER_LEN, ICMPV6_TYPE_DEST_UNREACHABLE, IPPROTO_ICMP,
    IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP, IPV4_MIN_HEADER_LEN, IPV4_VERSION, IPV6_HEADER_LEN,
    IPV6_MIN_MTU, IPV6_VERSION, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
    TCP_MIN_HEADER_LEN, UDP_HEADER_LEN,
};
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

/// Builds a complete IPv4 + UDP reply packet (`src_ip:src_port -> dst_ip:dst_port`) with valid
/// RFC 1071 IPv4 header and UDP checksums for inbound injection via `WinDivertSend`.
pub fn build_forged_ipv4_udp_reply(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    udp_payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = UDP_HEADER_LEN.checked_add(udp_payload.len())?;
    let total_len = IPV4_MIN_HEADER_LEN.checked_add(udp_len)?;
    if total_len > u16::MAX as usize {
        return None;
    }

    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&[0x40, 0x00]); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = IPPROTO_UDP;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ihl = IPV4_MIN_HEADER_LEN;
    pkt[ihl..ihl + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[ihl + 2..ihl + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt[ihl + 4..ihl + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[ihl + UDP_HEADER_LEN..].copy_from_slice(udp_payload);

    recompute_ipv4_and_udp_checksums(&mut pkt, ihl);
    Some(pkt)
}

/// Builds a complete IPv6 + UDP reply packet (`src_ip:src_port -> dst_ip:dst_port`) with a valid
/// RFC 8200 IPv6 pseudo-header UDP checksum (`0x0000 -> 0xFFFF`).
pub fn build_forged_ipv6_udp_reply(
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    udp_payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = UDP_HEADER_LEN.checked_add(udp_payload.len())?;
    if udp_len > u16::MAX as usize {
        return None;
    }
    let total_len = IPV6_HEADER_LEN.checked_add(udp_len)?;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = IPPROTO_UDP;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src_ip.octets());
    pkt[24..40].copy_from_slice(&dst_ip.octets());

    let udp_offset = IPV6_HEADER_LEN;
    pkt[udp_offset..udp_offset + 2].copy_from_slice(&src_port.to_be_bytes());
    pkt[udp_offset + 2..udp_offset + 4].copy_from_slice(&dst_port.to_be_bytes());
    pkt[udp_offset + 4..udp_offset + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[udp_offset + UDP_HEADER_LEN..].copy_from_slice(udp_payload);

    recompute_ipv6_and_udp_checksums(&mut pkt, udp_offset);
    Some(pkt)
}

/// Builds a forged RFC 4443 ICMPv6 Destination Unreachable / Port Unreachable (`Type = 1`, `Code = 4`)
/// packet in response to `original_ipv6_packet`, quoting as much of the invoking packet as fits within 1280 bytes.
pub fn build_forged_ipv6_icmpv6_port_unreachable(original_ipv6_packet: &[u8]) -> Option<Vec<u8>> {
    if original_ipv6_packet.len() < IPV6_HEADER_LEN + UDP_HEADER_LEN
        || (original_ipv6_packet[0] >> 4) != IPV6_VERSION
    {
        return None;
    }
    let mut orig_src = [0u8; 16];
    orig_src.copy_from_slice(&original_ipv6_packet[8..24]);
    let mut orig_dst = [0u8; 16];
    orig_dst.copy_from_slice(&original_ipv6_packet[24..40]);
    // Never answer a multicast datagram (RFC 4443 2.4(e.3)).
    if Ipv6Addr::from(orig_dst).is_multicast() {
        return None;
    }

    let max_quoted = IPV6_MIN_MTU - IPV6_HEADER_LEN - ICMPV6_HEADER_LEN;
    let quoted_len = original_ipv6_packet.len().min(max_quoted);
    let icmp_len = ICMPV6_HEADER_LEN + quoted_len;
    let total_len = IPV6_HEADER_LEN + icmp_len;

    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
    pkt[6] = IPPROTO_ICMPV6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&orig_dst);
    pkt[24..40].copy_from_slice(&orig_src);

    let icmp_offset = IPV6_HEADER_LEN;
    pkt[icmp_offset] = ICMPV6_TYPE_DEST_UNREACHABLE;
    pkt[icmp_offset + 1] = ICMPV6_CODE_PORT_UNREACHABLE;
    pkt[icmp_offset + ICMPV6_HEADER_LEN..].copy_from_slice(&original_ipv6_packet[..quoted_len]);

    let sum = ipv6_pseudo_header_sum(&pkt, icmp_len as u32, IPPROTO_ICMPV6);
    let icmp_csum = ones_complement_checksum(&pkt[icmp_offset..], sum);
    pkt[icmp_offset + 2..icmp_offset + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(pkt)
}

/// Builds a forged RFC 792 ICMPv4 Destination Unreachable / Port Unreachable (`Type = 3`, `Code = 3`)
/// packet in response to `original_ipv4_packet`, swapping source and destination IPv4 addresses and
/// embedding the original IPv4 header plus the first 8 bytes of the transport header.
pub fn build_forged_ipv4_icmp_port_unreachable(original_ipv4_packet: &[u8]) -> Option<Vec<u8>> {
    if original_ipv4_packet.len() < IPV4_MIN_HEADER_LEN + UDP_HEADER_LEN {
        return None;
    }
    if (original_ipv4_packet[0] >> 4) != IPV4_VERSION {
        return None;
    }
    let orig_ihl = ((original_ipv4_packet[0] & 0x0F) as usize) * 4;
    if orig_ihl < IPV4_MIN_HEADER_LEN {
        return None;
    }
    let quoted_len = orig_ihl.checked_add(UDP_HEADER_LEN)?;
    if original_ipv4_packet.len() < quoted_len {
        return None;
    }

    let orig_src_ip = Ipv4Addr::new(
        original_ipv4_packet[12],
        original_ipv4_packet[13],
        original_ipv4_packet[14],
        original_ipv4_packet[15],
    );
    let orig_dst_ip = Ipv4Addr::new(
        original_ipv4_packet[16],
        original_ipv4_packet[17],
        original_ipv4_packet[18],
        original_ipv4_packet[19],
    );
    // Never answer a multicast or limited broadcast datagram (RFC 1122 3.2.2): LLMNR and mDNS stay
    // silent. A directed broadcast (for example 192.168.1.255) is not recognised: the builder has no
    // view of the local interface prefixes, so such a datagram is answered like a unicast one.
    if orig_dst_ip.is_multicast() || orig_dst_ip.is_broadcast() {
        return None;
    }

    let icmp_len = ICMPV4_HEADER_LEN.checked_add(quoted_len)?;
    let total_len = IPV4_MIN_HEADER_LEN.checked_add(icmp_len)?;
    if total_len > u16::MAX as usize {
        return None;
    }

    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&[0x40, 0x00]); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = IPPROTO_ICMP;
    pkt[12..16].copy_from_slice(&orig_dst_ip.octets());
    pkt[16..20].copy_from_slice(&orig_src_ip.octets());

    let ip_csum = ones_complement_checksum(&pkt[..IPV4_MIN_HEADER_LEN], 0);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let icmp_offset = IPV4_MIN_HEADER_LEN;
    pkt[icmp_offset] = ICMPV4_TYPE_DEST_UNREACHABLE;
    pkt[icmp_offset + 1] = ICMPV4_CODE_PORT_UNREACHABLE;
    // Bytes 2..4 = checksum (0 initially), Bytes 4..8 = unused (0)
    let inner_ip_start = icmp_offset + ICMPV4_HEADER_LEN;
    pkt[inner_ip_start..].copy_from_slice(&original_ipv4_packet[..quoted_len]);

    // Ensure the quoted inner IPv4 header (and UDP checksum if TX checksum offload left a pseudo-header seed)
    // has valid RFC 1071 checksums before computing the outer ICMPv4 checksum.
    pkt[inner_ip_start + 10] = 0;
    pkt[inner_ip_start + 11] = 0;
    let inner_ip_csum =
        ones_complement_checksum(&pkt[inner_ip_start..inner_ip_start + orig_ihl], 0);
    pkt[inner_ip_start + 10..inner_ip_start + 12].copy_from_slice(&inner_ip_csum.to_be_bytes());
    if original_ipv4_packet[9] == IPPROTO_UDP {
        let orig_total_len =
            u16::from_be_bytes([original_ipv4_packet[2], original_ipv4_packet[3]]) as usize;
        if orig_total_len >= quoted_len && original_ipv4_packet.len() >= orig_total_len {
            let mut full_copy = original_ipv4_packet[..orig_total_len].to_vec();
            recompute_ipv4_and_udp_checksums(&mut full_copy, orig_ihl);
            pkt[inner_ip_start + orig_ihl..inner_ip_start + quoted_len]
                .copy_from_slice(&full_copy[orig_ihl..quoted_len]);
        }
    }

    let icmp_csum = ones_complement_checksum(&pkt[icmp_offset..], 0);
    pkt[icmp_offset + 2..icmp_offset + 4].copy_from_slice(&icmp_csum.to_be_bytes());

    Some(pkt)
}

/// Parsed fields of a TCP SYN (without ACK) that is about to be refused with a forged RST.
struct SynToReject {
    src_port: [u8; 2],
    dst_port: [u8; 2],
    /// Acknowledgement number to put in the RST: ISN + 1 + SYN payload length (TCP Fast Open).
    ack: u32,
}

/// Validates the TCP segment starting at `tcp_offset` as a SYN without ACK/RST and extracts the fields
/// needed to answer it. `segment_len` is the TCP segment length (header plus payload).
fn parse_syn_to_reject(
    packet: &[u8],
    tcp_offset: usize,
    segment_len: usize,
) -> Option<SynToReject> {
    if segment_len < TCP_MIN_HEADER_LEN || packet.len() < tcp_offset + TCP_MIN_HEADER_LEN {
        return None;
    }
    let flags = packet[tcp_offset + 13];
    if flags & TCP_FLAG_SYN == 0 || flags & (TCP_FLAG_ACK | TCP_FLAG_RST | TCP_FLAG_FIN) != 0 {
        return None;
    }
    let data_offset = ((packet[tcp_offset + 12] >> 4) as usize) * 4;
    if data_offset < TCP_MIN_HEADER_LEN || segment_len < data_offset {
        return None;
    }
    let payload_len = (segment_len - data_offset) as u32;
    let isn = u32::from_be_bytes([
        packet[tcp_offset + 4],
        packet[tcp_offset + 5],
        packet[tcp_offset + 6],
        packet[tcp_offset + 7],
    ]);
    Some(SynToReject {
        src_port: [packet[tcp_offset], packet[tcp_offset + 1]],
        dst_port: [packet[tcp_offset + 2], packet[tcp_offset + 3]],
        ack: isn.wrapping_add(1).wrapping_add(payload_len),
    })
}

/// Writes a bare 20-byte RST|ACK TCP header answering `syn`, with the ports swapped.
fn write_rst_tcp_header(tcp: &mut [u8], syn: &SynToReject) {
    tcp[0..2].copy_from_slice(&syn.dst_port);
    tcp[2..4].copy_from_slice(&syn.src_port);
    // Sequence number 0 (bytes 4..8), acknowledging the SYN.
    tcp[8..12].copy_from_slice(&syn.ack.to_be_bytes());
    tcp[12] = ((TCP_MIN_HEADER_LEN / 4) as u8) << 4;
    tcp[13] = TCP_FLAG_RST | TCP_FLAG_ACK;
    // Window 0 (bytes 14..16), checksum filled by the caller, urgent pointer 0.
}

/// Builds a forged inbound TCP RST|ACK refusing an outbound IPv4 SYN, as a closed port would.
/// Returns `None` unless `syn_packet` is a well-formed SYN without ACK, RST or FIN.
pub fn build_forged_ipv4_tcp_rst(syn_packet: &[u8]) -> Option<Vec<u8>> {
    if syn_packet.len() < IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN
        || (syn_packet[0] >> 4) != IPV4_VERSION
        || syn_packet[9] != IPPROTO_TCP
    {
        return None;
    }
    let ihl = ((syn_packet[0] & 0x0F) as usize) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || syn_packet.len() < ihl + TCP_MIN_HEADER_LEN {
        return None;
    }
    let declared_len = u16::from_be_bytes([syn_packet[2], syn_packet[3]]) as usize;
    // A zero or oversized total length can come from offload; fall back to the captured length.
    let total_len = if declared_len >= ihl + TCP_MIN_HEADER_LEN && declared_len <= syn_packet.len()
    {
        declared_len
    } else {
        syn_packet.len()
    };
    let syn = parse_syn_to_reject(syn_packet, ihl, total_len - ihl)?;

    let out_len = IPV4_MIN_HEADER_LEN + TCP_MIN_HEADER_LEN;
    let mut pkt = vec![0u8; out_len];
    pkt[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    pkt[2..4].copy_from_slice(&(out_len as u16).to_be_bytes());
    pkt[6..8].copy_from_slice(&[0x40, 0x00]); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = IPPROTO_TCP;
    pkt[12..16].copy_from_slice(&syn_packet[16..20]);
    pkt[16..20].copy_from_slice(&syn_packet[12..16]);
    write_rst_tcp_header(&mut pkt[IPV4_MIN_HEADER_LEN..], &syn);
    recompute_ipv4_and_tcp_checksums(&mut pkt, IPV4_MIN_HEADER_LEN);
    Some(pkt)
}

/// Builds a forged inbound TCP RST|ACK refusing an outbound IPv6 SYN (no extension headers).
/// Returns `None` unless `syn_packet` is a well-formed SYN without ACK, RST or FIN.
pub fn build_forged_ipv6_tcp_rst(syn_packet: &[u8]) -> Option<Vec<u8>> {
    if syn_packet.len() < IPV6_HEADER_LEN + TCP_MIN_HEADER_LEN
        || (syn_packet[0] >> 4) != IPV6_VERSION
        || syn_packet[6] != IPPROTO_TCP
    {
        return None;
    }
    let declared_len = u16::from_be_bytes([syn_packet[4], syn_packet[5]]) as usize;
    let segment_len = if declared_len >= TCP_MIN_HEADER_LEN
        && IPV6_HEADER_LEN + declared_len <= syn_packet.len()
    {
        declared_len
    } else {
        syn_packet.len() - IPV6_HEADER_LEN
    };
    let syn = parse_syn_to_reject(syn_packet, IPV6_HEADER_LEN, segment_len)?;

    let out_len = IPV6_HEADER_LEN + TCP_MIN_HEADER_LEN;
    let mut pkt = vec![0u8; out_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(TCP_MIN_HEADER_LEN as u16).to_be_bytes());
    pkt[6] = IPPROTO_TCP;
    pkt[7] = 64; // Hop limit
    pkt[8..24].copy_from_slice(&syn_packet[24..40]);
    pkt[24..40].copy_from_slice(&syn_packet[8..24]);
    write_rst_tcp_header(&mut pkt[IPV6_HEADER_LEN..], &syn);
    recompute_ipv6_and_tcp_checksums(&mut pkt, IPV6_HEADER_LEN);
    Some(pkt)
}
