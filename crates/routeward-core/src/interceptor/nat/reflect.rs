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

use super::checksum::{recompute_ipv4_and_tcp_checksums, recompute_ipv6_and_tcp_checksums};
use super::flow::NatSessionEntry;
use super::parse::{parse_ipv4_tcp_meta, parse_ipv6_tcp_meta};
use std::net::IpAddr;

/// Rewrites an outbound client TCP packet (`A:C -> B:D`) using the WinDivert `streamdump`
/// reflection technique (`B:C -> A:relay_port`) and updates RFC 1071 IPv4 and TCP checksums.
pub fn reflect_outbound_to_local_relay(packet: &mut [u8], relay_port: u16) -> bool {
    let Some(meta) = parse_ipv4_tcp_meta(packet) else {
        return false;
    };
    let ihl = meta.ip_header_len;

    let src_octets = meta.src_ip.octets();
    let dst_octets = meta.dst_ip.octets();

    // Swap IPv4 source and destination addresses (streamdump reflect technique)
    packet[12..16].copy_from_slice(&dst_octets);
    packet[16..20].copy_from_slice(&src_octets);

    // Redirect TCP destination port to the local transparent relay listener
    packet[ihl + 2..ihl + 4].copy_from_slice(&relay_port.to_be_bytes());

    recompute_ipv4_and_tcp_checksums(&mut packet[..meta.total_len], ihl);
    true
}

/// Rewrites an outbound reply packet from the local transparent relay (`A:relay_port -> B:C`)
/// back into a reflected inbound packet (`B:D -> A:C`) addressed to the original client socket,
/// updating RFC 1071 IPv4 and TCP checksums.
pub fn reflect_relay_reply_to_client(packet: &mut [u8], entry: &NatSessionEntry) -> bool {
    let (IpAddr::V4(orig_dst_ip), IpAddr::V4(client_ip)) = (entry.orig_dst_ip, entry.client_ip)
    else {
        return false;
    };
    let Some(meta) = parse_ipv4_tcp_meta(packet) else {
        return false;
    };
    let ihl = meta.ip_header_len;

    // Restore original server IPv4 as source and client IPv4 as destination
    packet[12..16].copy_from_slice(&orig_dst_ip.octets());
    packet[16..20].copy_from_slice(&client_ip.octets());

    // Restore original destination port as TCP source port and client port as destination
    packet[ihl..ihl + 2].copy_from_slice(&entry.orig_dst_port.to_be_bytes());
    packet[ihl + 2..ihl + 4].copy_from_slice(&entry.client_port.to_be_bytes());

    recompute_ipv4_and_tcp_checksums(&mut packet[..meta.total_len], ihl);
    true
}

/// Rewrites an outbound IPv6 client TCP packet (`A:C -> B:D`) using WinDivert `streamdump`
/// reflection (`B:C -> A:relay_port`) and updates the IPv6 TCP checksum.
pub fn reflect_outbound_ipv6_to_local_relay(packet: &mut [u8], relay_port: u16) -> bool {
    let Some(meta) = parse_ipv6_tcp_meta(packet) else {
        return false;
    };
    let tcp_offset = meta.ip_header_len;
    packet[8..24].copy_from_slice(&meta.dst_ip.octets());
    packet[24..40].copy_from_slice(&meta.src_ip.octets());
    packet[tcp_offset + 2..tcp_offset + 4].copy_from_slice(&relay_port.to_be_bytes());
    recompute_ipv6_and_tcp_checksums(&mut packet[..meta.total_len], tcp_offset);
    true
}

/// Rewrites an outbound IPv6 reply packet from the local transparent relay (`A:relay_port -> B:C`)
/// back into a reflected inbound packet (`B:D -> A:C`) addressed to the original client socket.
pub fn reflect_relay_reply_ipv6_to_client(packet: &mut [u8], entry: &NatSessionEntry) -> bool {
    let (IpAddr::V6(orig_dst_ip), IpAddr::V6(client_ip)) = (entry.orig_dst_ip, entry.client_ip)
    else {
        return false;
    };
    let Some(meta) = parse_ipv6_tcp_meta(packet) else {
        return false;
    };
    let tcp_offset = meta.ip_header_len;
    packet[8..24].copy_from_slice(&orig_dst_ip.octets());
    packet[24..40].copy_from_slice(&client_ip.octets());
    packet[tcp_offset..tcp_offset + 2].copy_from_slice(&entry.orig_dst_port.to_be_bytes());
    packet[tcp_offset + 2..tcp_offset + 4].copy_from_slice(&entry.client_port.to_be_bytes());
    recompute_ipv6_and_tcp_checksums(&mut packet[..meta.total_len], tcp_offset);
    true
}
