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

use super::{IPPROTO_TCP, IPPROTO_UDP};

/// Computes and writes RFC 1071 IPv4 header and UDP datagram checksums in place.
pub fn recompute_ipv4_and_udp_checksums(packet: &mut [u8], ihl: usize) {
    packet[10] = 0;
    packet[11] = 0;
    let ip_csum = ones_complement_checksum(&packet[..ihl], 0);
    packet[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    let udp_len = packet.len() - ihl;
    packet[ihl + 6] = 0;
    packet[ihl + 7] = 0;

    let mut sum: u32 = 0;
    let mut addr_idx = 12;
    while addr_idx < 20 {
        sum += u16::from_be_bytes([packet[addr_idx], packet[addr_idx + 1]]) as u32;
        addr_idx += 2;
    }
    sum += IPPROTO_UDP as u32;
    sum += udp_len as u32;

    let mut udp_csum = ones_complement_checksum(&packet[ihl..], sum);
    if udp_csum == 0 {
        udp_csum = 0xFFFF;
    }
    packet[ihl + 6..ihl + 8].copy_from_slice(&udp_csum.to_be_bytes());
}

pub(super) fn ipv6_pseudo_header_sum(packet: &[u8], upper_layer_len: u32, next_header: u8) -> u32 {
    let mut sum: u32 = 0;
    let mut idx = 8;
    while idx < 40 {
        sum += u16::from_be_bytes([packet[idx], packet[idx + 1]]) as u32;
        idx += 2;
    }
    sum += upper_layer_len >> 16;
    sum += upper_layer_len & 0xFFFF;
    sum += next_header as u32;
    sum
}

/// Computes and writes RFC 8200 / RFC 9293 IPv6 pseudo-header TCP checksum in place.
pub fn recompute_ipv6_and_tcp_checksums(packet: &mut [u8], tcp_offset: usize) {
    let tcp_len = packet.len() - tcp_offset;
    packet[tcp_offset + 16] = 0;
    packet[tcp_offset + 17] = 0;
    let sum = ipv6_pseudo_header_sum(packet, tcp_len as u32, IPPROTO_TCP);
    let tcp_csum = ones_complement_checksum(&packet[tcp_offset..], sum);
    packet[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&tcp_csum.to_be_bytes());
}

/// Computes and writes RFC 8200 IPv6 pseudo-header UDP checksum (`0x0000 -> 0xFFFF`) in place.
pub fn recompute_ipv6_and_udp_checksums(packet: &mut [u8], udp_offset: usize) {
    let udp_len = packet.len() - udp_offset;
    packet[udp_offset + 6] = 0;
    packet[udp_offset + 7] = 0;
    let sum = ipv6_pseudo_header_sum(packet, udp_len as u32, IPPROTO_UDP);
    let mut udp_csum = ones_complement_checksum(&packet[udp_offset..], sum);
    if udp_csum == 0 {
        udp_csum = 0xFFFF;
    }
    packet[udp_offset + 6..udp_offset + 8].copy_from_slice(&udp_csum.to_be_bytes());
}

/// Computes and writes RFC 1071 IPv4 header and TCP segment checksums in place.
pub fn recompute_ipv4_and_tcp_checksums(packet: &mut [u8], ihl: usize) {
    // 1. IPv4 header checksum
    packet[10] = 0;
    packet[11] = 0;
    let ip_csum = ones_complement_checksum(&packet[..ihl], 0);
    packet[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // 2. TCP checksum (with IPv4 pseudo-header)
    let tcp_len = packet.len() - ihl;
    packet[ihl + 16] = 0;
    packet[ihl + 17] = 0;

    let mut sum: u32 = 0;
    let mut addr_idx = 12;
    while addr_idx < 20 {
        sum += u16::from_be_bytes([packet[addr_idx], packet[addr_idx + 1]]) as u32;
        addr_idx += 2;
    }
    sum += IPPROTO_TCP as u32;
    sum += tcp_len as u32;

    let tcp_csum = ones_complement_checksum(&packet[ihl..], sum);
    packet[ihl + 16..ihl + 18].copy_from_slice(&tcp_csum.to_be_bytes());
}

pub(super) fn ones_complement_checksum(bytes: &[u8], initial_sum: u32) -> u16 {
    let mut sum = initial_sum;
    let mut idx = 0;
    while idx + 1 < bytes.len() {
        sum += u16::from_be_bytes([bytes[idx], bytes[idx + 1]]) as u32;
        idx += 2;
    }
    if idx < bytes.len() {
        sum += u16::from_be_bytes([bytes[idx], 0]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
