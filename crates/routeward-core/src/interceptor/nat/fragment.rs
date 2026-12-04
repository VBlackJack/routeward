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

use super::{
    IPPROTO_UDP, IPV4_FRAG_MORE_OR_OFFSET_MASK, IPV4_FRAG_OFFSET_MASK, IPV4_MIN_HEADER_LEN,
    IPV4_VERSION, IPV6_EXT_HEADER_DESTINATION_OPTIONS, IPV6_EXT_HEADER_FRAGMENT,
    IPV6_EXT_HEADER_HOP_BY_HOP, IPV6_EXT_HEADER_ROUTING, IPV6_FRAGMENT_HEADER_LEN,
    IPV6_FRAG_MORE_FLAG, IPV6_FRAG_OFFSET_MASK, IPV6_HEADER_LEN, IPV6_MAX_EXT_HEADERS,
    IPV6_VERSION, UDP_HEADER_LEN, UDP_PORTS_LEN,
};
use crate::config::RuleAction;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

/// Position of a packet inside a fragmented UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpFragmentKind {
    /// Fragment offset 0: carries the UDP header, so ports are known.
    First,
    /// Fragment offset > 0: carries no UDP header; ports are unknown (reported as 0).
    NonFirst,
}

/// Identifies one fragmented datagram: addresses, IP protocol and the IPv4 identification
/// (zero-extended) or IPv6 fragment identification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UdpFragmentKey {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub protocol: u8,
    pub fragment_id: u32,
}

/// Metadata of a fragmented IPv4 or IPv6 UDP packet, parsed without requiring the UDP length to
/// fit inside this fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpFragmentMeta {
    pub kind: UdpFragmentKind,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    /// Source port; 0 for [`UdpFragmentKind::NonFirst`].
    pub src_port: u16,
    /// Destination port; 0 for [`UdpFragmentKind::NonFirst`].
    pub dst_port: u16,
    pub fragment_id: u32,
    /// `true` when the fragment is known to belong to a UDP datagram. It is `false` only for an
    /// IPv6 later fragment whose fragment header announces another extension header: such a
    /// fragment may carry any protocol, so it is never dropped as an orphan.
    pub udp_confirmed: bool,
    /// Packet offset of the UDP payload for a [`UdpFragmentKind::First`] fragment whose UDP header
    /// was located; `None` otherwise.
    pub udp_payload_offset: Option<usize>,
}

impl UdpFragmentMeta {
    /// Returns the datagram key shared by every fragment of this datagram.
    pub fn key(&self) -> UdpFragmentKey {
        UdpFragmentKey {
            src_ip: self.src_ip,
            dst_ip: self.dst_ip,
            protocol: IPPROTO_UDP,
            fragment_id: self.fragment_id,
        }
    }
}

/// Action applied to every fragment of a UDP datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpFragmentVerdict {
    /// Reinject the fragment unmodified (the datagram leaves directly).
    Reinject,
    /// Discard the fragment.
    Drop,
}

/// Decides what happens to a fragmented UDP datagram whose rule evaluated to `action`.
///
/// Fragments cannot be reassembled for relaying, so a proxied or chained flow is dropped when the
/// kill switch is on (never leaked in clear) and released directly when it is off; `Direct` rules
/// pass and `Block` rules are dropped.
pub fn decide_udp_fragment_verdict(
    action: &RuleAction,
    kill_switch_enabled: bool,
) -> UdpFragmentVerdict {
    match action {
        RuleAction::Direct => UdpFragmentVerdict::Reinject,
        RuleAction::Block => UdpFragmentVerdict::Drop,
        RuleAction::Proxy { .. } | RuleAction::Chain { .. } => {
            if kill_switch_enabled {
                UdpFragmentVerdict::Drop
            } else {
                UdpFragmentVerdict::Reinject
            }
        }
    }
}

/// Detects a fragmented UDP packet (IPv4 `MF` flag or non-zero offset, IPv6 fragment header with
/// `M` flag or non-zero offset) and returns its metadata, or `None` for unfragmented or non-UDP
/// packets. Unlike [`parse_ipv4_udp_meta`](super::parse_ipv4_udp_meta), a first fragment whose UDP length exceeds the
/// fragment size is accepted: only the four port bytes of the UDP header are required.
pub fn parse_udp_fragment_meta(packet: &[u8]) -> Option<UdpFragmentMeta> {
    match packet.first()? >> 4 {
        IPV4_VERSION => parse_ipv4_udp_fragment_meta(packet),
        IPV6_VERSION => parse_ipv6_udp_fragment_meta(packet),
        _ => None,
    }
}

fn read_udp_ports(packet: &[u8], offset: usize) -> Option<(u16, u16)> {
    let ports = packet.get(offset..offset.checked_add(UDP_PORTS_LEN)?)?;
    Some((
        u16::from_be_bytes([ports[0], ports[1]]),
        u16::from_be_bytes([ports[2], ports[3]]),
    ))
}

fn parse_ipv4_udp_fragment_meta(packet: &[u8]) -> Option<UdpFragmentMeta> {
    if packet.len() < IPV4_MIN_HEADER_LEN || packet[9] != IPPROTO_UDP {
        return None;
    }
    let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
    if (frag_field & IPV4_FRAG_MORE_OR_OFFSET_MASK) == 0 {
        return None;
    }
    let ihl = ((packet[0] & 0x0F) as usize) * 4;
    if ihl < IPV4_MIN_HEADER_LEN || packet.len() < ihl {
        return None;
    }
    let src_ip = IpAddr::V4(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));
    let fragment_id = u16::from_be_bytes([packet[4], packet[5]]) as u32;
    if (frag_field & IPV4_FRAG_OFFSET_MASK) != 0 {
        return Some(UdpFragmentMeta {
            kind: UdpFragmentKind::NonFirst,
            src_ip,
            dst_ip,
            src_port: 0,
            dst_port: 0,
            fragment_id,
            udp_confirmed: true,
            udp_payload_offset: None,
        });
    }
    let (src_port, dst_port) = read_udp_ports(packet, ihl)?;
    Some(UdpFragmentMeta {
        kind: UdpFragmentKind::First,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        fragment_id,
        udp_confirmed: true,
        udp_payload_offset: Some(ihl + UDP_HEADER_LEN),
    })
}

/// Where the UDP header sits inside the first fragment of an IPv6 datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ipv6FragmentPayload {
    /// The UDP header starts at this packet offset.
    Udp(usize),
    /// The datagram carries another transport protocol.
    NotUdp,
    /// The datagram may be UDP but its header cannot be located (further extension headers that
    /// are truncated or too numerous).
    Unparseable,
}

/// Returns true for extension headers that share the generic `next header, length` layout.
fn is_ipv6_walkable_ext_header(next_header: u8) -> bool {
    matches!(
        next_header,
        IPV6_EXT_HEADER_HOP_BY_HOP | IPV6_EXT_HEADER_ROUTING | IPV6_EXT_HEADER_DESTINATION_OPTIONS
    )
}

/// Walks the extension headers that follow an IPv6 fragment header (starting at `offset` with
/// `next_header`) to find the UDP header of a first fragment.
fn locate_ipv6_fragment_udp_header(
    packet: &[u8],
    mut offset: usize,
    mut next_header: u8,
    total_len: usize,
) -> Ipv6FragmentPayload {
    for _ in 0..IPV6_MAX_EXT_HEADERS {
        if next_header == IPPROTO_UDP {
            return Ipv6FragmentPayload::Udp(offset);
        }
        if !is_ipv6_walkable_ext_header(next_header) {
            return Ipv6FragmentPayload::NotUdp;
        }
        let Some(hdr) = packet.get(offset..offset.saturating_add(2)) else {
            return Ipv6FragmentPayload::Unparseable;
        };
        next_header = hdr[0];
        offset = offset.saturating_add(((hdr[1] as usize) + 1) * 8);
        if offset > total_len {
            return Ipv6FragmentPayload::Unparseable;
        }
    }
    if next_header == IPPROTO_UDP {
        Ipv6FragmentPayload::Udp(offset)
    } else {
        Ipv6FragmentPayload::Unparseable
    }
}

fn parse_ipv6_udp_fragment_meta(packet: &[u8]) -> Option<UdpFragmentMeta> {
    if packet.len() < IPV6_HEADER_LEN {
        return None;
    }
    let total_len =
        IPV6_HEADER_LEN.checked_add(u16::from_be_bytes([packet[4], packet[5]]) as usize)?;
    if packet.len() < total_len {
        return None;
    }
    let mut src_octets = [0u8; 16];
    src_octets.copy_from_slice(&packet[8..24]);
    let mut dst_octets = [0u8; 16];
    dst_octets.copy_from_slice(&packet[24..40]);

    let mut next_header = packet[6];
    let mut offset = IPV6_HEADER_LEN;
    for _ in 0..IPV6_MAX_EXT_HEADERS {
        match next_header {
            IPV6_EXT_HEADER_HOP_BY_HOP
            | IPV6_EXT_HEADER_ROUTING
            | IPV6_EXT_HEADER_DESTINATION_OPTIONS => {
                let hdr = packet.get(offset..offset.checked_add(2)?)?;
                next_header = hdr[0];
                offset = offset.checked_add(((hdr[1] as usize) + 1) * 8)?;
                if offset > total_len {
                    return None;
                }
            }
            IPV6_EXT_HEADER_FRAGMENT => {
                let hdr = packet.get(offset..offset.checked_add(IPV6_FRAGMENT_HEADER_LEN)?)?;
                let frag_field = u16::from_be_bytes([hdr[2], hdr[3]]);
                let frag_offset = frag_field & IPV6_FRAG_OFFSET_MASK;
                let more = (frag_field & IPV6_FRAG_MORE_FLAG) != 0;
                if frag_offset == 0 && !more {
                    // An atomic fragment that the regular parser handles.
                    return None;
                }
                let payload_start = offset.checked_add(IPV6_FRAGMENT_HEADER_LEN)?;
                let payload = if frag_offset == 0 {
                    locate_ipv6_fragment_udp_header(packet, payload_start, hdr[0], total_len)
                } else if hdr[0] == IPPROTO_UDP || is_ipv6_walkable_ext_header(hdr[0]) {
                    // Later fragments carry no transport header: the next-header value of the
                    // fragment header is all that identifies the datagram.
                    Ipv6FragmentPayload::Unparseable
                } else {
                    Ipv6FragmentPayload::NotUdp
                };
                if matches!(payload, Ipv6FragmentPayload::NotUdp) {
                    return None;
                }
                let fragment_id = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
                let src_ip = IpAddr::V6(Ipv6Addr::from(src_octets));
                let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octets));
                if frag_offset != 0 {
                    return Some(UdpFragmentMeta {
                        kind: UdpFragmentKind::NonFirst,
                        src_ip,
                        dst_ip,
                        src_port: 0,
                        dst_port: 0,
                        fragment_id,
                        udp_confirmed: hdr[0] == IPPROTO_UDP,
                        udp_payload_offset: None,
                    });
                }
                // A first fragment that is detected but whose UDP header cannot be located is
                // reported with ports 0, so it is treated as unattributed (unknown-process policy
                // and kill switch apply) instead of being reinjected unevaluated.
                let (src_port, dst_port) = match payload {
                    Ipv6FragmentPayload::Udp(udp_offset) => {
                        read_udp_ports(packet, udp_offset).unwrap_or((0, 0))
                    }
                    _ => (0, 0),
                };
                let udp_payload_offset = match payload {
                    Ipv6FragmentPayload::Udp(udp_offset) if src_port != 0 || dst_port != 0 => {
                        Some(udp_offset + UDP_HEADER_LEN)
                    }
                    _ => None,
                };
                return Some(UdpFragmentMeta {
                    kind: UdpFragmentKind::First,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    fragment_id,
                    udp_confirmed: true,
                    udp_payload_offset,
                });
            }
            _ => return None,
        }
    }
    None
}

/// Returns `true` if `packet` is a fragmented IPv4 packet (`MF` bit `0x2000` set or non-zero fragment offset `0x1FFF`).
pub fn is_ipv4_packet_fragmented(packet: &[u8]) -> bool {
    if packet.len() < IPV4_MIN_HEADER_LEN || (packet[0] >> 4) != IPV4_VERSION {
        return false;
    }
    let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
    (frag_field & IPV4_FRAG_MORE_OR_OFFSET_MASK) != 0
}

/// Returns `true` if `packet` is an IPv4 or IPv6 fragment with a non-zero fragment offset, which
/// carries no transport header: its payload must never be parsed as TCP or UDP.
pub fn is_non_first_ip_fragment(packet: &[u8]) -> bool {
    match packet.first().map(|b| b >> 4) {
        Some(IPV4_VERSION) => {
            packet.len() >= IPV4_MIN_HEADER_LEN
                && (u16::from_be_bytes([packet[6], packet[7]]) & IPV4_FRAG_OFFSET_MASK) != 0
        }
        Some(IPV6_VERSION) => {
            if packet.len() < IPV6_HEADER_LEN {
                return false;
            }
            let mut next_header = packet[6];
            let mut offset = IPV6_HEADER_LEN;
            for _ in 0..IPV6_MAX_EXT_HEADERS {
                match next_header {
                    IPV6_EXT_HEADER_FRAGMENT => {
                        return packet
                            .get(offset..offset.saturating_add(IPV6_FRAGMENT_HEADER_LEN))
                            .is_some_and(|hdr| {
                                (u16::from_be_bytes([hdr[2], hdr[3]]) & IPV6_FRAG_OFFSET_MASK) != 0
                            });
                    }
                    IPV6_EXT_HEADER_HOP_BY_HOP
                    | IPV6_EXT_HEADER_ROUTING
                    | IPV6_EXT_HEADER_DESTINATION_OPTIONS => {
                        let Some(hdr) = packet.get(offset..offset.saturating_add(2)) else {
                            return false;
                        };
                        next_header = hdr[0];
                        offset = offset.saturating_add(((hdr[1] as usize) + 1) * 8);
                    }
                    _ => return false,
                }
            }
            false
        }
        _ => false,
    }
}
