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

const IPV4_VERSION: u8 = 4;
const IPV4_MIN_HEADER_LEN: usize = 20;
const TCP_MIN_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
const IPV6_VERSION: u8 = 6;
const IPV6_HEADER_LEN: usize = 40;
const IPV6_MIN_MTU: usize = 1280;
pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;
pub const ICMPV4_TYPE_DEST_UNREACHABLE: u8 = 3;
pub const ICMPV4_CODE_PORT_UNREACHABLE: u8 = 3;
const ICMPV4_HEADER_LEN: usize = 8;
pub const ICMPV6_TYPE_DEST_UNREACHABLE: u8 = 1;
pub const ICMPV6_CODE_PORT_UNREACHABLE: u8 = 4;
const ICMPV6_HEADER_LEN: usize = 8;
const IPV4_FRAG_MORE_OR_OFFSET_MASK: u16 = 0x3FFF;
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_ACK: u8 = 0x10;
/// IPv6 Hop-by-Hop Options extension header (next-header value 0).
const IPV6_EXT_HEADER_HOP_BY_HOP: u8 = 0;
/// IPv6 Routing extension header (next-header value 43).
const IPV6_EXT_HEADER_ROUTING: u8 = 43;
/// IPv6 Destination Options extension header (next-header value 60).
const IPV6_EXT_HEADER_DESTINATION_OPTIONS: u8 = 60;
/// IPv6 Fragment extension header (next-header value 44, RFC 8200).
pub(crate) const IPV6_EXT_HEADER_FRAGMENT: u8 = 44;
/// Number of extension headers the transport-metadata parser walks before giving up.
const IPV6_TRANSPORT_META_MAX_EXT_HEADERS: usize = 6;
const IPV6_FRAGMENT_HEADER_LEN: usize = 8;
const IPV6_FRAG_OFFSET_MASK: u16 = 0xFFF8;
const IPV6_FRAG_MORE_FLAG: u16 = 0x0001;
const IPV4_FRAG_OFFSET_MASK: u16 = 0x1FFF;
/// Maximum number of IPv6 extension headers walked while looking for a fragment header.
const IPV6_MAX_EXT_HEADERS: usize = 8;
/// Bytes of the UDP header needed to read the source and destination ports.
const UDP_PORTS_LEN: usize = 4;

mod checksum;
mod flow;
mod forge;
mod fragment;
mod parse;
mod queue;
mod reflect;
mod table;

#[cfg(test)]
mod fragment_tests;
#[cfg(test)]
mod packet_tests;
#[cfg(test)]
mod queue_tests;
#[cfg(test)]
mod test_support;

pub use checksum::{
    recompute_ipv4_and_tcp_checksums, recompute_ipv4_and_udp_checksums,
    recompute_ipv6_and_tcp_checksums, recompute_ipv6_and_udp_checksums,
};
pub use flow::{
    Ipv4TcpPacketMeta, Ipv4UdpPacketMeta, Ipv6TransportPacketMeta, NatSessionEntry,
    OutboundFlowKey, PacketSourcePort, PidResolutionSource, SocketKey,
};
pub use forge::{
    build_forged_ipv4_icmp_port_unreachable, build_forged_ipv4_tcp_rst,
    build_forged_ipv4_udp_reply, build_forged_ipv6_icmpv6_port_unreachable,
    build_forged_ipv6_tcp_rst, build_forged_ipv6_udp_reply,
};
pub use fragment::{
    decide_udp_fragment_verdict, is_ipv4_packet_fragmented, is_non_first_ip_fragment,
    parse_udp_fragment_meta, UdpFragmentKey, UdpFragmentKind, UdpFragmentMeta, UdpFragmentVerdict,
};
pub use parse::{
    is_private_or_local_ipv4, parse_ipv4_origdstaddr_bytes, parse_ipv4_tcp_meta,
    parse_ipv4_udp_meta, parse_ipv6_origdstaddr_bytes, parse_ipv6_tcp_meta,
    parse_ipv6_transport_meta, parse_ipv6_udp_meta,
};
pub use queue::{
    PendingSynEntry, PendingSynOutcome, PendingSynQueue, PendingUdpEntry, PendingUdpOutcome,
    PendingUdpQueue,
};
pub use reflect::{
    reflect_outbound_ipv6_to_local_relay, reflect_outbound_to_local_relay,
    reflect_relay_reply_ipv6_to_client, reflect_relay_reply_to_client,
};
pub use table::{SelfPortGuard, TransparentNatTable};
