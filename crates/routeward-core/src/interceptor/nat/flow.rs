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

use super::{IPPROTO_TCP, IPPROTO_UDP, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN};
use crate::config::RuleAction;
use serde::Deserialize;
use serde::Serialize;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::time::Instant;

/// Indicates which mechanism resolved the owning PID for an outbound TCP SYN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PidResolutionSource {
    /// Resolved via a prior `WINDIVERT_LAYER_SOCKET` event.
    SocketLayer,
    /// Resolved via `GetExtendedTcpTable`.
    TcpTableFallback,
}

impl PidResolutionSource {
    /// Returns the canonical log identifier for this resolution path.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SocketLayer => "socket_layer",
            Self::TcpTableFallback => "tcp_table_fallback",
        }
    }
}

/// Full 4-tuple key identifying an outbound IPv4 or IPv6 TCP connection from the local host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OutboundFlowKey {
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
}

/// Key of the socket-to-PID cache: a local port only identifies one socket within a transport
/// protocol and an address family, so TCP/UDP and IPv4/IPv6 sockets sharing a port number never
/// inherit each other's owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketKey {
    /// IP protocol number (`IPPROTO_TCP` or `IPPROTO_UDP`).
    pub protocol: u8,
    /// `true` for an IPv6 socket, `false` for IPv4.
    pub ipv6: bool,
    pub local_port: u16,
}

impl SocketKey {
    pub fn new(protocol: u8, ipv6: bool, local_port: u16) -> Self {
        Self {
            protocol,
            ipv6,
            local_port,
        }
    }
}

/// Active NAT redirection entry keyed by the outbound 4-tuple and indexed by the reflected relay peer tuple.
#[derive(Debug, Clone)]
pub struct NatSessionEntry {
    pub client_ip: IpAddr,
    pub client_port: u16,
    pub orig_dst_ip: IpAddr,
    pub orig_dst_port: u16,
    pub pid: u32,
    pub process_name: String,
    pub process_path: String,
    pub resolution_source: PidResolutionSource,
    pub action: RuleAction,
    pub matched_rule_name: String,
    pub created_at: Instant,
}

impl NatSessionEntry {
    /// Returns the outbound 4-tuple key `(local_ip, local_port, remote_ip, remote_port)` for this session.
    pub fn outbound_flow_key(&self) -> OutboundFlowKey {
        OutboundFlowKey {
            local_ip: self.client_ip,
            local_port: self.client_port,
            remote_ip: self.orig_dst_ip,
            remote_port: self.orig_dst_port,
        }
    }

    /// Returns the `(peer_ip, peer_port)` tuple seen by the local transparent relay after `streamdump` reflection.
    pub fn relay_peer_key(&self) -> (IpAddr, u16) {
        (self.orig_dst_ip, self.client_port)
    }
}

/// Trait exposing the source transport port and 4-tuple endpoints of a parsed L3/L4 packet metadata struct.
pub trait PacketSourcePort {
    /// Returns the packet's TCP or UDP source port.
    fn src_port(&self) -> u16;

    /// Returns `(src_ip, src_port, dst_ip, dst_port)` for logging and flow inspection.
    fn flow_endpoints(&self) -> (IpAddr, u16, IpAddr, u16);

    /// Returns the protocol, address family and source port identifying the sending socket.
    fn socket_key(&self) -> SocketKey;
}

/// Parsed IPv4 + TCP packet header metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4TcpPacketMeta {
    pub ip_header_len: usize,
    pub total_len: usize,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub tcp_flags: u8,
}

impl PacketSourcePort for Ipv4TcpPacketMeta {
    fn src_port(&self) -> u16 {
        self.src_port
    }

    fn flow_endpoints(&self) -> (IpAddr, u16, IpAddr, u16) {
        (
            IpAddr::V4(self.src_ip),
            self.src_port,
            IpAddr::V4(self.dst_ip),
            self.dst_port,
        )
    }

    fn socket_key(&self) -> SocketKey {
        SocketKey::new(IPPROTO_TCP, false, self.src_port)
    }
}

impl Ipv4TcpPacketMeta {
    /// Returns the outbound 4-tuple key `(src_ip, src_port, dst_ip, dst_port)` for this packet.
    pub fn outbound_flow_key(&self) -> OutboundFlowKey {
        OutboundFlowKey {
            local_ip: IpAddr::V4(self.src_ip),
            local_port: self.src_port,
            remote_ip: IpAddr::V4(self.dst_ip),
            remote_port: self.dst_port,
        }
    }

    /// Returns `true` if this packet is an initial TCP SYN (SYN set, ACK not set).
    pub fn is_syn_only(&self) -> bool {
        (self.tcp_flags & TCP_FLAG_SYN) != 0 && (self.tcp_flags & TCP_FLAG_ACK) == 0
    }

    /// Returns `true` if the FIN or RST flag is set.
    pub fn is_fin_or_rst(&self) -> bool {
        (self.tcp_flags & (TCP_FLAG_FIN | TCP_FLAG_RST)) != 0
    }
}

/// Parsed IPv4 + UDP packet header and payload slice metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4UdpPacketMeta {
    pub ip_header_len: usize,
    pub total_len: usize,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload_offset: usize,
    pub payload_len: usize,
}

impl PacketSourcePort for Ipv4UdpPacketMeta {
    fn src_port(&self) -> u16 {
        self.src_port
    }

    fn flow_endpoints(&self) -> (IpAddr, u16, IpAddr, u16) {
        (
            IpAddr::V4(self.src_ip),
            self.src_port,
            IpAddr::V4(self.dst_ip),
            self.dst_port,
        )
    }

    fn socket_key(&self) -> SocketKey {
        SocketKey::new(IPPROTO_UDP, false, self.src_port)
    }
}

/// Parsed IPv6 + TCP/UDP packet header and payload slice metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6TransportPacketMeta {
    pub next_header: u8,
    pub ip_header_len: usize,
    pub total_len: usize,
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload_offset: usize,
    pub payload_len: usize,
    pub tcp_flags: u8,
}

impl PacketSourcePort for Ipv6TransportPacketMeta {
    fn src_port(&self) -> u16 {
        self.src_port
    }

    fn flow_endpoints(&self) -> (IpAddr, u16, IpAddr, u16) {
        (
            IpAddr::V6(self.src_ip),
            self.src_port,
            IpAddr::V6(self.dst_ip),
            self.dst_port,
        )
    }

    fn socket_key(&self) -> SocketKey {
        SocketKey::new(self.next_header, true, self.src_port)
    }
}

impl Ipv6TransportPacketMeta {
    /// Returns the outbound 4-tuple key `(src_ip, src_port, dst_ip, dst_port)` for this packet.
    pub fn outbound_flow_key(&self) -> OutboundFlowKey {
        OutboundFlowKey {
            local_ip: IpAddr::V6(self.src_ip),
            local_port: self.src_port,
            remote_ip: IpAddr::V6(self.dst_ip),
            remote_port: self.dst_port,
        }
    }

    /// Returns `true` if this packet is an initial TCP SYN (SYN set, ACK not set).
    pub fn is_syn_only(&self) -> bool {
        self.next_header == IPPROTO_TCP
            && (self.tcp_flags & TCP_FLAG_SYN) != 0
            && (self.tcp_flags & TCP_FLAG_ACK) == 0
    }

    /// Returns `true` if the FIN or RST flag is set on a TCP packet.
    pub fn is_fin_or_rst(&self) -> bool {
        self.next_header == IPPROTO_TCP && (self.tcp_flags & (TCP_FLAG_FIN | TCP_FLAG_RST)) != 0
    }
}
