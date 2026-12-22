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

//! Behavior pins for the WinDivert worker. A fake `WinDivertApi` records every injected packet in a
//! thread-local, so the dispatch functions and the network loop body run without the driver.
//!
//! Every test uses its own source port: the ICMP rate limiter is process-global and keyed on the
//! 4-tuple. Fallback process identities are seeded right before use because they expire quickly.

use super::*;
use crate::config::{
    PortRange, ProfileConfig, RoutingRule, SystemConstants, TransportProtocol as Proto,
};
use crate::interceptor::dns_server_exempt::DnsProto;
use crate::interceptor::nat::{
    parse_ipv4_tcp_meta, parse_ipv4_udp_meta, parse_ipv6_tcp_meta, parse_ipv6_udp_meta,
    OutboundFlowKey, PacketSourcePort, SocketKey, ICMPV4_CODE_PORT_UNREACHABLE,
    ICMPV4_TYPE_DEST_UNREACHABLE, ICMPV6_CODE_PORT_UNREACHABLE, ICMPV6_TYPE_DEST_UNREACHABLE,
    IPPROTO_ICMP, IPPROTO_ICMPV6,
};
use crate::interceptor::policy::UNKNOWN_PROCESS_KILL_SWITCH_RULE_NAME;
use crate::telemetry::BlockReason;
use std::cell::{Cell, RefCell};
use std::net::{Ipv4Addr, Ipv6Addr};

// ---------------------------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------------------------

/// Fake network handle handed to the worker (never dereferenced).
const FAKE_HANDLE: usize = 1;

/// Handle a live reload publishes in the shared slot.
const RELOADED_HANDLE: usize = FAKE_HANDLE + 1;

const TCP_FLAG_SYN_BIT: u8 = 0x02;
const TCP_FLAG_ACK_BIT: u8 = 0x10;
const TCP_FLAG_RST_BIT: u8 = 0x04;

const DNS_PORT: u16 = 53;
const DOT_PORT: u16 = 853;
const HTTPS_PORT: u16 = 443;
const HTTP_PORT: u16 = 80;
const VOIP_PORT: u16 = 9999;

/// Process names of the rules installed by [`Fixture::new`].
const PROC_VOIP: &str = "voip.exe";
const PROC_PLAIN: &str = "plain.exe";
const PROC_BLOCKED: &str = "blockme.exe";
const PROC_DNS_SERVER: &str = "dns.exe";

/// Fake PIDs: odd numbers are never a real Windows PID, and none is this process.
const PID_VOIP: u32 = 4_000_001;
const PID_PLAIN: u32 = 4_000_003;
const PID_BLOCKED: u32 = 4_000_005;
const PID_DNS_SERVER: u32 = 4_000_007;

const RULE_VOIP_NAME: &str = "VoIP via proxy";
const RULE_PLAIN_NAME: &str = "Plain direct";
const RULE_BLOCKED_NAME: &str = "Block me";
const RULE_DNS_BLOCK_NAME: &str = "Block the DNS server";
const RULE_DOMAIN_NAME: &str = "Domain rule";
const LOCAL_RESOLVER_RULE_NAME: &str = "DNS:LocalResolver";

const CLIENT_V4: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 25);
const CLIENT_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x25);
const PUBLIC_V4: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const PUBLIC_V6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 0x25);
const LINK_LOCAL_V6_PEER: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
const LINK_LOCAL_V6_CLIENT: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
const LINK_LOCAL_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 1, 1);
const MULTICAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
const MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);

const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const TCP_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;
const IPV6_VERSION_BYTE: u8 = 0x60;
const IPV4_VERSION_IHL_BYTE: u8 = 0x45;
const TTL: u8 = 64;
const TCP_DATA_OFFSET_BYTE: u8 = 0x50;
const IPV6_FRAGMENT_NEXT_HEADER: u8 = 44;

// ---------------------------------------------------------------------------------------------
// Fake WinDivertApi
// ---------------------------------------------------------------------------------------------

/// One packet handed to the fake `WinDivertSend`.
#[derive(Clone)]
struct SentPacket {
    /// Network handle the packet was injected on.
    handle: usize,
    bytes: Vec<u8>,
    outbound: bool,
    impostor: bool,
}

thread_local! {
    static SENT: RefCell<Vec<SentPacket>> = const { RefCell::new(Vec::new()) };
    /// When set, the fake `WinDivertSend` records nothing and reports a failure.
    static SEND_FAILS: Cell<bool> = const { Cell::new(false) };
}

/// Makes every fake send fail until dropped, so a failing test cannot leak the mode to the next
/// test that runs on the same thread.
struct SendFailsGuard;

impl SendFailsGuard {
    fn new() -> Self {
        SEND_FAILS.with(|fails| fails.set(true));
        Self
    }
}

impl Drop for SendFailsGuard {
    fn drop(&mut self) {
        SEND_FAILS.with(|fails| fails.set(false));
    }
}

fn take_sent() -> Vec<SentPacket> {
    SENT.with(|sent| std::mem::take(&mut *sent.borrow_mut()))
}

unsafe extern "system" fn fake_open(
    _filter: *const c_char,
    _layer: u32,
    _priority: i16,
    _flags: u64,
) -> *mut c_void {
    panic!("WinDivertOpen must not be called by the worker under test");
}

unsafe extern "system" fn fake_recv(
    _handle: *mut c_void,
    _packet: *mut c_void,
    _packet_len: u32,
    _recv_len: *mut u32,
    _addr: *mut WinDivertAddress,
) -> i32 {
    panic!("WinDivertRecv must not be called by the packet handler under test");
}

unsafe extern "system" fn fake_send(
    handle: *mut c_void,
    packet: *const c_void,
    packet_len: u32,
    send_len: *mut u32,
    addr: *const WinDivertAddress,
) -> i32 {
    if SEND_FAILS.with(Cell::get) {
        return 0;
    }
    let bytes = std::slice::from_raw_parts(packet as *const u8, packet_len as usize).to_vec();
    let addr = *addr;
    SENT.with(|sent| {
        sent.borrow_mut().push(SentPacket {
            handle: handle as usize,
            bytes,
            outbound: addr.is_outbound(),
            impostor: (addr.flags_bitfield & BIT_IMPOSTOR) != 0,
        })
    });
    if !send_len.is_null() {
        *send_len = packet_len;
    }
    1
}

unsafe extern "system" fn fake_shutdown(_handle: *mut c_void, _how: u32) -> i32 {
    panic!("WinDivertShutdown must not be called by the worker under test");
}

unsafe extern "system" fn fake_close(_handle: *mut c_void) -> i32 {
    panic!("WinDivertClose must not be called by the worker under test");
}

unsafe extern "system" fn fake_calc_checksums(
    _packet: *mut c_void,
    _packet_len: u32,
    _addr: *mut WinDivertAddress,
    _flags: u64,
) -> i32 {
    1
}

fn fake_api() -> WinDivertApi {
    WinDivertApi {
        open: fake_open,
        recv: fake_recv,
        send: fake_send,
        shutdown: fake_shutdown,
        close: fake_close,
        calc_checksums: fake_calc_checksums,
    }
}

// ---------------------------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------------------------

fn rule(
    id: &str,
    name: &str,
    priority: i32,
    process: &str,
    action: RuleAction,
    domains: &[&str],
) -> RoutingRule {
    RoutingRule {
        id: id.to_string(),
        name: name.to_string(),
        enabled: true,
        priority,
        process_patterns: vec![process.to_string()],
        domain_patterns: domains.iter().map(|d| d.to_string()).collect(),
        ip_cidrs: vec![],
        port_ranges: Vec::<PortRange>::new(),
        protocol: Proto::Any,
        action,
        expires_at: None,
    }
}

fn base_rules() -> Vec<RoutingRule> {
    vec![
        rule(
            "rule-voip-proxy",
            RULE_VOIP_NAME,
            1,
            PROC_VOIP,
            RuleAction::Proxy {
                target_id: "proxy-1".to_string(),
            },
            &[],
        ),
        rule(
            "rule-plain-direct",
            RULE_PLAIN_NAME,
            2,
            PROC_PLAIN,
            RuleAction::Direct,
            &[],
        ),
        rule(
            "rule-blocked",
            RULE_BLOCKED_NAME,
            3,
            PROC_BLOCKED,
            RuleAction::Block,
            &[],
        ),
    ]
}

/// Controller with deterministic policy flags (all optional policies off, no kill switch, unknown
/// process = Direct); a test opts into what it needs through `configure`.
struct Fixture {
    ctrl: RouteWardController,
    api: WinDivertApi,
    shared_net_handle: Arc<AtomicUsize>,
    active: Arc<AtomicBool>,
    runtime: tokio::runtime::Runtime,
    syn_queue: PendingSynQueue<(Vec<u8>, WinDivertAddress)>,
    syn_v6_queue: PendingSynQueue<(Vec<u8>, WinDivertAddress), Ipv6TransportPacketMeta>,
    udp_queue: PendingUdpQueue<(Vec<u8>, WinDivertAddress)>,
    udp_v6_queue: PendingUdpQueue<(Vec<u8>, WinDivertAddress), Ipv6TransportPacketMeta>,
    /// Context of the network loop body; it shares every handle above with the fixture.
    ctx: NetLoopCtx,
}

impl Fixture {
    fn new(configure: impl FnOnce(&mut ProfileConfig)) -> Self {
        take_sent();
        let constants = SystemConstants::load_embedded().expect("SystemConstants");
        let mut profile = ProfileConfig::load_embedded_default().expect("ProfileConfig");
        profile.enable_logging = false;
        profile.default_action = RuleAction::Block;
        profile.rules = base_rules();
        profile.security_policy.kill_switch_enabled = false;
        profile.security_policy.block_encrypted_dns_bypass = false;
        profile.security_policy.block_quic_udp_443 = false;
        profile.security_policy.unknown_process_action = RuleAction::Direct;
        configure(&mut profile);
        let ctrl = RouteWardController::new(constants, profile, "en");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime");
        let shared_net_handle = Arc::new(AtomicUsize::new(FAKE_HANDLE));
        let active = Arc::new(AtomicBool::new(true));
        let syn_queue = PendingSynQueue::new();
        let syn_v6_queue = PendingSynQueue::new();
        let udp_queue = PendingUdpQueue::new(UDP_QUEUE_CAPACITY);
        let udp_v6_queue = PendingUdpQueue::new(UDP_QUEUE_CAPACITY);
        let ctx = NetLoopCtx {
            ctrl_net: ctrl.clone(),
            api: fake_api(),
            handle: FAKE_HANDLE as *mut c_void,
            shared_net_handle: Arc::clone(&shared_net_handle),
            active_net: Arc::clone(&active),
            rt_handle: runtime.handle().clone(),
            syn_queue_producer: syn_queue.clone(),
            syn_v6_queue_producer: syn_v6_queue.clone(),
            udp_queue_producer: udp_queue.clone(),
            udp_v6_queue_producer: udp_v6_queue.clone(),
            ports: super::super::decision::NetworkPorts::from_constants(&ctrl.constants),
            relay_port: ctrl.nat_table.transparent_relay_port(),
        };
        Self {
            ctrl,
            api: fake_api(),
            shared_net_handle,
            active,
            runtime,
            syn_queue,
            syn_v6_queue,
            udp_queue,
            udp_v6_queue,
            ctx,
        }
    }

    /// Feeds one captured outbound packet to the network loop body.
    fn run(&self, packet: &mut [u8]) {
        let addr = outbound_addr();
        WinDivertInterceptor::handle_network_packet(&self.ctx, packet, &addr);
    }

    /// Records the owner of a local UDP port, as the socket layer does.
    fn own_udp_port(&self, ipv6: bool, port: u16, pid: u32) {
        self.ctrl
            .nat_table
            .record_socket_event(SocketKey::new(IPPROTO_UDP, ipv6, port), pid);
    }

    fn handle(&self) -> *mut c_void {
        FAKE_HANDLE as *mut c_void
    }

    /// Simulates a live reload: the shared handle moves on while the loop context keeps the handle
    /// it was started with.
    fn simulate_handle_reload(&self) {
        self.shared_net_handle
            .store(RELOADED_HANDLE, Ordering::Release);
    }

    fn relay_port(&self) -> u16 {
        self.ctrl.nat_table.transparent_relay_port()
    }

    /// Seeds the fallback identity of `pid` and returns it as a socket-layer resolution.
    fn resolved(&self, name: &str, pid: u32) -> Option<(u32, PidResolutionSource)> {
        self.ctrl
            .process_resolver
            .resolve_by_pid_with_fallback(pid, name);
        Some((pid, PidResolutionSource::SocketLayer))
    }

    fn voip(&self) -> Option<(u32, PidResolutionSource)> {
        self.resolved(PROC_VOIP, PID_VOIP)
    }

    fn plain(&self) -> Option<(u32, PidResolutionSource)> {
        self.resolved(PROC_PLAIN, PID_PLAIN)
    }

    fn blocked(&self) -> Option<(u32, PidResolutionSource)> {
        self.resolved(PROC_BLOCKED, PID_BLOCKED)
    }

    /// Unattributed socket: pid 0 resolves to the default (unknown) identity.
    fn unattributed(&self) -> Option<(u32, PidResolutionSource)> {
        Some((0, PidResolutionSource::SocketLayer))
    }

    fn session(&self, key: &OutboundFlowKey) -> Option<NatSessionEntry> {
        self.ctrl.nat_table.get_session_by_flow(key)
    }

    fn logs(&self) -> Vec<(LogLevel, String)> {
        self.ctrl
            .telemetry
            .list_logs()
            .into_iter()
            .map(|entry| (entry.level, entry.message))
            .collect()
    }

    fn has_log(&self, needle: &str) -> bool {
        self.logs().iter().any(|(_, msg)| msg.contains(needle))
    }

    fn connections(&self) -> Vec<TrackedConnection> {
        self.ctrl.telemetry.list_connections()
    }

    /// Registers a DNS server process in the tracker and returns its resolution.
    fn dns_server(&self) -> Option<(u32, PidResolutionSource)> {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        let image = format!(r"{root}\System32\{PROC_DNS_SERVER}");
        assert!(self
            .ctrl
            .dns_server_tracker
            .note_unknown_pid(PID_DNS_SERVER, &image));
        self.resolved(PROC_DNS_SERVER, PID_DNS_SERVER)
    }

    fn dispatch_syn(
        &self,
        packet: &mut [u8],
        resolved: Option<(u32, PidResolutionSource)>,
    ) -> WinDivertAddress {
        let mut addr = outbound_addr();
        if is_v6(packet) {
            let meta = parse_ipv6_tcp_meta(packet).expect("IPv6 TCP meta");
            WinDivertInterceptor::dispatch_resolved_ipv6_syn(
                &self.ctrl,
                &self.api,
                self.handle(),
                packet,
                &mut addr,
                meta,
                resolved,
            );
        } else {
            let meta = parse_ipv4_tcp_meta(packet).expect("IPv4 TCP meta");
            WinDivertInterceptor::dispatch_resolved_syn(
                &self.ctrl,
                &self.api,
                self.handle(),
                packet,
                &mut addr,
                meta,
                resolved,
            );
        }
        addr
    }

    fn dispatch_udp(&self, packet: &[u8], resolved: Option<(u32, PidResolutionSource)>) {
        let addr = outbound_addr();
        if is_v6(packet) {
            let meta = parse_ipv6_udp_meta(packet).expect("IPv6 UDP meta");
            WinDivertInterceptor::dispatch_resolved_ipv6_udp(
                &self.ctrl,
                &self.active,
                &self.api,
                &self.shared_net_handle,
                self.runtime.handle(),
                packet,
                &addr,
                meta,
                resolved,
            );
        } else {
            let meta = parse_ipv4_udp_meta(packet).expect("IPv4 UDP meta");
            WinDivertInterceptor::dispatch_resolved_udp(
                &self.ctrl,
                &self.active,
                &self.api,
                &self.shared_net_handle,
                self.runtime.handle(),
                packet,
                &addr,
                meta,
                resolved,
            );
        }
    }
}

/// Number of ports each `unowned_ports` scan range holds.
const UNOWNED_PORT_SCAN_LEN: u16 = 10;

/// Picks `N` ports of `start..start + UNOWNED_PORT_SCAN_LEN` that the OS socket table does not
/// attribute to any process (`find` returns `None`), so a test that needs an unresolved owner does
/// not depend on a fixed port being free on the machine running it.
fn unowned_ports<const N: usize>(start: u16, find: fn(u16) -> Option<u32>) -> [u16; N] {
    let mut ports = [0u16; N];
    let mut found = 0;
    for port in start..start + UNOWNED_PORT_SCAN_LEN {
        if found == N {
            break;
        }
        if find(port).is_none() {
            ports[found] = port;
            found += 1;
        }
    }
    assert_eq!(found, N, "not enough unowned ports in the scan range");
    ports
}

/// Capacity of the pending UDP queues of the fixture.
const UDP_QUEUE_CAPACITY: usize = 16;

/// Question count of the DNS queries the tests build.
const DNS_QUESTION_COUNT: u16 = 1;

/// A captured outbound packet whose impostor bit is set, as WinDivert delivers reflected traffic.
fn outbound_addr() -> WinDivertAddress {
    let mut addr = WinDivertAddress::default();
    addr.set_outbound(true);
    addr.flags_bitfield |= BIT_IMPOSTOR;
    addr
}

fn is_v6(packet: &[u8]) -> bool {
    (packet[0] >> 4) == 6
}

// ---------------------------------------------------------------------------------------------
// Packet builders and readers
// ---------------------------------------------------------------------------------------------

fn tcp_header(src_port: u16, dst_port: u16, flags: u8) -> Vec<u8> {
    let mut header = vec![0u8; TCP_HEADER_LEN];
    header[0..2].copy_from_slice(&src_port.to_be_bytes());
    header[2..4].copy_from_slice(&dst_port.to_be_bytes());
    header[12] = TCP_DATA_OFFSET_BYTE;
    header[13] = flags;
    header
}

fn udp_datagram(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let len = UDP_HEADER_LEN + payload.len();
    let mut datagram = vec![0u8; len];
    datagram[0..2].copy_from_slice(&src_port.to_be_bytes());
    datagram[2..4].copy_from_slice(&dst_port.to_be_bytes());
    datagram[4..6].copy_from_slice(&(len as u16).to_be_bytes());
    datagram[UDP_HEADER_LEN..].copy_from_slice(payload);
    datagram
}

fn ip_packet(proto: u8, src: IpAddr, dst: IpAddr, l4: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = IPV4_HEADER_LEN + l4.len();
            let mut pkt = vec![0u8; total];
            pkt[0] = IPV4_VERSION_IHL_BYTE;
            pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            pkt[8] = TTL;
            pkt[9] = proto;
            pkt[12..16].copy_from_slice(&src.octets());
            pkt[16..20].copy_from_slice(&dst.octets());
            pkt[IPV4_HEADER_LEN..].copy_from_slice(l4);
            pkt
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let mut pkt = vec![0u8; IPV6_HEADER_LEN + l4.len()];
            pkt[0] = IPV6_VERSION_BYTE;
            pkt[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
            pkt[6] = proto;
            pkt[7] = TTL;
            pkt[8..24].copy_from_slice(&src.octets());
            pkt[24..40].copy_from_slice(&dst.octets());
            pkt[IPV6_HEADER_LEN..].copy_from_slice(l4);
            pkt
        }
        _ => panic!("mixed address families"),
    }
}

fn syn_packet(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16) -> Vec<u8> {
    ip_packet(
        IPPROTO_TCP,
        src,
        dst,
        &tcp_header(src_port, dst_port, TCP_FLAG_SYN_BIT),
    )
}

fn tcp_packet(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, flags: u8) -> Vec<u8> {
    ip_packet(
        IPPROTO_TCP,
        src,
        dst,
        &tcp_header(src_port, dst_port, flags),
    )
}

fn udp_packet(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    ip_packet(
        IPPROTO_UDP,
        src,
        dst,
        &udp_datagram(src_port, dst_port, payload),
    )
}

fn flow_key(src: IpAddr, src_port: u16, dst: IpAddr, dst_port: u16) -> OutboundFlowKey {
    OutboundFlowKey {
        local_ip: src,
        local_port: src_port,
        remote_ip: dst,
        remote_port: dst_port,
    }
}

fn tcp_endpoints(packet: &[u8]) -> (IpAddr, u16, IpAddr, u16) {
    if is_v6(packet) {
        parse_ipv6_tcp_meta(packet)
            .expect("IPv6 TCP packet")
            .flow_endpoints()
    } else {
        parse_ipv4_tcp_meta(packet)
            .expect("IPv4 TCP packet")
            .flow_endpoints()
    }
}

fn tcp_flags(packet: &[u8]) -> u8 {
    if is_v6(packet) {
        parse_ipv6_tcp_meta(packet)
            .expect("IPv6 TCP packet")
            .tcp_flags
    } else {
        parse_ipv4_tcp_meta(packet)
            .expect("IPv4 TCP packet")
            .tcp_flags
    }
}

fn udp_endpoints(packet: &[u8]) -> (IpAddr, u16, IpAddr, u16) {
    if is_v6(packet) {
        parse_ipv6_udp_meta(packet)
            .expect("IPv6 UDP packet")
            .flow_endpoints()
    } else {
        parse_ipv4_udp_meta(packet)
            .expect("IPv4 UDP packet")
            .flow_endpoints()
    }
}

fn udp_payload(packet: &[u8]) -> Vec<u8> {
    if is_v6(packet) {
        let meta = parse_ipv6_udp_meta(packet).expect("IPv6 UDP packet");
        packet[meta.payload_offset..meta.payload_offset + meta.payload_len].to_vec()
    } else {
        let meta = parse_ipv4_udp_meta(packet).expect("IPv4 UDP packet");
        packet[meta.payload_offset..meta.payload_offset + meta.payload_len].to_vec()
    }
}

/// `true` when `packet` is the forged ICMP (v4) or ICMPv6 (v6) Port Unreachable.
fn is_port_unreachable(packet: &[u8]) -> bool {
    if is_v6(packet) {
        packet[6] == IPPROTO_ICMPV6
            && packet[IPV6_HEADER_LEN] == ICMPV6_TYPE_DEST_UNREACHABLE
            && packet[IPV6_HEADER_LEN + 1] == ICMPV6_CODE_PORT_UNREACHABLE
    } else {
        packet[9] == IPPROTO_ICMP
            && packet[IPV4_HEADER_LEN] == ICMPV4_TYPE_DEST_UNREACHABLE
            && packet[IPV4_HEADER_LEN + 1] == ICMPV4_CODE_PORT_UNREACHABLE
    }
}

fn only(mut sent: Vec<SentPacket>) -> SentPacket {
    assert_eq!(sent.len(), 1, "expected exactly one injected packet");
    sent.remove(0)
}

/// The packet left the worker byte-for-byte as an outbound packet.
fn assert_unmodified(sent: SentPacket, original: &[u8]) {
    assert_eq!(sent.bytes, original);
    assert!(sent.outbound, "an unmodified packet stays outbound");
}

/// The packet was reflected to the local relay: swapped addresses, relay port, inbound, no impostor.
fn assert_reflected(
    sent: &SentPacket,
    client: IpAddr,
    client_port: u16,
    dst: IpAddr,
    relay_port: u16,
) {
    assert_eq!(
        tcp_endpoints(&sent.bytes),
        (dst, client_port, client, relay_port)
    );
    assert!(!sent.outbound, "a reflected packet is injected inbound");
    assert!(!sent.impostor, "the impostor bit is cleared");
}

/// The injected packet is the forged TCP RST answering the SYN of `client` toward `dst`.
fn assert_rst(sent: &SentPacket, client: IpAddr, client_port: u16, dst: IpAddr, dst_port: u16) {
    assert_eq!(
        tcp_endpoints(&sent.bytes),
        (dst, dst_port, client, client_port)
    );
    assert_ne!(tcp_flags(&sent.bytes) & TCP_FLAG_RST_BIT, 0);
    assert!(!sent.outbound);
    assert!(!sent.impostor);
}

struct Family {
    client: IpAddr,
    public: IpAddr,
}

fn families() -> [Family; 2] {
    [
        Family {
            client: IpAddr::V4(CLIENT_V4),
            public: IpAddr::V4(PUBLIC_V4),
        },
        Family {
            client: IpAddr::V6(CLIENT_V6),
            public: IpAddr::V6(PUBLIC_V6),
        },
    ]
}

// ---------------------------------------------------------------------------------------------
// SYN dispatch: T1-T11
// ---------------------------------------------------------------------------------------------

#[test]
fn t1_proxy_syn_is_reflected_and_creates_a_session() {
    const SRC_PORT: u16 = 40101;
    for family in families() {
        let fx = Fixture::new(|_| {});
        let original = syn_packet(family.client, SRC_PORT, family.public, HTTPS_PORT);
        let mut pkt = original.clone();
        let resolved = fx.voip();
        fx.dispatch_syn(&mut pkt, resolved);

        let sent = only(take_sent());
        assert_reflected(
            &sent,
            family.client,
            SRC_PORT,
            family.public,
            fx.relay_port(),
        );
        let session = fx
            .session(&flow_key(
                family.client,
                SRC_PORT,
                family.public,
                HTTPS_PORT,
            ))
            .expect("session");
        assert!(matches!(session.action, RuleAction::Proxy { .. }));
        assert_eq!(session.matched_rule_name, RULE_VOIP_NAME);
        assert_eq!(session.pid, PID_VOIP);
        assert_eq!(session.process_name, PROC_VOIP);
        assert!(fx.has_log("Intercepted"));
    }
}

#[test]
fn t2_blocked_syn_gets_a_forged_rst_only_and_no_session() {
    const SRC_PORT: u16 = 40102;
    for family in families() {
        let fx = Fixture::new(|_| {});
        let mut pkt = syn_packet(family.client, SRC_PORT, family.public, HTTPS_PORT);
        let resolved = fx.blocked();
        fx.dispatch_syn(&mut pkt, resolved);

        let sent = only(take_sent());
        assert_rst(&sent, family.client, SRC_PORT, family.public, HTTPS_PORT);
        assert!(fx
            .session(&flow_key(
                family.client,
                SRC_PORT,
                family.public,
                HTTPS_PORT
            ))
            .is_none());
        let records = fx.connections();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, ConnectionStatus::Blocked);
        assert_eq!(records[0].block_reason, Some(BlockReason::RuleBlock));
        assert_eq!(records[0].matched_rule, RULE_BLOCKED_NAME);
        assert_eq!(records[0].process_name, PROC_BLOCKED);
        assert_eq!(records[0].target_port, HTTPS_PORT);
        assert_eq!(records[0].protocol, TransportProtocol::Tcp);
    }
}

#[test]
fn t3_direct_syn_without_domain_rules_is_released_unmodified() {
    const SRC_PORT: u16 = 40103;
    for family in families() {
        let fx = Fixture::new(|_| {});
        let original = syn_packet(family.client, SRC_PORT, family.public, HTTPS_PORT);
        let mut pkt = original.clone();
        let resolved = fx.plain();
        fx.dispatch_syn(&mut pkt, resolved);

        assert_unmodified(only(take_sent()), &original);
        assert!(fx
            .session(&flow_key(
                family.client,
                SRC_PORT,
                family.public,
                HTTPS_PORT
            ))
            .is_none());
        // D8: only the IPv4 path logs the pass-through decision.
        assert_eq!(
            fx.has_log("Direct pass-through SYN"),
            family.client.is_ipv4(),
            "D8 pin for {}",
            family.client
        );
        if family.client.is_ipv4() {
            let lines = logs_containing(&fx, "Direct pass-through SYN");
            assert_eq!(lines.len(), 1);
            assert!(lines[0].1.contains(&format!("-> {PUBLIC_V4}:{HTTPS_PORT}")));
        }
    }
}

#[test]
fn t4_direct_syn_with_domain_rules_on_port_443_is_reflected_as_a_direct_session() {
    const SRC_PORT: u16 = 40104;
    for family in families() {
        let fx = Fixture::new(|profile| {
            profile.rules.push(rule(
                "rule-domain",
                RULE_DOMAIN_NAME,
                50,
                "domain.exe",
                RuleAction::Direct,
                &["*.example.com"],
            ));
        });
        let mut pkt = syn_packet(family.client, SRC_PORT, family.public, HTTPS_PORT);
        let resolved = fx.plain();
        fx.dispatch_syn(&mut pkt, resolved);

        assert_reflected(
            &only(take_sent()),
            family.client,
            SRC_PORT,
            family.public,
            fx.relay_port(),
        );
        let session = fx
            .session(&flow_key(
                family.client,
                SRC_PORT,
                family.public,
                HTTPS_PORT,
            ))
            .expect("session");
        assert_eq!(session.action, RuleAction::Direct);
        assert_eq!(session.matched_rule_name, RULE_PLAIN_NAME);
        // D8: only the IPv4 path logs the reflection decision.
        assert_eq!(
            fx.has_log("Reflecting Direct SYN"),
            family.client.is_ipv4(),
            "D8 pin for {}",
            family.client
        );
        if family.client.is_ipv4() {
            let lines = logs_containing(&fx, "Reflecting Direct SYN");
            assert_eq!(lines.len(), 1);
            assert!(lines[0].1.contains(&format!(
                "{CLIENT_V4}:{SRC_PORT} -> {PUBLIC_V4}:{HTTPS_PORT}"
            )));
        }

        // A port that is neither TLS nor an inspected HTTP port is not reflected.
        take_sent();
        let original = syn_packet(family.client, SRC_PORT + 1000, family.public, VOIP_PORT);
        let mut other = original.clone();
        let resolved = fx.plain();
        fx.dispatch_syn(&mut other, resolved);
        assert_unmodified(only(take_sent()), &original);
    }
}

#[test]
fn t5_ipv4_syn_to_a_mapped_fake_ip_is_reflected_even_without_domain_rules() {
    const SRC_PORT: u16 = 40105;
    let fx = Fixture::new(|_| {});
    let fake = fx
        .ctrl
        .dns
        .allocate_or_get("fake.example.com")
        .expect("fake IP");
    assert!(fx.ctrl.dns.is_in_fake_subnet(&fake));
    let client = IpAddr::V4(CLIENT_V4);
    let dst = IpAddr::V4(fake);
    let mut pkt = syn_packet(client, SRC_PORT, dst, HTTP_PORT);
    let resolved = fx.plain();
    fx.dispatch_syn(&mut pkt, resolved);

    assert_reflected(&only(take_sent()), client, SRC_PORT, dst, fx.relay_port());
    let session = fx
        .session(&flow_key(client, SRC_PORT, dst, HTTP_PORT))
        .expect("session");
    assert_eq!(session.action, RuleAction::Direct);
    assert!(fx.has_log("fakeIp=true"));
}

#[test]
fn t6_unattributed_syn_follows_the_kill_switch() {
    const SRC_PORT: u16 = 40106;
    for family in families() {
        // Kill switch on and unknown = Direct: overridden to Block, the SYN is refused.
        let fx = Fixture::new(|profile| {
            profile.security_policy.kill_switch_enabled = true;
            profile.security_policy.unknown_process_action = RuleAction::Direct;
        });
        let mut pkt = syn_packet(family.client, SRC_PORT, family.public, HTTPS_PORT);
        let resolved = fx.unattributed();
        fx.dispatch_syn(&mut pkt, resolved);
        assert_rst(
            &only(take_sent()),
            family.client,
            SRC_PORT,
            family.public,
            HTTPS_PORT,
        );
        let records = fx.connections();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].block_reason,
            Some(BlockReason::UnknownProcessKillSwitch)
        );
        assert_eq!(
            records[0].matched_rule,
            UNKNOWN_PROCESS_KILL_SWITCH_RULE_NAME
        );

        // Kill switch off: the unknown action (Direct) lets the SYN through unmodified.
        let fx = Fixture::new(|_| {});
        let original = syn_packet(family.client, SRC_PORT, family.public, HTTPS_PORT);
        let mut pkt = original.clone();
        let resolved = fx.unattributed();
        fx.dispatch_syn(&mut pkt, resolved);
        assert_unmodified(only(take_sent()), &original);
        assert!(fx.connections().is_empty());
    }
}

#[test]
fn t7_encrypted_dns_policy_blocks_dot_syn_with_the_same_record_in_both_families() {
    const SRC_PORT: u16 = 40107;
    let mut records = Vec::new();
    for family in families() {
        let fx = Fixture::new(|profile| {
            profile.security_policy.block_encrypted_dns_bypass = true;
        });
        let mut pkt = syn_packet(family.client, SRC_PORT, family.public, DOT_PORT);
        let resolved = fx.plain();
        fx.dispatch_syn(&mut pkt, resolved);
        assert_rst(
            &only(take_sent()),
            family.client,
            SRC_PORT,
            family.public,
            DOT_PORT,
        );
        let list = fx.connections();
        assert_eq!(list.len(), 1);
        let record = &list[0];
        assert_eq!(record.status, ConnectionStatus::Blocked);
        assert_eq!(record.block_reason, Some(BlockReason::EncryptedDnsBlocked));
        // D7: the logs differ by family, the verdict does not.
        assert_eq!(
            fx.has_log("Blocked encrypted DNS bypass"),
            family.client.is_ipv6(),
            "D7 pin for {}",
            family.client
        );
        records.push((
            record.block_reason,
            record.matched_rule.clone(),
            record.matched_rule_id.clone(),
            record.protocol,
            record.target_port,
            record.process_name.clone(),
            record.pid,
            record.resolved_domain.clone(),
        ));

        // Policy off: normal evaluation, the Direct SYN is released unmodified.
        let fx = Fixture::new(|_| {});
        let original = syn_packet(family.client, SRC_PORT, family.public, DOT_PORT);
        let mut pkt = original.clone();
        let resolved = fx.plain();
        fx.dispatch_syn(&mut pkt, resolved);
        assert_unmodified(only(take_sent()), &original);
        assert!(fx.connections().is_empty());
    }
    assert_eq!(records[0], records[1]);
}

#[test]
fn t8_tcp_53_without_a_resolved_pid_reflects_to_the_local_resolver() {
    const SRC_PORT: u16 = 40108;
    for family in families() {
        let fx = Fixture::new(|_| {});
        let mut pkt = syn_packet(family.client, SRC_PORT, family.public, DNS_PORT);
        fx.dispatch_syn(&mut pkt, None);

        assert_reflected(
            &only(take_sent()),
            family.client,
            SRC_PORT,
            family.public,
            fx.relay_port(),
        );
        let session = fx
            .session(&flow_key(family.client, SRC_PORT, family.public, DNS_PORT))
            .expect("session");
        assert_eq!(session.action, RuleAction::Direct);
        assert_eq!(session.matched_rule_name, LOCAL_RESOLVER_RULE_NAME);
        assert_eq!(session.pid, 0);
    }
}

#[test]
fn t9_tcp_53_to_link_local_is_reflected_and_to_multicast_passes() {
    // D12: link-local IPv6 DNS is reflected by the IPv6 branch that runs before the loop check.
    {
        const SRC_PORT: u16 = 40109;
        let fx = Fixture::new(|_| {});
        let client = IpAddr::V6(CLIENT_V6);
        let dst = IpAddr::V6(LINK_LOCAL_V6_PEER);
        let mut pkt = syn_packet(client, SRC_PORT, dst, DNS_PORT);
        fx.dispatch_syn(&mut pkt, None);
        assert_reflected(&only(take_sent()), client, SRC_PORT, dst, fx.relay_port());
        assert!(fx
            .session(&flow_key(client, SRC_PORT, dst, DNS_PORT))
            .is_some());
    }
    // D12: an IPv6 link-local source is reflected as well.
    {
        const SRC_PORT: u16 = 40110;
        let fx = Fixture::new(|_| {});
        let client = IpAddr::V6(LINK_LOCAL_V6_CLIENT);
        let dst = IpAddr::V6(PUBLIC_V6);
        let mut pkt = syn_packet(client, SRC_PORT, dst, DNS_PORT);
        fx.dispatch_syn(&mut pkt, None);
        assert_reflected(&only(take_sent()), client, SRC_PORT, dst, fx.relay_port());
        assert!(fx
            .session(&flow_key(client, SRC_PORT, dst, DNS_PORT))
            .is_some());
    }
    // IPv4 link-local is not excluded by the loop check: reflected.
    {
        const SRC_PORT: u16 = 40111;
        let fx = Fixture::new(|_| {});
        let client = IpAddr::V4(CLIENT_V4);
        let dst = IpAddr::V4(LINK_LOCAL_V4);
        let mut pkt = syn_packet(client, SRC_PORT, dst, DNS_PORT);
        fx.dispatch_syn(&mut pkt, None);
        assert_reflected(&only(take_sent()), client, SRC_PORT, dst, fx.relay_port());
        assert!(fx
            .session(&flow_key(client, SRC_PORT, dst, DNS_PORT))
            .is_some());
    }
    // Multicast destinations pass unmodified in both families, without a session.
    for (client, dst, src_port) in [
        (IpAddr::V6(CLIENT_V6), IpAddr::V6(MULTICAST_V6), 40112u16),
        (IpAddr::V4(CLIENT_V4), IpAddr::V4(MULTICAST_V4), 40113u16),
    ] {
        let fx = Fixture::new(|_| {});
        let original = syn_packet(client, src_port, dst, DNS_PORT);
        let mut pkt = original.clone();
        fx.dispatch_syn(&mut pkt, None);
        assert_unmodified(only(take_sent()), &original);
        assert!(fx
            .session(&flow_key(client, src_port, dst, DNS_PORT))
            .is_none());
    }
}

#[test]
fn t10_excluded_flows_pass_unmodified_without_a_session() {
    const SRC_PORT_UPSTREAM: u16 = 40114;
    const SRC_PORT_LOOPBACK: u16 = 40115;
    const UPSTREAM_PORT: u16 = 1080;
    for family in families() {
        // Upstream proxy endpoint.
        let fx = Fixture::new(|_| {});
        fx.ctrl
            .nat_table
            .set_upstream_endpoints(vec![(family.public, UPSTREAM_PORT)]);
        let original = syn_packet(
            family.client,
            SRC_PORT_UPSTREAM,
            family.public,
            UPSTREAM_PORT,
        );
        let mut pkt = original.clone();
        let resolved = fx.voip();
        fx.dispatch_syn(&mut pkt, resolved);
        assert_unmodified(only(take_sent()), &original);
        assert!(fx
            .session(&flow_key(
                family.client,
                SRC_PORT_UPSTREAM,
                family.public,
                UPSTREAM_PORT
            ))
            .is_none());

        // Loopback destination.
        let loopback = match family.client {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        let original = syn_packet(family.client, SRC_PORT_LOOPBACK, loopback, HTTPS_PORT);
        let mut pkt = original.clone();
        let resolved = fx.voip();
        fx.dispatch_syn(&mut pkt, resolved);
        assert_unmodified(only(take_sent()), &original);
        assert!(fx
            .session(&flow_key(
                family.client,
                SRC_PORT_LOOPBACK,
                loopback,
                HTTPS_PORT
            ))
            .is_none());
    }
}

#[test]
fn t11_dns_server_syn_passes_and_drops_by_rule_and_clears_the_stale_session() {
    const SRC_PORT_PASS: u16 = 40116;
    const SRC_PORT_BLOCK: u16 = 40117;
    for family in families() {
        // Pass: no explicit Block rule names the DNS server.
        let fx = Fixture::new(|_| {});
        let key = flow_key(family.client, SRC_PORT_PASS, family.public, DNS_PORT);
        fx.ctrl.nat_table.insert_session(NatSessionEntry {
            client_ip: family.client,
            client_port: SRC_PORT_PASS,
            orig_dst_ip: family.public,
            orig_dst_port: DNS_PORT,
            pid: PID_DNS_SERVER,
            process_name: PROC_DNS_SERVER.to_string(),
            process_path: PROC_DNS_SERVER.to_string(),
            resolution_source: PidResolutionSource::SocketLayer,
            action: RuleAction::Direct,
            matched_rule_name: LOCAL_RESOLVER_RULE_NAME.to_string(),
            created_at: Instant::now(),
        });
        assert!(fx.session(&key).is_some());
        let original = syn_packet(family.client, SRC_PORT_PASS, family.public, DNS_PORT);
        let mut pkt = original.clone();
        let resolved = fx.dns_server();
        fx.dispatch_syn(&mut pkt, resolved);
        assert_unmodified(only(take_sent()), &original);
        assert!(fx.session(&key).is_none(), "the stale session is removed");
        assert!(fx.connections().is_empty());

        // Drop: an explicit Block rule names the DNS server process.
        let fx = Fixture::new(|profile| {
            profile.rules.push(rule(
                "rule-dns-block",
                RULE_DNS_BLOCK_NAME,
                4,
                PROC_DNS_SERVER,
                RuleAction::Block,
                &[],
            ));
        });
        let key = flow_key(family.client, SRC_PORT_BLOCK, family.public, DNS_PORT);
        fx.ctrl.nat_table.insert_session(NatSessionEntry {
            client_ip: family.client,
            client_port: SRC_PORT_BLOCK,
            orig_dst_ip: family.public,
            orig_dst_port: DNS_PORT,
            pid: PID_DNS_SERVER,
            process_name: PROC_DNS_SERVER.to_string(),
            process_path: PROC_DNS_SERVER.to_string(),
            resolution_source: PidResolutionSource::SocketLayer,
            action: RuleAction::Direct,
            matched_rule_name: LOCAL_RESOLVER_RULE_NAME.to_string(),
            created_at: Instant::now(),
        });
        let mut pkt = syn_packet(family.client, SRC_PORT_BLOCK, family.public, DNS_PORT);
        let resolved = fx.dns_server();
        fx.dispatch_syn(&mut pkt, resolved);
        assert!(
            take_sent().is_empty(),
            "a blocked DNS server SYN is dropped"
        );
        assert!(fx.session(&key).is_none(), "the stale session is removed");
        let records = fx.connections();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].block_reason,
            Some(BlockReason::DnsServerBlockedByRule)
        );
        assert_eq!(records[0].matched_rule, RULE_DNS_BLOCK_NAME);
        assert_eq!(records[0].protocol, DnsProto::Tcp.transport());
    }
}

// ---------------------------------------------------------------------------------------------
// UDP dispatch: U1-U5
// ---------------------------------------------------------------------------------------------

const UDP_PAYLOAD: &[u8] = b"datagram";

#[test]
fn u1_direct_udp_is_released_unmodified_and_recorded_as_direct() {
    const SRC_PORT: u16 = 40201;
    for family in families() {
        let fx = Fixture::new(|_| {});
        let original = udp_packet(
            family.client,
            SRC_PORT,
            family.public,
            VOIP_PORT,
            UDP_PAYLOAD,
        );
        let resolved = fx.plain();
        fx.dispatch_udp(&original, resolved);

        assert_unmodified(only(take_sent()), &original);
        let records = fx.connections();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].route_label, ROUTE_DIRECT_LABEL);
        assert_eq!(records[0].protocol, TransportProtocol::Udp);
        assert_eq!(records[0].process_name, PROC_PLAIN);
        assert_eq!(records[0].target_port, VOIP_PORT);
        assert_eq!(records[0].matched_rule, RULE_PLAIN_NAME);
        assert!(fx.has_log("Routed UDP flow"));
    }
}

#[test]
fn u2_blocked_udp_gets_a_port_unreachable_and_no_forwarded_datagram() {
    const SRC_PORT: u16 = 40202;
    for family in families() {
        let fx = Fixture::new(|_| {});
        let original = udp_packet(
            family.client,
            SRC_PORT,
            family.public,
            VOIP_PORT,
            UDP_PAYLOAD,
        );
        let resolved = fx.blocked();
        fx.dispatch_udp(&original, resolved);

        let sent = only(take_sent());
        assert!(is_port_unreachable(&sent.bytes));
        assert!(!sent.outbound);
        assert!(!sent.impostor);
        // The reply travels from the blocked destination back to the client.
        let (reply_src, reply_dst) = if is_v6(&sent.bytes) {
            (
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&sent.bytes[8..24]).unwrap(),
                )),
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&sent.bytes[24..40]).unwrap(),
                )),
            )
        } else {
            (
                IpAddr::V4(Ipv4Addr::new(
                    sent.bytes[12],
                    sent.bytes[13],
                    sent.bytes[14],
                    sent.bytes[15],
                )),
                IpAddr::V4(Ipv4Addr::new(
                    sent.bytes[16],
                    sent.bytes[17],
                    sent.bytes[18],
                    sent.bytes[19],
                )),
            )
        };
        assert_eq!((reply_src, reply_dst), (family.public, family.client));

        // The limiter allows one rejection per flow and window. This second call relies on the
        // 1 s ICMP window: it follows the first one immediately, well inside the window.
        fx.dispatch_udp(&original, fx.blocked());
        assert!(
            take_sent().is_empty(),
            "the second rejection is rate limited"
        );
    }
}

#[test]
fn u3_proxied_udp_sends_nothing_synchronously() {
    const SRC_PORT: u16 = 40203;
    for family in families() {
        let fx = Fixture::new(|_| {});
        let original = udp_packet(
            family.client,
            SRC_PORT,
            family.public,
            VOIP_PORT,
            UDP_PAYLOAD,
        );
        let resolved = fx.voip();
        fx.dispatch_udp(&original, resolved);
        assert!(
            take_sent().is_empty(),
            "the datagram is handed to the async forwarder"
        );
        assert!(fx.connections().is_empty());
    }
}

#[test]
fn u4_ipv4_direct_udp_to_a_fake_ip_is_not_sent_synchronously() {
    const SRC_PORT: u16 = 40204;
    let fx = Fixture::new(|_| {});
    let fake = fx
        .ctrl
        .dns
        .allocate_or_get("udpfake.example.com")
        .expect("fake IP");
    let original = udp_packet(
        IpAddr::V4(CLIENT_V4),
        SRC_PORT,
        IpAddr::V4(fake),
        VOIP_PORT,
        UDP_PAYLOAD,
    );
    let resolved = fx.plain();
    fx.dispatch_udp(&original, resolved);
    assert!(take_sent().is_empty());
    assert!(
        fx.connections().is_empty(),
        "no DIRECT record for a Fake-IP destination"
    );
}

#[test]
fn u5_excluded_udp_is_released_unmodified() {
    const SRC_PORT: u16 = 40205;
    const UPSTREAM_PORT: u16 = 1080;
    for family in families() {
        let fx = Fixture::new(|_| {});
        fx.ctrl
            .nat_table
            .set_upstream_endpoints(vec![(family.public, UPSTREAM_PORT)]);
        let original = udp_packet(
            family.client,
            SRC_PORT,
            family.public,
            UPSTREAM_PORT,
            UDP_PAYLOAD,
        );
        let resolved = fx.voip();
        fx.dispatch_udp(&original, resolved);
        assert_unmodified(only(take_sent()), &original);
        assert!(fx.connections().is_empty());
    }
}

// ---------------------------------------------------------------------------------------------
// Network loop body: N1-N12
// ---------------------------------------------------------------------------------------------

const MDNS_PORT: u16 = 5353;
const LLMNR_PORT: u16 = 5355;
const NETBIOS_NS_PORT: u16 = 137;
const DNS_HEADER_LEN: usize = 12;
const DNS_FLAG_RESPONSE: u8 = 0x80;
const DNS_QUERY_TYPE_A: u16 = 1;
const DNS_QUERY_CLASS_IN: u16 = 1;
const DNS_QUERY_FLAGS_RD: u16 = 0x0100;
const DNS_QUERY_ID: u16 = 0x1234;
const DNS_RESPONSE_FLAGS_BYTE: usize = 2;
const MALFORMED_PAYLOAD: &[u8] = &[0xde, 0xad, 0xbe];
const PRIVATE_V4_PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 50);
const MDNS_V4_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_V6_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
const LLMNR_V4_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 252);
const LLMNR_V6_GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0, 3);
const LOCAL_NAME: &str = "printer";
const PUBLIC_NAME: &str = "public.example.com";
const FAST_NAME: &str = "fast.example.com";
const IPV4_FRAG_OFFSET_FIELD: u16 = 0x00B9;
const IPV6_FRAG_HEADER_LEN: usize = 8;
const IPV6_FRAG_OFFSET_FIELD: u16 = 0x00B9;
const ICMP_ECHO_BYTES: usize = 16;
const ICMPV4_PROTOCOL: u8 = 1;
const ICMPV6_PROTOCOL: u8 = 58;
const UDP_FRAGMENT_PAYLOAD: usize = 24;

/// Minimal DNS A query for `name`.
fn dns_query(name: &str) -> Vec<u8> {
    let mut query = vec![0u8; DNS_HEADER_LEN];
    query[0..2].copy_from_slice(&DNS_QUERY_ID.to_be_bytes());
    query[2..4].copy_from_slice(&DNS_QUERY_FLAGS_RD.to_be_bytes());
    query[4..6].copy_from_slice(&DNS_QUESTION_COUNT.to_be_bytes());
    for label in name.split('.') {
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&DNS_QUERY_TYPE_A.to_be_bytes());
    query.extend_from_slice(&DNS_QUERY_CLASS_IN.to_be_bytes());
    query
}

fn blocked_records(fx: &Fixture) -> Vec<TrackedConnection> {
    fx.connections()
        .into_iter()
        .filter(|c| c.status == ConnectionStatus::Blocked)
        .collect()
}

fn session_entry(
    client: IpAddr,
    client_port: u16,
    dst: IpAddr,
    dst_port: u16,
    action: RuleAction,
) -> NatSessionEntry {
    NatSessionEntry {
        client_ip: client,
        client_port,
        orig_dst_ip: dst,
        orig_dst_port: dst_port,
        pid: PID_PLAIN,
        process_name: PROC_PLAIN.to_string(),
        process_path: PROC_PLAIN.to_string(),
        resolution_source: PidResolutionSource::SocketLayer,
        action,
        matched_rule_name: RULE_PLAIN_NAME.to_string(),
        created_at: Instant::now(),
    }
}

#[test]
fn n1_udp_dot_is_rejected_with_a_family_specific_label_and_excluded_flows_pass() {
    const SRC_PORT: u16 = 40301;
    const UPSTREAM_PORT: u16 = DOT_PORT;
    // D9: the process label differs by family.
    for (family, label) in families().into_iter().zip(["udp-853", "ipv6-dns"]) {
        let fx = Fixture::new(|profile| {
            profile.security_policy.block_encrypted_dns_bypass = true;
        });
        let original = udp_packet(
            family.client,
            SRC_PORT,
            family.public,
            DOT_PORT,
            UDP_PAYLOAD,
        );
        let mut pkt = original.clone();
        fx.run(&mut pkt);

        assert!(is_port_unreachable(&only(take_sent()).bytes));
        let records = blocked_records(&fx);
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].block_reason,
            Some(BlockReason::EncryptedDnsBlocked)
        );
        assert_eq!(
            records[0].process_name, label,
            "D9 pin for {}",
            family.client
        );
        assert_eq!(records[0].process_path, label);
        assert_eq!(records[0].pid, 0);
        assert_eq!(records[0].protocol, TransportProtocol::Udp);
        assert_eq!(records[0].target_port, DOT_PORT);

        // An excluded flow (upstream endpoint) is not blocked and goes out unmodified.
        let fx = Fixture::new(|profile| {
            profile.security_policy.block_encrypted_dns_bypass = true;
        });
        fx.ctrl
            .nat_table
            .set_upstream_endpoints(vec![(family.public, UPSTREAM_PORT)]);
        let mut pkt = original.clone();
        fx.run(&mut pkt);
        assert_unmodified(only(take_sent()), &original);
        assert!(blocked_records(&fx).is_empty());
    }
}

#[test]
fn n2_quic_on_port_443_is_rejected_when_the_policy_is_on_and_routed_when_off() {
    const SRC_PORT_ON: u16 = 40302;
    const SRC_PORT_OFF: u16 = 40303;
    for family in families() {
        let fx = Fixture::new(|profile| {
            profile.security_policy.block_quic_udp_443 = true;
        });
        let mut pkt = udp_packet(
            family.client,
            SRC_PORT_ON,
            family.public,
            HTTPS_PORT,
            UDP_PAYLOAD,
        );
        fx.run(&mut pkt);
        assert!(is_port_unreachable(&only(take_sent()).bytes));
        let records = blocked_records(&fx);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].block_reason, Some(BlockReason::QuicBlocked));
        assert_eq!(records[0].target_port, HTTPS_PORT);
        let icmp_label = if family.client.is_ipv6() {
            "ICMPv6 Port Unreachable"
        } else {
            "ICMP Port Unreachable"
        };
        assert!(fx.has_log(&format!("Rejected QUIC (UDP port 443) with {icmp_label}")));

        // Policy off: the datagram follows the normal rule path (Direct here).
        let fx = Fixture::new(|_| {});
        let original = udp_packet(
            family.client,
            SRC_PORT_OFF,
            family.public,
            HTTPS_PORT,
            UDP_PAYLOAD,
        );
        let mut pkt = original.clone();
        fx.own_udp_port(family.client.is_ipv6(), SRC_PORT_OFF, PID_PLAIN);
        fx.plain();
        fx.run(&mut pkt);
        assert_unmodified(only(take_sent()), &original);
        assert!(blocked_records(&fx).is_empty());
        assert_eq!(fx.connections().len(), 1);
        assert_eq!(fx.connections()[0].route_label, ROUTE_DIRECT_LABEL);
    }
}

#[test]
fn n3_local_name_discovery_allows_local_names_and_drops_public_and_malformed_ones() {
    const SRC_PORT_BASE: u16 = 40310;
    // (family, mdns group, llmnr group)
    let cases = [
        (
            IpAddr::V4(CLIENT_V4),
            IpAddr::V4(MDNS_V4_GROUP),
            IpAddr::V4(LLMNR_V4_GROUP),
        ),
        (
            IpAddr::V6(CLIENT_V6),
            IpAddr::V6(MDNS_V6_GROUP),
            IpAddr::V6(LLMNR_V6_GROUP),
        ),
    ];
    for (index, (client, mdns_group, llmnr_group)) in cases.into_iter().enumerate() {
        let v4 = client.is_ipv4();
        for (port_index, (dst_port, group, label)) in [
            (MDNS_PORT, mdns_group, "mDNS"),
            (LLMNR_PORT, llmnr_group, "LLMNR"),
        ]
        .into_iter()
        .enumerate()
        {
            let src_port = SRC_PORT_BASE + (index * 4 + port_index * 2) as u16;
            // Local name: released unmodified.
            let fx = Fixture::new(|_| {});
            let original = udp_packet(client, src_port, group, dst_port, &dns_query(LOCAL_NAME));
            let mut pkt = original.clone();
            fx.run(&mut pkt);
            assert_unmodified(only(take_sent()), &original);
            assert!(blocked_records(&fx).is_empty());
            // D11: only IPv4 emits the Debug line for an allowed local name. The telemetry keeps
            // no Debug entries (they only go to tracing), so the IPv4 line cannot be observed
            // here: only its absence for IPv6 is pinned.
            if !v4 {
                assert!(!fx.has_log(&format!("Allowed local {label} query")));
            }

            // Public FQDN: dropped; D11: only IPv4 warns and records a LocalNameGuard block.
            let fx = Fixture::new(|_| {});
            let mut pkt = udp_packet(
                client,
                src_port + 1,
                group,
                dst_port,
                &dns_query(PUBLIC_NAME),
            );
            fx.run(&mut pkt);
            assert!(take_sent().is_empty(), "public FQDN is dropped");
            let records = blocked_records(&fx);
            assert_eq!(records.len(), usize::from(v4), "D11 pin for {client}");
            assert_eq!(fx.has_log("Blocked public FQDN"), v4);
            if v4 {
                assert_eq!(records[0].block_reason, Some(BlockReason::LocalNameGuard));
                assert_eq!(records[0].matched_rule, format!("LocalNameGuard:{label}"));
                assert_eq!(records[0].process_name, label.to_lowercase());
                assert_eq!(records[0].resolved_domain.as_deref(), Some(PUBLIC_NAME));
                assert_eq!(records[0].target_port, dst_port);
            }

            // Malformed query: dropped silently in both families.
            let fx = Fixture::new(|_| {});
            let mut pkt = udp_packet(client, src_port + 1, group, dst_port, MALFORMED_PAYLOAD);
            fx.run(&mut pkt);
            assert!(take_sent().is_empty(), "malformed query is dropped");
            assert!(blocked_records(&fx).is_empty());
        }
    }
}

#[test]
fn n4_netbios_ns_is_guarded_on_ipv4_only() {
    const SRC_PORT_PUBLIC: u16 = 40320;
    const SRC_PORT_PRIVATE: u16 = 40321;
    const SRC_PORT_V6: u16 = 40322;
    let client = IpAddr::V4(CLIENT_V4);

    // Public destination: dropped and recorded.
    let fx = Fixture::new(|_| {});
    let mut pkt = udp_packet(
        client,
        SRC_PORT_PUBLIC,
        IpAddr::V4(PUBLIC_V4),
        NETBIOS_NS_PORT,
        UDP_PAYLOAD,
    );
    fx.run(&mut pkt);
    assert!(take_sent().is_empty());
    let records = blocked_records(&fx);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].block_reason, Some(BlockReason::LocalNameGuard));
    assert_eq!(records[0].matched_rule, "LocalNameGuard:NetBIOS");
    assert_eq!(records[0].process_name, "netbios-ns");

    // Private destination: released unmodified.
    let fx = Fixture::new(|_| {});
    let original = udp_packet(
        client,
        SRC_PORT_PRIVATE,
        IpAddr::V4(PRIVATE_V4_PEER),
        NETBIOS_NS_PORT,
        UDP_PAYLOAD,
    );
    let mut pkt = original.clone();
    fx.run(&mut pkt);
    assert_unmodified(only(take_sent()), &original);
    assert!(blocked_records(&fx).is_empty());

    // IPv6 has no NetBIOS guard: port 137 is an ordinary UDP flow (Direct here).
    let fx = Fixture::new(|_| {});
    let v6_client = IpAddr::V6(CLIENT_V6);
    let original = udp_packet(
        v6_client,
        SRC_PORT_V6,
        IpAddr::V6(PUBLIC_V6),
        NETBIOS_NS_PORT,
        UDP_PAYLOAD,
    );
    let mut pkt = original.clone();
    fx.own_udp_port(true, SRC_PORT_V6, PID_PLAIN);
    fx.plain();
    fx.run(&mut pkt);
    assert_unmodified(only(take_sent()), &original);
    assert!(blocked_records(&fx).is_empty());
}

#[test]
fn n5_udp_53_fast_path_forges_the_reply_and_multicast_53_differs_by_family() {
    const SRC_PORT_FAST: u16 = 40330;
    const SRC_PORT_MULTICAST: u16 = 40331;
    // Fast path: a Fake-IP answer is injected inbound, the query is not forwarded.
    for family in families() {
        let fx = Fixture::new(|_| {});
        let query = dns_query(FAST_NAME);
        let mut pkt = udp_packet(
            family.client,
            SRC_PORT_FAST,
            family.public,
            DNS_PORT,
            &query,
        );
        fx.run(&mut pkt);
        let sent = only(take_sent());
        assert_eq!(
            udp_endpoints(&sent.bytes),
            (family.public, DNS_PORT, family.client, SRC_PORT_FAST)
        );
        assert!(!sent.outbound);
        assert!(!sent.impostor);
        let reply = udp_payload(&sent.bytes);
        assert_ne!(reply[DNS_RESPONSE_FLAGS_BYTE] & DNS_FLAG_RESPONSE, 0);
        assert_eq!(&reply[0..2], &DNS_QUERY_ID.to_be_bytes());
    }

    // D13: IPv6 multicast:53 is not a DNS path (released unmodified).
    let fx = Fixture::new(|_| {});
    let original = udp_packet(
        IpAddr::V6(CLIENT_V6),
        SRC_PORT_MULTICAST,
        IpAddr::V6(MULTICAST_V6),
        DNS_PORT,
        &dns_query(FAST_NAME),
    );
    let mut pkt = original.clone();
    fx.run(&mut pkt);
    assert_unmodified(only(take_sent()), &original);

    // D13: IPv4 224.0.0.0/4:53 is a DNS path and gets a forged reply.
    let fx = Fixture::new(|_| {});
    let client = IpAddr::V4(CLIENT_V4);
    let group = IpAddr::V4(MULTICAST_V4);
    let mut pkt = udp_packet(
        client,
        SRC_PORT_MULTICAST,
        group,
        DNS_PORT,
        &dns_query(FAST_NAME),
    );
    fx.run(&mut pkt);
    let sent = only(take_sent());
    assert_eq!(
        udp_endpoints(&sent.bytes),
        (group, DNS_PORT, client, SRC_PORT_MULTICAST)
    );
    assert!(!sent.outbound);
}

/// Log text of a failed injection of an inbound packet.
const SEND_FAILED_LOG: &str = "WinDivertSend failed";

fn send_failure_warn_logged(fx: &Fixture) -> bool {
    fx.logs()
        .iter()
        .any(|(level, msg)| *level == LogLevel::Warn && msg.contains(SEND_FAILED_LOG))
}

#[test]
fn d10_failed_dns_fast_path_injection_warns_for_ipv6_only() {
    const SRC_PORT: u16 = 40332;
    let _fails = SendFailsGuard::new();
    for family in families() {
        let fx = Fixture::new(|_| {});
        let mut pkt = udp_packet(
            family.client,
            SRC_PORT,
            family.public,
            DNS_PORT,
            &dns_query(FAST_NAME),
        );
        fx.run(&mut pkt);
        assert!(take_sent().is_empty());
        assert_eq!(
            send_failure_warn_logged(&fx),
            family.client.is_ipv6(),
            "ipv6={}",
            family.client.is_ipv6()
        );
    }
}

#[test]
fn d10_failed_icmp_reject_injection_warns_in_both_families() {
    const SRC_PORT: u16 = 40206;
    let _fails = SendFailsGuard::new();
    for family in families() {
        let fx = Fixture::new(|_| {});
        let original = udp_packet(
            family.client,
            SRC_PORT,
            family.public,
            VOIP_PORT,
            UDP_PAYLOAD,
        );
        let resolved = fx.blocked();
        fx.dispatch_udp(&original, resolved);
        assert!(take_sent().is_empty());
        assert!(send_failure_warn_logged(&fx));
    }
}

#[test]
fn n6_datagrams_from_a_self_port_are_released_unmodified() {
    const SRC_PORT: u16 = 40340;
    for family in families() {
        let fx = Fixture::new(|profile| {
            profile.security_policy.block_quic_udp_443 = true;
        });
        let _guard = fx.ctrl.nat_table.register_self_udp_port(SRC_PORT);
        // Even QUIC from the engine's own socket is left alone.
        let original = udp_packet(
            family.client,
            SRC_PORT,
            family.public,
            HTTPS_PORT,
            UDP_PAYLOAD,
        );
        let mut pkt = original.clone();
        fx.run(&mut pkt);
        assert_unmodified(only(take_sent()), &original);
        assert!(fx.connections().is_empty());
    }
}

#[test]
fn n7_unresolved_general_udp_is_queued_not_sent() {
    const SCAN_START: u16 = 40350;
    let [src_port, link_local_src_port] =
        unowned_ports(SCAN_START, ProcessResolver::find_pid_for_udp_port);
    let fx = Fixture::new(|_| {});
    let mut pkt = udp_packet(
        IpAddr::V4(CLIENT_V4),
        src_port,
        IpAddr::V4(PUBLIC_V4),
        VOIP_PORT,
        UDP_PAYLOAD,
    );
    fx.run(&mut pkt);
    assert!(take_sent().is_empty());
    assert_eq!(fx.udp_queue.len(), 1);
    assert_eq!(fx.udp_v6_queue.len(), 0);

    let mut pkt = udp_packet(
        IpAddr::V6(CLIENT_V6),
        src_port,
        IpAddr::V6(PUBLIC_V6),
        VOIP_PORT,
        UDP_PAYLOAD,
    );
    fx.run(&mut pkt);
    assert!(take_sent().is_empty());
    assert_eq!(fx.udp_queue.len(), 1);
    assert_eq!(fx.udp_v6_queue.len(), 1);

    // IPv6 link-local destinations are not routable UDP (D6): released unmodified, never queued.
    let original = udp_packet(
        IpAddr::V6(CLIENT_V6),
        link_local_src_port,
        IpAddr::V6(LINK_LOCAL_V6_PEER),
        VOIP_PORT,
        UDP_PAYLOAD,
    );
    let mut pkt = original.clone();
    fx.run(&mut pkt);
    assert_unmodified(only(take_sent()), &original);
    assert_eq!(fx.udp_v6_queue.len(), 1);
}

#[test]
fn n8_relay_replies_are_reflected_to_the_client_only_with_a_session() {
    const CLIENT_PORT_WITH: u16 = 40360;
    const CLIENT_PORT_WITHOUT: u16 = 40361;
    for family in families() {
        let fx = Fixture::new(|_| {});
        let relay_port = fx.relay_port();
        fx.ctrl.nat_table.insert_session(session_entry(
            family.client,
            CLIENT_PORT_WITH,
            family.public,
            HTTPS_PORT,
            RuleAction::Direct,
        ));
        // Relay reply: client:relay_port -> orig_dst:client_port.
        let mut pkt = tcp_packet(
            family.client,
            relay_port,
            family.public,
            CLIENT_PORT_WITH,
            TCP_FLAG_ACK_BIT,
        );
        fx.run(&mut pkt);
        let sent = only(take_sent());
        assert_eq!(
            tcp_endpoints(&sent.bytes),
            (family.public, HTTPS_PORT, family.client, CLIENT_PORT_WITH)
        );
        assert!(!sent.outbound);
        assert!(!sent.impostor);

        // No session: the teardown packet never reaches the wire.
        let mut pkt = tcp_packet(
            family.client,
            relay_port,
            family.public,
            CLIENT_PORT_WITHOUT,
            TCP_FLAG_ACK_BIT,
        );
        fx.run(&mut pkt);
        assert!(take_sent().is_empty());
    }
}

#[test]
fn n9_packets_of_a_known_flow_follow_the_session_action() {
    const CLIENT_PORT_REFLECT: u16 = 40370;
    const CLIENT_PORT_BLOCK: u16 = 40371;
    for family in families() {
        let fx = Fixture::new(|_| {});
        fx.ctrl.nat_table.insert_session(session_entry(
            family.client,
            CLIENT_PORT_REFLECT,
            family.public,
            HTTPS_PORT,
            RuleAction::Direct,
        ));
        let mut pkt = tcp_packet(
            family.client,
            CLIENT_PORT_REFLECT,
            family.public,
            HTTPS_PORT,
            TCP_FLAG_ACK_BIT,
        );
        fx.run(&mut pkt);
        assert_reflected(
            &only(take_sent()),
            family.client,
            CLIENT_PORT_REFLECT,
            family.public,
            fx.relay_port(),
        );

        // A session whose action is not a relay action leaves the packet unmodified.
        fx.ctrl.nat_table.insert_session(session_entry(
            family.client,
            CLIENT_PORT_BLOCK,
            family.public,
            HTTPS_PORT,
            RuleAction::Block,
        ));
        let original = tcp_packet(
            family.client,
            CLIENT_PORT_BLOCK,
            family.public,
            HTTPS_PORT,
            TCP_FLAG_ACK_BIT,
        );
        let mut pkt = original.clone();
        fx.run(&mut pkt);
        assert_unmodified(only(take_sent()), &original);
    }
}

#[test]
fn n10_unresolved_syns_are_queued_except_dns_which_is_dispatched() {
    const SCAN_START: u16 = 40380;
    let [src_port_queued, src_port_dns] =
        unowned_ports(SCAN_START, ProcessResolver::find_pid_for_tcp_port);
    for family in families() {
        let fx = Fixture::new(|_| {});
        let mut pkt = syn_packet(family.client, src_port_queued, family.public, HTTPS_PORT);
        fx.run(&mut pkt);
        assert!(take_sent().is_empty());
        let (v4_len, v6_len) = (fx.syn_queue.len(), fx.syn_v6_queue.len());
        assert_eq!(
            (v4_len, v6_len),
            if family.client.is_ipv4() {
                (1, 0)
            } else {
                (0, 1)
            }
        );

        // Unresolved TCP/53: dispatched at once to the local resolver.
        let mut pkt = syn_packet(family.client, src_port_dns, family.public, DNS_PORT);
        fx.run(&mut pkt);
        assert_reflected(
            &only(take_sent()),
            family.client,
            src_port_dns,
            family.public,
            fx.relay_port(),
        );
        assert_eq!(
            fx.session(&flow_key(
                family.client,
                src_port_dns,
                family.public,
                DNS_PORT
            ))
            .expect("session")
            .matched_rule_name,
            LOCAL_RESOLVER_RULE_NAME
        );
        assert_eq!(
            (fx.syn_queue.len(), fx.syn_v6_queue.len()),
            (v4_len, v6_len)
        );
    }
}

#[test]
fn n11_non_first_fragments_and_other_protocols_are_released_untouched() {
    const SRC_PORT: u16 = 40390;
    // Kill switch on: nothing below may be dropped by a rule path.
    let fx = Fixture::new(|profile| {
        profile.security_policy.kill_switch_enabled = true;
    });

    // IPv4 non-first fragment of a TCP datagram.
    let mut original = tcp_packet(
        IpAddr::V4(CLIENT_V4),
        SRC_PORT,
        IpAddr::V4(PUBLIC_V4),
        HTTPS_PORT,
        TCP_FLAG_ACK_BIT,
    );
    original[6..8].copy_from_slice(&IPV4_FRAG_OFFSET_FIELD.to_be_bytes());
    let mut pkt = original.clone();
    fx.run(&mut pkt);
    assert_unmodified(only(take_sent()), &original);

    // IPv6 non-first fragment whose fragment header announces TCP.
    let mut original = vec![0u8; IPV6_HEADER_LEN + IPV6_FRAG_HEADER_LEN + ICMP_ECHO_BYTES];
    original[0] = IPV6_VERSION_BYTE;
    original[4..6]
        .copy_from_slice(&((IPV6_FRAG_HEADER_LEN + ICMP_ECHO_BYTES) as u16).to_be_bytes());
    original[6] = IPV6_FRAGMENT_NEXT_HEADER;
    original[7] = TTL;
    original[8..24].copy_from_slice(&CLIENT_V6.octets());
    original[24..40].copy_from_slice(&PUBLIC_V6.octets());
    original[IPV6_HEADER_LEN] = IPPROTO_TCP;
    original[IPV6_HEADER_LEN + 2..IPV6_HEADER_LEN + 4]
        .copy_from_slice(&IPV6_FRAG_OFFSET_FIELD.to_be_bytes());
    let mut pkt = original.clone();
    fx.run(&mut pkt);
    assert_unmodified(only(take_sent()), &original);

    // ICMP and ICMPv6 are neither TCP nor UDP.
    let original = ip_packet(
        ICMPV4_PROTOCOL,
        IpAddr::V4(CLIENT_V4),
        IpAddr::V4(PUBLIC_V4),
        &[0u8; ICMP_ECHO_BYTES],
    );
    let mut pkt = original.clone();
    fx.run(&mut pkt);
    assert_unmodified(only(take_sent()), &original);
    let original = ip_packet(
        ICMPV6_PROTOCOL,
        IpAddr::V6(CLIENT_V6),
        IpAddr::V6(PUBLIC_V6),
        &[0u8; ICMP_ECHO_BYTES],
    );
    let mut pkt = original.clone();
    fx.run(&mut pkt);
    assert_unmodified(only(take_sent()), &original);

    // A non-first UDP fragment without a remembered verdict is an orphan: dropped under the kill
    // switch, released without it.
    let mut orphan = udp_packet(
        IpAddr::V4(CLIENT_V4),
        SRC_PORT,
        IpAddr::V4(PUBLIC_V4),
        VOIP_PORT,
        &[0u8; UDP_FRAGMENT_PAYLOAD],
    );
    orphan[6..8].copy_from_slice(&IPV4_FRAG_OFFSET_FIELD.to_be_bytes());
    let mut pkt = orphan.clone();
    fx.run(&mut pkt);
    assert!(
        take_sent().is_empty(),
        "orphan UDP fragment is dropped under the kill switch"
    );
    let relaxed = Fixture::new(|_| {});
    let mut pkt = orphan.clone();
    relaxed.run(&mut pkt);
    assert_unmodified(only(take_sent()), &orphan);
}

#[test]
fn n12_a_pass_to_a_fake_ip_is_stopped_by_the_egress_guard() {
    const SRC_PORT_UDP: u16 = 40395;
    const SRC_PORT_TCP: u16 = 40396;
    let fx = Fixture::new(|_| {});
    let fake = fx
        .ctrl
        .dns
        .allocate_or_get("guard.example.com")
        .expect("fake IP");
    let client = IpAddr::V4(CLIENT_V4);
    let dst = IpAddr::V4(fake);

    // A self-port datagram goes straight to the final pass.
    let _guard = fx.ctrl.nat_table.register_self_udp_port(SRC_PORT_UDP);
    let mut pkt = udp_packet(client, SRC_PORT_UDP, dst, VOIP_PORT, UDP_PAYLOAD);
    fx.run(&mut pkt);
    assert!(take_sent().is_empty());
    let records = blocked_records(&fx);
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].block_reason,
        Some(BlockReason::FakeIpEgressGuard)
    );
    assert_eq!(records[0].target_port, VOIP_PORT);

    // So does a mid-flow TCP segment without a session.
    let mut pkt = tcp_packet(client, SRC_PORT_TCP, dst, HTTPS_PORT, TCP_FLAG_ACK_BIT);
    fx.run(&mut pkt);
    assert!(take_sent().is_empty());
    assert!(blocked_records(&fx)
        .iter()
        .any(|r| r.protocol == TransportProtocol::Tcp
            && r.block_reason == Some(BlockReason::FakeIpEgressGuard)));
}

// ---------------------------------------------------------------------------------------------
// Generic dispatch pins: log formats, handles, queues and loop cases
// ---------------------------------------------------------------------------------------------

/// Log entries whose text contains `needle`.
fn logs_containing(fx: &Fixture, needle: &str) -> Vec<(LogLevel, String)> {
    fx.logs()
        .into_iter()
        .filter(|(_, msg)| msg.contains(needle))
        .collect()
}

#[test]
fn syn_log_lines_keep_their_family_format() {
    const SRC_PORT_PROXY: u16 = 40440;
    const SRC_PORT_BLOCK: u16 = 40441;
    for family in families() {
        let v4 = family.client.is_ipv4();

        // Proxy: the Intercepted line.
        let fx = Fixture::new(|_| {});
        let mut pkt = syn_packet(family.client, SRC_PORT_PROXY, family.public, HTTPS_PORT);
        let resolved = fx.voip();
        fx.dispatch_syn(&mut pkt, resolved);
        let lines = logs_containing(&fx, "Intercepted");
        assert_eq!(lines.len(), 1, "one Intercepted line for {}", family.client);
        let (level, line) = &lines[0];
        assert_eq!(*level, LogLevel::Info);
        assert!(line.contains("resolvedVia="));
        if v4 {
            assert!(line.contains(&format!("Intercepted SYN PID={PID_VOIP} ")));
            assert!(line.contains(&format!(
                "{CLIENT_V4}:{SRC_PORT_PROXY} -> {PUBLIC_V4}:{HTTPS_PORT} [rule=\"{RULE_VOIP_NAME}\"]"
            )));
        } else {
            assert!(line.contains("Intercepted IPv6 SYN PID="));
            assert!(line.contains(&format!(
                "[{CLIENT_V6}]:{SRC_PORT_PROXY} -> [{PUBLIC_V6}]:{HTTPS_PORT} [rule="
            )));
        }

        // Block: the Blocked line.
        let fx = Fixture::new(|_| {});
        let mut pkt = syn_packet(family.client, SRC_PORT_BLOCK, family.public, HTTPS_PORT);
        let resolved = fx.blocked();
        fx.dispatch_syn(&mut pkt, resolved);
        if v4 {
            let lines = logs_containing(&fx, "Blocked SYN PID=");
            assert_eq!(lines.len(), 1);
            assert_eq!(lines[0].0, LogLevel::Warn);
            assert!(lines[0].1.contains("resolvedVia="));
            assert!(lines[0].1.contains(&format!(
                "-> {PUBLIC_V4}:{HTTPS_PORT} [rule=\"{RULE_BLOCKED_NAME}\"]"
            )));
        } else {
            let lines = logs_containing(&fx, "Blocked IPv6 SYN PID=");
            assert_eq!(lines.len(), 1);
            assert_eq!(lines[0].0, LogLevel::Warn);
            assert!(lines[0]
                .1
                .contains(&format!("-> [{PUBLIC_V6}]:{HTTPS_PORT} [rule=")));
            assert!(logs_containing(&fx, "Blocked IPv6 SYN")
                .iter()
                .all(|(_, msg)| !msg.contains("resolvedVia")));
            assert!(logs_containing(&fx, "Blocked SYN PID=").is_empty());
        }
    }
}

#[test]
fn d7_dot_syn_block_log_line_is_emitted_by_ipv4_only() {
    const SRC_PORT: u16 = 40442;
    for family in families() {
        let fx = Fixture::new(|profile| {
            profile.security_policy.block_encrypted_dns_bypass = true;
        });
        let mut pkt = syn_packet(family.client, SRC_PORT, family.public, DOT_PORT);
        let resolved = fx.plain();
        fx.dispatch_syn(&mut pkt, resolved);
        if family.client.is_ipv4() {
            let lines = logs_containing(&fx, "Blocked SYN");
            assert_eq!(lines.len(), 1);
            assert_eq!(lines[0].0, LogLevel::Warn);
            assert!(lines[0]
                .1
                .contains(&format!("[rule=\"{ENCRYPTED_DNS_POLICY_RULE_NAME}\"]")));
        } else {
            assert!(logs_containing(&fx, "Blocked IPv6 SYN").is_empty());
        }
    }
}

#[test]
fn tcp_53_to_an_excluded_upstream_is_reflected_on_ipv6_only() {
    const SRC_PORT: u16 = 40443;
    for family in families() {
        let fx = Fixture::new(|_| {});
        fx.ctrl
            .nat_table
            .set_upstream_endpoints(vec![(family.public, DNS_PORT)]);
        let original = syn_packet(family.client, SRC_PORT, family.public, DNS_PORT);
        let mut pkt = original.clone();
        let resolved = fx.plain();
        fx.dispatch_syn(&mut pkt, resolved);
        let key = flow_key(family.client, SRC_PORT, family.public, DNS_PORT);
        if family.client.is_ipv6() {
            assert_reflected(
                &only(take_sent()),
                family.client,
                SRC_PORT,
                family.public,
                fx.relay_port(),
            );
            assert_eq!(
                fx.session(&key).expect("session").matched_rule_name,
                LOCAL_RESOLVER_RULE_NAME
            );
        } else {
            assert_unmodified(only(take_sent()), &original);
            assert!(fx.session(&key).is_none());
        }
    }
}

#[test]
fn dot_syn_to_an_excluded_endpoint_passes_unmodified_in_both_families() {
    const SRC_PORT: u16 = 40444;
    for family in families() {
        let fx = Fixture::new(|profile| {
            profile.security_policy.block_encrypted_dns_bypass = true;
        });
        fx.ctrl
            .nat_table
            .set_upstream_endpoints(vec![(family.public, DOT_PORT)]);
        let original = syn_packet(family.client, SRC_PORT, family.public, DOT_PORT);
        let mut pkt = original.clone();
        let resolved = fx.plain();
        fx.dispatch_syn(&mut pkt, resolved);
        assert_unmodified(only(take_sent()), &original);
        assert!(fx
            .session(&flow_key(family.client, SRC_PORT, family.public, DOT_PORT))
            .is_none());
        assert!(fx.connections().is_empty());
    }
}

#[test]
fn network_loop_paths_keep_the_handle_they_used_after_a_reload() {
    const SRC_PORT_BASE: u16 = 40450;
    for (index, family) in families().into_iter().enumerate() {
        let ipv6 = family.client.is_ipv6();
        let src_port = SRC_PORT_BASE + (index * 4) as u16;

        // Resolved general UDP, Direct: injected on the shared handle current at dispatch time.
        let fx = Fixture::new(|_| {});
        fx.simulate_handle_reload();
        fx.own_udp_port(ipv6, src_port, PID_PLAIN);
        fx.plain();
        let original = udp_packet(
            family.client,
            src_port,
            family.public,
            VOIP_PORT,
            UDP_PAYLOAD,
        );
        let mut pkt = original.clone();
        fx.run(&mut pkt);
        let sent = only(take_sent());
        assert_eq!(sent.handle, RELOADED_HANDLE, "general UDP, ipv6={ipv6}");
        assert_unmodified(sent, &original);

        // DNS fast path: forged reply on the handle of the loop context.
        let fx = Fixture::new(|_| {});
        fx.simulate_handle_reload();
        let mut pkt = udp_packet(
            family.client,
            src_port + 1,
            family.public,
            DNS_PORT,
            &dns_query(FAST_NAME),
        );
        fx.run(&mut pkt);
        assert_eq!(only(take_sent()).handle, FAKE_HANDLE, "DNS, ipv6={ipv6}");

        // QUIC reject: ICMP Port Unreachable on the handle of the loop context.
        let fx = Fixture::new(|profile| {
            profile.security_policy.block_quic_udp_443 = true;
        });
        fx.simulate_handle_reload();
        let mut pkt = udp_packet(
            family.client,
            src_port + 2,
            family.public,
            HTTPS_PORT,
            UDP_PAYLOAD,
        );
        fx.run(&mut pkt);
        assert_eq!(only(take_sent()).handle, FAKE_HANDLE, "QUIC, ipv6={ipv6}");

        // TCP SYN dispatch: released on the handle of the loop context.
        let fx = Fixture::new(|_| {});
        fx.simulate_handle_reload();
        fx.ctrl
            .nat_table
            .record_socket_event(SocketKey::new(IPPROTO_TCP, ipv6, src_port + 3), PID_PLAIN);
        fx.plain();
        let original = syn_packet(family.client, src_port + 3, family.public, HTTPS_PORT);
        let mut pkt = original.clone();
        fx.run(&mut pkt);
        let sent = only(take_sent());
        assert_eq!(sent.handle, FAKE_HANDLE, "TCP SYN, ipv6={ipv6}");
        assert_unmodified(sent, &original);
    }
}

#[test]
fn unresolved_udp_overflow_follows_the_kill_switch() {
    const SCAN_START: u16 = 40470;
    let [src_port] = unowned_ports(SCAN_START, ProcessResolver::find_pid_for_udp_port);
    for family in families() {
        let v4 = family.client.is_ipv4();
        for kill_switch in [true, false] {
            let fx = Fixture::new(|profile| {
                profile.security_policy.kill_switch_enabled = kill_switch;
            });
            let original = udp_packet(
                family.client,
                src_port,
                family.public,
                VOIP_PORT,
                UDP_PAYLOAD,
            );
            for _ in 0..=UDP_QUEUE_CAPACITY {
                let mut pkt = original.clone();
                fx.run(&mut pkt);
            }
            let (own_len, other_len) = if v4 {
                (fx.udp_queue.len(), fx.udp_v6_queue.len())
            } else {
                (fx.udp_v6_queue.len(), fx.udp_queue.len())
            };
            assert_eq!(own_len, UDP_QUEUE_CAPACITY);
            assert_eq!(other_len, 0);
            let nat = &fx.ctrl.nat_table;
            if kill_switch {
                assert!(take_sent().is_empty(), "the evicted datagram is dropped");
                assert_eq!(nat.dropped_unattributed_udp_count(), 1);
                assert_eq!(nat.reinjected_unattributed_udp_count(), 0);
            } else {
                assert_unmodified(only(take_sent()), &original);
                assert_eq!(nat.reinjected_unattributed_udp_count(), 1);
                assert_eq!(nat.dropped_unattributed_udp_count(), 0);
            }
        }
    }
}

#[test]
fn loop_case_b0_dns_server_syn_with_a_stale_session_passes_and_clears_it() {
    const SRC_PORT: u16 = 40480;
    for family in families() {
        let fx = Fixture::new(|_| {});
        fx.dns_server();
        fx.ctrl.nat_table.record_socket_event(
            SocketKey::new(IPPROTO_TCP, family.client.is_ipv6(), SRC_PORT),
            PID_DNS_SERVER,
        );
        let key = flow_key(family.client, SRC_PORT, family.public, DNS_PORT);
        fx.ctrl.nat_table.insert_session(session_entry(
            family.client,
            SRC_PORT,
            family.public,
            DNS_PORT,
            RuleAction::Direct,
        ));
        assert!(fx.session(&key).is_some());
        let original = syn_packet(family.client, SRC_PORT, family.public, DNS_PORT);
        let mut pkt = original.clone();
        fx.run(&mut pkt);
        assert_unmodified(only(take_sent()), &original);
        assert!(fx.session(&key).is_none(), "the stale session is removed");
        assert_eq!((fx.syn_queue.len(), fx.syn_v6_queue.len()), (0, 0));
        assert!(fx.connections().is_empty());
    }
}

/// PID of the Windows kernel, whose image cannot be read.
const PID_KERNEL: u32 = 4;
const SMB_PORT: u16 = 445;
/// Bound of the wait for a record written by a spawned task, and the pause between two looks.
const RECORD_PATIENCE: std::time::Duration = std::time::Duration::from_secs(5);
const RECORD_POLL: std::time::Duration = std::time::Duration::from_millis(10);
const LAN_V4: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);

/// The shipped profile: its rules, default Direct, kill switch on, unknown programs blocked.
fn shipped_policy(profile: &mut ProfileConfig) {
    let shipped = ProfileConfig::load_embedded_default().expect("ProfileConfig");
    profile.rules = shipped.rules;
    profile.default_action = shipped.default_action;
    profile.security_policy = shipped.security_policy;
}

#[test]
fn unattributed_smb_reaches_the_lan_and_not_the_internet() {
    const SRC_PORT: u16 = 40901;
    let fx = Fixture::new(shipped_policy);
    let kernel = Some((PID_KERNEL, PidResolutionSource::SocketLayer));
    assert!(fx
        .ctrl
        .process_resolver
        .resolve_by_pid(PID_KERNEL)
        .is_unattributed());
    let client = IpAddr::V4(CLIENT_V4);
    let lan = IpAddr::V4(LAN_V4);

    let syn = syn_packet(client, SRC_PORT, lan, SMB_PORT);
    let mut pkt = syn.clone();
    fx.dispatch_syn(&mut pkt, kernel);
    assert_unmodified(only(take_sent()), &syn);

    let datagram = udp_packet(client, SRC_PORT, lan, SMB_PORT, b"smb");
    fx.dispatch_udp(&datagram, kernel);
    assert_unmodified(only(take_sent()), &datagram);

    let public = IpAddr::V4(PUBLIC_V4);
    let mut pkt = syn_packet(client, SRC_PORT + 1, public, SMB_PORT);
    fx.dispatch_syn(&mut pkt, kernel);
    assert_rst(&only(take_sent()), client, SRC_PORT + 1, public, SMB_PORT);
}

#[test]
fn unattributed_udp_blocked_by_the_worker_stays_blocked_in_the_forwarder() {
    const SRC_PORT: u16 = 40903;
    // A second evaluation would answer with the default proxy instead of the block.
    let fx = Fixture::new(|profile| {
        shipped_policy(profile);
        profile.rules.clear();
        profile.default_action = RuleAction::Proxy {
            target_id: "missing-proxy".to_string(),
        };
    });
    let client = IpAddr::V4(CLIENT_V4);
    let datagram = udp_packet(client, SRC_PORT, IpAddr::V4(PUBLIC_V4), VOIP_PORT, b"leak");
    let unattributed = fx.unattributed();
    fx.dispatch_udp(&datagram, unattributed);
    fx.runtime.block_on(async {
        let deadline = tokio::time::Instant::now() + RECORD_PATIENCE;
        while fx.connections().is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(RECORD_POLL).await;
        }
    });

    let records = fx.connections();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records[0].status, ConnectionStatus::Blocked);
    assert_eq!(
        records[0].block_reason,
        Some(BlockReason::UnknownProcessPolicy)
    );
}
