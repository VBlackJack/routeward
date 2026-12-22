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

use super::decision::{
    recv_failure_action, should_reflect_direct_syn, NetworkPorts, RecvFailureAction,
};
use super::family::{FlowMeta, TcpFlowMeta, UdpFlowMeta};
use super::fragments::{
    decide_first_udp_fragment, decide_orphan_fragment, first_fragment_is_dns_query,
    is_dns_query_header,
};
use super::icmp_limit::{IcmpFlowKey, IcmpRateLimiter};
use super::verdict::{
    classify_outbound_udp, decide_resolved_udp, dns_server_dst_eligible, dns_server_syn_prefilter,
    existing_session_reflects, ipv6_tcp_dns_local_resolver, needs_payload_inspection,
    syn_dispatch_now, UdpClass, UdpPlan, UdpPolicy,
};
use super::*;
use crate::interceptor::dns_server_exempt::{
    blocked_dns_connection_record, dns_server_block_match, DnsProto,
};
use crate::interceptor::nat::PacketSourcePort;
use crate::interceptor::policy::{
    block_reason_for_decision, ENCRYPTED_DNS_POLICY_RULE_ID, ENCRYPTED_DNS_POLICY_RULE_NAME,
    QUIC_POLICY_RULE_ID, QUIC_POLICY_RULE_NAME, QUIC_PROCESS_NAME,
};
use crate::interceptor::ROUTE_DIRECT_LABEL;
use crate::process::ProcessIdentity;
use crate::telemetry::{udp_flow_key, BlockReason, BlockedRecord};

/// One outbound datagram routed DIRECT, as recorded in telemetry.
struct DirectUdpDatagram<'a> {
    proc_id: &'a ProcessIdentity,
    res_source: PidResolutionSource,
    src: SocketAddr,
    dst: SocketAddr,
    domain: Option<&'a str>,
    rule_name: &'a str,
    payload_len: u64,
}

/// Everything the network receive loop hands to [`WinDivertInterceptor::handle_network_packet`].
struct NetLoopCtx {
    ctrl_net: RouteWardController,
    api: WinDivertApi,
    /// Handle used to receive and to reinject outbound packets.
    handle: *mut c_void,
    /// Handle shared with the engine: zeroed by `stop`, replaced by a live reload.
    shared_net_handle: Arc<AtomicUsize>,
    active_net: Arc<AtomicBool>,
    rt_handle: tokio::runtime::Handle,
    syn_queue_producer: PendingSynQueue<(Vec<u8>, WinDivertAddress)>,
    syn_v6_queue_producer: PendingSynQueue<(Vec<u8>, WinDivertAddress), Ipv6TransportPacketMeta>,
    udp_queue_producer: PendingUdpQueue<(Vec<u8>, WinDivertAddress)>,
    udp_v6_queue_producer: PendingUdpQueue<(Vec<u8>, WinDivertAddress), Ipv6TransportPacketMeta>,
    ports: NetworkPorts,
    relay_port: u16,
}

/// What the UDP dispatch helpers need besides the packet: the controller, the engine state the
/// asynchronous forwarders read later, and the handle injected packets go to right now.
struct UdpPathCtx<'a> {
    ctrl: &'a RouteWardController,
    active: &'a Arc<AtomicBool>,
    api: &'a WinDivertApi,
    shared_net_handle: &'a Arc<AtomicUsize>,
    rt_handle: &'a tokio::runtime::Handle,
    net_handle: *mut c_void,
}

impl UdpPathCtx<'_> {
    /// The same context with `net_handle` re-read from the shared handle, which a live reload may
    /// have replaced since the context was built.
    fn with_current_net_handle(&self) -> UdpPathCtx<'_> {
        UdpPathCtx {
            ctrl: self.ctrl,
            active: self.active,
            api: self.api,
            shared_net_handle: self.shared_net_handle,
            rt_handle: self.rt_handle,
            net_handle: self.shared_net_handle.load(Ordering::Acquire) as *mut c_void,
        }
    }
}

/// How a failed `WinDivertSend` of an injected packet is reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InjectFailure {
    /// Log a rate-limited warning.
    Warn,
    /// Say nothing: the packet is a best-effort answer.
    Silent,
}

/// What the data path does with a flow that belongs to a DNS server process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DnsServerFlowAction {
    /// Send the packet unmodified: no Fake-IP, no NAT session.
    Pass,
    /// An explicit Block rule that names the process drops the packet.
    Drop,
}

/// Capacity of the queue between the socket-layer listener and the DNS server PID resolver.
const DNS_SERVER_PID_QUEUE_LEN: usize = 256;
/// A PID already looked at is not resolved again before this delay.
const DNS_SERVER_PID_RECHECK: Duration = Duration::from_secs(60);
/// Upper bound of the PIDs remembered by the DNS server PID resolver.
const DNS_SERVER_PID_MAX_CHECKED: usize = 4096;
/// Rate-limit category of the per-query exemption log.
const DNS_SERVER_PASS_LOG_KEY: &str = "dns_server_exempt_pass";
/// Rate-limit category of the per-query block log.
const DNS_SERVER_BLOCK_LOG_KEY: &str = "dns_server_exempt_block";
/// Name of the NAT session that sends DNS-over-TCP to the local resolver.
const DNS_LOCAL_RESOLVER_RULE_NAME: &str = "DNS:LocalResolver";
/// Process label of the encrypted DNS record of an IPv4 UDP datagram.
const UDP_DOT_LABEL_IPV4: &str = "udp-853";
/// Process label of the encrypted DNS record of an IPv6 UDP datagram.
const UDP_DOT_LABEL_IPV6: &str = "ipv6-dns";
/// Rate-limit category of the failed packet injection warning.
#[cfg(windows)]
const WINDIVERT_INJECT_FAILED_LOG_KEY: &str = "windivert_inject_failed";

impl WinDivertInterceptor {
    /// Decides whether a port-53 flow of local port `src_port` belongs to a DNS server process.
    ///
    /// Receive-thread safe: only the tracker's port and PID sets and the socket-layer PID cache
    /// are read, never a socket table. `resolved_pid` is the PID the caller already resolved. Costs
    /// one atomic load when no DNS server process is known.
    fn dns_server_flow_action(
        ctrl: &RouteWardController,
        proto: DnsProto,
        src_ip: IpAddr,
        src_port: u16,
        resolved_pid: Option<u32>,
        dst: IpAddr,
    ) -> Option<DnsServerFlowAction> {
        let tracker = &ctrl.dns_server_tracker;
        if tracker.is_empty() {
            return None;
        }
        let protocol = match proto {
            DnsProto::Udp => IPPROTO_UDP,
            DnsProto::Tcp => IPPROTO_TCP,
        };
        // A dual-stack socket is reported on the IPv6 family while it may send IPv4: look at both.
        let ipv6 = src_ip.is_ipv6();
        let pid = resolved_pid.or_else(|| {
            [ipv6, !ipv6].into_iter().find_map(|v6| {
                ctrl.nat_table
                    .try_resolve_pid_nonblocking(SocketKey::new(protocol, v6, src_port), |_| None)
                    .map(|(pid, _)| pid)
            })
        });
        // A known owner decides alone: a port left in the set by a closed socket must not exempt
        // another process that reused the number before the next rescan. Without a known owner,
        // the socket table owner of the port (matched on family and local address) decides.
        let owner = match pid {
            Some(pid) => tracker.is_exempt_pid(pid).then_some(pid),
            None => tracker.exempt_port_owner(proto, src_port, src_ip),
        };
        let owner = owner?;
        // The owner PID resolves the real process, so an explicit Block rule that names the DNS
        // server still matches and the logs show its PID and name.
        // The tracker already knows the image name: fall back to it so a failing image query is
        // cached by the resolver instead of being repeated for every packet on this thread.
        let identity = match tracker.pid_name(owner) {
            Some(name) => ctrl
                .process_resolver
                .resolve_by_pid_with_fallback(owner, &name),
            None => ctrl.process_resolver.resolve_by_pid(owner),
        };
        let block_rule = {
            let prof = ctrl.profile.read();
            dns_server_block_match(&prof.rules, &prof.default_action, &identity, dst, proto)
        };
        if let Some((rule_id, rule_name)) = block_rule {
            ctrl.push_rate_limited_warn(
                DNS_SERVER_BLOCK_LOG_KEY,
                COMPONENT_WINDIVERT,
                format!(
                    "Blocked DNS server query PID={} process=\"{}\" -> {}:53 [rule=\"{}\"]",
                    identity.pid, identity.name, dst, rule_name
                ),
            );
            ctrl.telemetry.record_connection(
                blocked_dns_connection_record(&identity, dst, proto, rule_name, Some(rule_id)),
                false,
            );
            return Some(DnsServerFlowAction::Drop);
        }
        tracing::debug!(
            component = COMPONENT_WINDIVERT,
            "DNS server query passed through PID={} process=\"{}\" src_port={} -> {}:53",
            identity.pid,
            identity.name,
            src_port,
            dst
        );
        ctrl.push_rate_limited_info(
            DNS_SERVER_PASS_LOG_KEY,
            COMPONENT_WINDIVERT,
            format!(
                "DNS server query passed through unmodified PID={} process=\"{}\" -> {}:53",
                identity.pid, identity.name, dst
            ),
        );
        Some(DnsServerFlowAction::Pass)
    }

    /// Handles an outbound UDP port-53 datagram of a DNS server process: `true` when it was
    /// consumed (passed unmodified or dropped), `false` when the normal DNS path must go on.
    #[allow(clippy::too_many_arguments)]
    fn handle_dns_server_udp(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &[u8],
        addr: &WinDivertAddress,
        src_ip: IpAddr,
        src_port: u16,
        dst: IpAddr,
        payload: &[u8],
    ) -> bool {
        if !is_dns_query_header(payload) {
            return false;
        }
        match Self::dns_server_flow_action(ctrl, DnsProto::Udp, src_ip, src_port, None, dst) {
            None => false,
            Some(DnsServerFlowAction::Pass) => {
                Self::send_packet_guarded(ctrl, api, net_handle, packet, addr);
                true
            }
            Some(DnsServerFlowAction::Drop) => true,
        }
    }

    /// Handles the SYN of an outbound TCP port-53 flow of a DNS server process: `true` when it was
    /// consumed. Any stale NAT session of the same 4-tuple is removed first so that later
    /// segments are not reflected to the relay.
    #[allow(clippy::too_many_arguments)]
    fn handle_dns_server_syn(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &[u8],
        addr: &WinDivertAddress,
        flow_key: &crate::interceptor::nat::OutboundFlowKey,
        src_ip: IpAddr,
        src_port: u16,
        dst: IpAddr,
        resolved_pid: Option<u32>,
    ) -> bool {
        let Some(action) =
            Self::dns_server_flow_action(ctrl, DnsProto::Tcp, src_ip, src_port, resolved_pid, dst)
        else {
            return false;
        };
        ctrl.nat_table.remove_session_by_flow(flow_key);
        if action == DnsServerFlowAction::Pass {
            Self::send_packet_guarded(ctrl, api, net_handle, packet, addr);
        }
        true
    }
}

#[cfg(windows)]
impl WinDivertInterceptor {
    /// Records a DIRECT UDP datagram on its aggregated flow: the first datagram creates the
    /// telemetry record and an INFO log, later datagrams only update the byte counters.
    fn record_direct_udp_datagram(ctrl: &RouteWardController, dgram: &DirectUdpDatagram<'_>) {
        let flow_key = udp_flow_key(dgram.src, dgram.dst, ROUTE_DIRECT_LABEL);
        let started = ctrl.telemetry.record_udp_datagram(
            &flow_key,
            || TrackedConnection {
                id: Uuid::new_v4().to_string(),
                pid: dgram.proc_id.pid,
                process_name: dgram.proc_id.name.clone(),
                process_path: dgram.proc_id.executable_path.clone(),
                target_host: dgram.dst.ip().to_string(),
                resolved_domain: dgram.domain.map(str::to_string),
                target_port: dgram.dst.port(),
                protocol: TransportProtocol::Udp,
                matched_rule: dgram.rule_name.to_string(),
                route_label: ROUTE_DIRECT_LABEL.to_string(),
                latency_ms: 0,
                rx_bytes: 0,
                tx_bytes: 0,
                status: ConnectionStatus::Active,
                started_at: Utc::now(),
                error_detail: None,
                block_reason: None,
                matched_rule_id: None,
                proxy_id: None,
                target_ip: None,
                simulated: false,
            },
            false,
            0,
            dgram.payload_len,
        );
        if started {
            ctrl.telemetry.push_log(
                LogLevel::Info,
                COMPONENT_WINDIVERT,
                format!(
                    "Routed UDP flow PID={} process=\"{}\" exe=\"{}\" resolvedVia={} {} -> {} (domain={:?}) via DIRECT [rule=\"{}\"]",
                    dgram.proc_id.pid,
                    dgram.proc_id.name,
                    dgram.proc_id.executable_path,
                    dgram.res_source.as_str(),
                    dgram.src,
                    dgram.dst,
                    dgram.domain,
                    dgram.rule_name
                ),
            );
        } else {
            tracing::debug!(
                component = COMPONENT_WINDIVERT,
                "UDP datagram {} -> {} ({} bytes) on existing DIRECT flow",
                dgram.src,
                dgram.dst,
                dgram.payload_len
            );
        }
    }

    /// `true` when an ICMP rejection may be injected for this flow now: at most one per flow and
    /// window, so a retransmitting application cannot make RouteWard forge a message per packet.
    fn icmp_rejection_allowed(
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    ) -> bool {
        static LIMITER: std::sync::LazyLock<IcmpRateLimiter> =
            std::sync::LazyLock::new(IcmpRateLimiter::new);
        LIMITER.allow(
            IcmpFlowKey {
                src_ip,
                src_port,
                dst_ip,
                dst_port,
            },
            Instant::now(),
        )
    }

    /// Injects `packet` toward the local stack as an inbound packet, copying the interface indexes of
    /// `reply_addr`. Returns `false` when `WinDivertSend` fails or the handle is closed. A failed
    /// send logs a rate-limited warning when `failure` is [`InjectFailure::Warn`], so a silently
    /// failing injection is visible instead of looking like a plain drop.
    fn inject_inbound(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &mut [u8],
        mut reply_addr: WinDivertAddress,
        failure: InjectFailure,
    ) -> bool {
        // `stop` swaps the shared handle to null before closing it: never send on a closed handle.
        if net_handle.is_null() {
            return false;
        }
        reply_addr.set_outbound(false);
        reply_addr.clear_impostor();
        let mut send_len: u32 = 0;
        let sent = unsafe {
            let _ = (api.calc_checksums)(
                packet.as_mut_ptr() as *mut c_void,
                packet.len() as u32,
                &mut reply_addr as *mut WinDivertAddress,
                0,
            );
            (api.send)(
                net_handle,
                packet.as_ptr() as *const c_void,
                packet.len() as u32,
                &mut send_len,
                &reply_addr as *const WinDivertAddress,
            )
        };
        if sent != 0 {
            return true;
        }
        if failure == InjectFailure::Warn {
            let os_error = std::io::Error::last_os_error();
            ctrl.push_rate_limited_warn(
                WINDIVERT_INJECT_FAILED_LOG_KEY,
                COMPONENT_WINDIVERT,
                format!(
                    "WinDivertSend failed to inject a {}-byte inbound packet: {}",
                    packet.len(),
                    os_error
                ),
            );
        }
        false
    }

    /// [`Self::inject_inbound`] that reports a failed send with a rate-limited warning.
    fn inject_inbound_packet(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &mut [u8],
        reply_addr: WinDivertAddress,
    ) -> bool {
        Self::inject_inbound(
            ctrl,
            api,
            net_handle,
            packet,
            reply_addr,
            InjectFailure::Warn,
        )
    }

    /// Turns an outbound packet into an inbound one (the reflection trick) and recomputes its
    /// checksums in place.
    fn mark_inbound_and_checksum(
        api: &WinDivertApi,
        packet: &mut [u8],
        addr: &mut WinDivertAddress,
    ) {
        addr.set_outbound(false);
        addr.clear_impostor();
        unsafe {
            let _ = (api.calc_checksums)(
                packet.as_mut_ptr() as *mut c_void,
                packet.len() as u32,
                addr as *mut WinDivertAddress,
                0,
            );
        }
    }

    /// Reflects an outbound client packet to the local relay and marks it inbound. Returns `false`
    /// and leaves the packet untouched when it cannot be reflected.
    fn reflect_outbound_and_mark<M: TcpFlowMeta>(
        api: &WinDivertApi,
        packet: &mut [u8],
        addr: &mut WinDivertAddress,
        meta: &M,
        relay_port: u16,
    ) -> bool {
        if !meta.reflect_outbound(packet, relay_port) {
            return false;
        }
        Self::mark_inbound_and_checksum(api, packet, addr);
        true
    }

    /// Reflects an outbound relay reply to its client and marks it inbound. Returns `false` and
    /// leaves the packet untouched when it cannot be reflected.
    fn reflect_relay_reply_and_mark<M: TcpFlowMeta>(
        api: &WinDivertApi,
        packet: &mut [u8],
        addr: &mut WinDivertAddress,
        meta: &M,
        session: &NatSessionEntry,
    ) -> bool {
        if !meta.reflect_relay_reply(packet, session) {
            return false;
        }
        Self::mark_inbound_and_checksum(api, packet, addr);
        true
    }

    /// Records a NAT session of `meta`'s flow for the process `proc_id`.
    fn insert_nat_session<M: FlowMeta>(
        ctrl: &RouteWardController,
        meta: &M,
        proc_id: ProcessIdentity,
        res_source: PidResolutionSource,
        action: RuleAction,
        matched_rule_name: String,
    ) {
        let (src, dst) = meta.endpoints();
        ctrl.nat_table.insert_session(NatSessionEntry {
            client_ip: src.ip(),
            client_port: src.port(),
            orig_dst_ip: dst.ip(),
            orig_dst_port: dst.port(),
            pid: proc_id.pid,
            process_name: proc_id.name,
            process_path: proc_id.executable_path,
            resolution_source: res_source,
            action,
            matched_rule_name,
            created_at: Instant::now(),
        });
    }

    /// Evaluates the routing rules of a flow of `proc_id`. An unattributed process only follows
    /// the rules that are safe without knowing the program, else the unknown-process policy.
    fn evaluate_flow_rule(
        ctrl: &RouteWardController,
        proc_id: &ProcessIdentity,
        src_port: u16,
        dst_ip_str: &str,
        dst_port: u16,
        protocol: TransportProtocol,
    ) -> crate::rules::RuleEvaluationResult {
        let request = ConnectionRequest {
            process_name: proc_id.name.clone(),
            process_path: Some(proc_id.executable_path.clone()),
            target_host: dst_ip_str.to_string(),
            target_ip: Some(dst_ip_str.to_string()),
            target_port: dst_port,
            protocol,
        };
        if proc_id.is_unattributed() {
            ctrl.evaluate_unattributed(
                COMPONENT_WINDIVERT,
                src_port,
                &request,
                "process image unavailable",
            )
        } else {
            ctrl.evaluate_rule(&request)
        }
    }

    /// Records a TCP SYN blocked by a rule in the telemetry.
    fn record_blocked_syn(
        ctrl: &RouteWardController,
        proc_id: ProcessIdentity,
        eval: crate::rules::RuleEvaluationResult,
        dst_ip_str: String,
        dst_port: u16,
    ) {
        ctrl.telemetry.record_connection(
            TrackedConnection::blocked(
                BlockedRecord::new(
                    block_reason_for_decision(Some(&eval.matched_rule_id), &eval.matched_rule_name),
                    TransportProtocol::Tcp,
                    eval.matched_rule_name,
                )
                .process(proc_id.name, proc_id.executable_path, proc_id.pid)
                .target(dst_ip_str.clone(), dst_port)
                .with_ip(Some(dst_ip_str))
                .with_domain(eval.effective_domain)
                .with_rule_id(eval.matched_rule_id),
            ),
            false,
        );
    }

    /// Refuses a blocked outbound SYN at once with an injected TCP RST, so the application gets
    /// "connection refused" instead of waiting for its connect timeout. Best effort: the SYN is
    /// never forwarded either way, and a SYN that cannot be answered stays a silent drop.
    fn reject_blocked_syn(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &[u8],
        addr: &WinDivertAddress,
    ) {
        let rst = match packet.first().map(|b| b >> 4) {
            Some(4) => build_forged_ipv4_tcp_rst(packet),
            Some(6) => build_forged_ipv6_tcp_rst(packet),
            _ => None,
        };
        if let Some(mut rst) = rst {
            Self::inject_inbound_packet(ctrl, api, net_handle, &mut rst, *addr);
        }
    }

    /// Refuses a blocked UDP datagram with an ICMP (or ICMPv6) Port Unreachable, like a closed
    /// port, at most once per flow and rate-limit window.
    fn reject_udp_with_icmp<M: UdpFlowMeta>(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &[u8],
        addr: &WinDivertAddress,
        meta: &M,
    ) {
        let (src, dst) = meta.endpoints();
        if !Self::icmp_rejection_allowed(src.ip(), src.port(), dst.ip(), dst.port()) {
            return;
        }
        if let Some(mut reply) = meta.forged_port_unreachable(packet) {
            Self::inject_inbound_packet(ctrl, api, net_handle, &mut reply, *addr);
        }
    }

    pub(super) fn send_packet_guarded(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &[u8],
        addr: &WinDivertAddress,
    ) {
        // `stop` swaps the shared handle to null before closing it: never send on a closed handle.
        if net_handle.is_null() {
            return;
        }
        if ctrl.check_and_block_outbound_fake_ip_packet(
            packet,
            addr.is_outbound(),
            COMPONENT_WINDIVERT,
        ) {
            return;
        }
        let mut send_len: u32 = 0;
        unsafe {
            let _ = (api.send)(
                net_handle,
                packet.as_ptr() as *const c_void,
                packet.len() as u32,
                &mut send_len,
                addr as *const WinDivertAddress,
            );
        }
    }

    /// Case B guard: a SYN whose flow key already has a NAT session must still meet the DNS
    /// server handling first, otherwise the stale session reflects it to the relay and the session
    /// is never removed. `true` when the SYN was consumed.
    fn dns_server_syn_before_session<M: TcpFlowMeta>(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &[u8],
        addr: &WinDivertAddress,
        meta: &M,
    ) -> bool {
        let (src, dst) = meta.endpoints();
        if !dns_server_syn_prefilter(
            meta.syn_only(),
            dst.port(),
            ctrl.constants.dns.dns_standard_port,
            || ctrl.dns_server_tracker.is_empty(),
            || ctrl.nat_table.is_self_tcp_port(src.port()),
        ) {
            return false;
        }
        let pid_opt = ctrl
            .nat_table
            .try_resolve_pid_nonblocking(
                meta.tcp_socket_key(),
                ProcessResolver::find_pid_for_tcp_port,
            )
            .map(|(pid, _)| pid);
        if ctrl.nat_table.is_self_pid(pid_opt) || !dns_server_dst_eligible(dst.ip()) {
            return false;
        }
        Self::handle_dns_server_syn(
            ctrl,
            api,
            net_handle,
            packet,
            addr,
            &meta.flow_key(),
            src.ip(),
            src.port(),
            dst.ip(),
            pid_opt,
        )
    }

    /// IPv4 entry point of [`Self::dispatch_syn`].
    pub(super) fn dispatch_resolved_syn(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &mut [u8],
        addr: &mut WinDivertAddress,
        meta: Ipv4TcpPacketMeta,
        resolved: Option<(u32, PidResolutionSource)>,
    ) {
        Self::dispatch_syn(ctrl, api, net_handle, packet, addr, meta, resolved);
    }

    /// IPv6 entry point of [`Self::dispatch_syn`].
    pub(super) fn dispatch_resolved_ipv6_syn(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &mut [u8],
        addr: &mut WinDivertAddress,
        meta: Ipv6TransportPacketMeta,
        resolved: Option<(u32, PidResolutionSource)>,
    ) {
        Self::dispatch_syn(ctrl, api, net_handle, packet, addr, meta, resolved);
    }

    /// Routes a new outbound TCP SYN of either family once its owner is known (or known to be
    /// unresolvable): DNS server flows and local DNS pass through, the rules decide the rest.
    ///
    /// The two families differ on purpose, each difference is a branch on [`FlowMeta::IS_IPV6`]:
    /// - IPv6 sends port-53 SYNs to the local resolver BEFORE the loop/exclusion check, IPv4 after
    ///   it (aligning IPv6 would leak link-local IPv6 DNS, see [`ipv6_tcp_dns_local_resolver`]);
    /// - IPv6 refuses DNS-over-TLS before evaluating the rules and records it with
    ///   [`Self::record_dot_blocked`], IPv4 evaluates the rules first and then overrides a
    ///   DNS-over-TLS verdict with the encrypted DNS policy block;
    /// - the log lines and the Direct SYN reflection logging differ;
    /// - the Fake-IP pool only exists for IPv4 (the `*_any` controller helpers answer `false` and
    ///   `None` for IPv6).
    fn dispatch_syn<M: TcpFlowMeta>(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &mut [u8],
        addr: &mut WinDivertAddress,
        meta: M,
        resolved: Option<(u32, PidResolutionSource)>,
    ) {
        let (src, dst) = meta.endpoints();
        let relay_port = ctrl.nat_table.transparent_relay_port();
        let dns_port = ctrl.constants.dns.dns_standard_port;
        let dot_port = ctrl.constants.dns.dns_over_tls_port;
        let pid_opt = resolved.map(|(p, _)| p);

        // A DNS server process gets real answers: its TCP port-53 flows never enter the relay.
        if dst.port() == dns_port
            && !ctrl.nat_table.is_self_pid(pid_opt)
            && dns_server_dst_eligible(dst.ip())
            && Self::handle_dns_server_syn(
                ctrl,
                api,
                net_handle,
                packet,
                addr,
                &meta.flow_key(),
                src.ip(),
                src.port(),
                dst.ip(),
                pid_opt,
            )
        {
            return;
        }

        // IPv6 only: the local resolver decides before the loop/exclusion check. The `||` below
        // does not evaluate that check when it already decided.
        let ipv6_local_resolver = M::IS_IPV6
            && ipv6_tcp_dns_local_resolver(
                dst.ip(),
                dst.port(),
                dns_port,
                || ctrl.nat_table.is_self_pid(pid_opt),
                || ctrl.nat_table.is_self_tcp_port(src.port()),
            );

        if ipv6_local_resolver
            || !ctrl.nat_table.is_loop_or_excluded(
                pid_opt,
                src.ip(),
                src.port(),
                dst.ip(),
                dst.port(),
            )
        {
            let (pid, res_source) = resolved.unwrap_or((0, PidResolutionSource::TcpTableFallback));
            let proc_id = ctrl.process_resolver.resolve_by_pid(pid);

            // Outbound TCP port 53 (DNS-over-TCP from OS DNS client/server): always reflect to
            // the local relay. IPv4 does it after the loop/exclusion check, IPv6 before it.
            if ipv6_local_resolver || (!M::IS_IPV6 && dst.port() == dns_port) {
                Self::insert_nat_session(
                    ctrl,
                    &meta,
                    proc_id,
                    res_source,
                    RuleAction::Direct,
                    DNS_LOCAL_RESOLVER_RULE_NAME.to_string(),
                );
                Self::reflect_outbound_and_mark(api, packet, addr, &meta, relay_port);
                Self::send_packet_guarded(ctrl, api, net_handle, packet, addr);
                return;
            }

            // IPv6 refuses DNS-over-TLS before any rule evaluation.
            if M::IS_IPV6
                && should_block_outbound_ipv6_dot(
                    dst.port(),
                    dot_port,
                    ctrl.profile
                        .read()
                        .security_policy
                        .block_encrypted_dns_bypass,
                )
            {
                Self::record_dot_blocked(
                    ctrl,
                    TransportProtocol::Tcp,
                    pid,
                    &proc_id.name,
                    &proc_id.executable_path,
                    src.ip(),
                    src.port(),
                    dst.ip(),
                    dst.port(),
                );
                Self::reject_blocked_syn(ctrl, api, net_handle, packet, addr);
                return;
            }

            let dst_ip_str = dst.ip().to_string();
            let mut eval = Self::evaluate_flow_rule(
                ctrl,
                &proc_id,
                src.port(),
                &dst_ip_str,
                dst.port(),
                TransportProtocol::Tcp,
            );

            // IPv4 evaluates the rules first, then overrides a DNS-over-TLS verdict.
            if !M::IS_IPV6
                && dst.port() == dot_port
                && ctrl
                    .profile
                    .read()
                    .security_policy
                    .block_encrypted_dns_bypass
            {
                eval.action = RuleAction::Block;
                eval.matched_rule_name = ENCRYPTED_DNS_POLICY_RULE_NAME.to_string();
                eval.matched_rule_id = ENCRYPTED_DNS_POLICY_RULE_ID.to_string();
            }

            match &eval.action {
                RuleAction::Proxy { .. } | RuleAction::Chain { .. } => {
                    let message = if M::IS_IPV6 {
                        format!(
                            "Intercepted IPv6 SYN PID={} process=\"{}\" exe=\"{}\" resolvedVia={} {} -> {} [rule=\"{}\"]",
                            proc_id.pid,
                            proc_id.name,
                            proc_id.executable_path,
                            res_source.as_str(),
                            src,
                            dst,
                            eval.matched_rule_name
                        )
                    } else {
                        format!(
                            "Intercepted SYN PID={} process=\"{}\" exe=\"{}\" resolvedVia={} {} -> {} [rule=\"{}\"]",
                            proc_id.pid,
                            proc_id.name,
                            proc_id.executable_path,
                            res_source.as_str(),
                            src,
                            dst,
                            eval.matched_rule_name
                        )
                    };
                    ctrl.telemetry
                        .push_log(LogLevel::Info, COMPONENT_WINDIVERT, message);

                    Self::insert_nat_session(
                        ctrl,
                        &meta,
                        proc_id,
                        res_source,
                        eval.action,
                        eval.matched_rule_name,
                    );
                    Self::reflect_outbound_and_mark(api, packet, addr, &meta, relay_port);
                }
                RuleAction::Block => {
                    // The IPv6 line carries no `resolvedVia`.
                    let message = if M::IS_IPV6 {
                        format!(
                            "Blocked IPv6 SYN PID={} process=\"{}\" exe=\"{}\" -> {} [rule=\"{}\"]",
                            proc_id.pid,
                            proc_id.name,
                            proc_id.executable_path,
                            dst,
                            eval.matched_rule_name
                        )
                    } else {
                        format!(
                            "Blocked SYN PID={} process=\"{}\" exe=\"{}\" resolvedVia={} -> {} [rule=\"{}\"]",
                            proc_id.pid,
                            proc_id.name,
                            proc_id.executable_path,
                            res_source.as_str(),
                            dst,
                            eval.matched_rule_name
                        )
                    };
                    ctrl.telemetry
                        .push_log(LogLevel::Warn, COMPONENT_WINDIVERT, message);
                    Self::record_blocked_syn(ctrl, proc_id, eval, dst_ip_str, dst.port());
                    // The SYN is never forwarded; the application is refused at once instead.
                    Self::reject_blocked_syn(ctrl, api, net_handle, packet, addr);
                    return;
                }
                RuleAction::Direct => {
                    let is_fake_ip = ctrl.is_in_fake_subnet_any(&dst.ip());
                    let payload_inspect = needs_payload_inspection(
                        is_fake_ip,
                        dst.port(),
                        ctrl.constants.network.tls_sni_default_port,
                        &ctrl.constants.network.http_host_inspect_ports,
                        || ctrl.has_enabled_domain_rules(),
                    );
                    if should_reflect_direct_syn(M::IS_IPV6, is_fake_ip, payload_inspect) {
                        // IPv6 logs nothing for a Direct SYN, reflected or not.
                        if !M::IS_IPV6 {
                            ctrl.telemetry.push_log(
                                LogLevel::Info,
                                COMPONENT_WINDIVERT,
                                format!(
                                    "Reflecting Direct SYN (fakeIp={}, payloadInspect={}) PID={} process=\"{}\" exe=\"{}\" resolvedVia={} {} -> {} [rule=\"{}\"]",
                                    is_fake_ip,
                                    payload_inspect,
                                    proc_id.pid,
                                    proc_id.name,
                                    proc_id.executable_path,
                                    res_source.as_str(),
                                    src,
                                    dst,
                                    eval.matched_rule_name
                                ),
                            );
                        }
                        Self::insert_nat_session(
                            ctrl,
                            &meta,
                            proc_id,
                            res_source,
                            RuleAction::Direct,
                            eval.matched_rule_name,
                        );
                        Self::reflect_outbound_and_mark(api, packet, addr, &meta, relay_port);
                    } else if !M::IS_IPV6 {
                        ctrl.telemetry.push_log(
                            LogLevel::Info,
                            COMPONENT_WINDIVERT,
                            format!(
                                "Direct pass-through SYN PID={} process=\"{}\" exe=\"{}\" resolvedVia={} -> {}",
                                proc_id.pid,
                                proc_id.name,
                                proc_id.executable_path,
                                res_source.as_str(),
                                dst
                            ),
                        );
                    }
                }
            }
        }

        Self::send_packet_guarded(ctrl, api, net_handle, packet, addr);
    }

    /// Records a DIRECT UDP datagram and sends it unmodified.
    fn pass_direct_udp<M: UdpFlowMeta>(
        path: &UdpPathCtx<'_>,
        packet: &[u8],
        addr: &WinDivertAddress,
        meta: &M,
        proc_id: &ProcessIdentity,
        res_source: PidResolutionSource,
        eval: &crate::rules::RuleEvaluationResult,
    ) {
        let (src, dst) = meta.endpoints();
        Self::record_direct_udp_datagram(
            path.ctrl,
            &DirectUdpDatagram {
                proc_id,
                res_source,
                src,
                dst,
                domain: eval.effective_domain.as_deref(),
                rule_name: &eval.matched_rule_name,
                payload_len: meta.payload_range().len() as u64,
            },
        );
        Self::send_packet_guarded(path.ctrl, path.api, path.net_handle, packet, addr);
    }

    /// Forwards a UDP datagram through the proxy path on the runtime and injects the reply the
    /// forwarder returns. With `reject`, the application is first answered with an ICMP Port
    /// Unreachable; the forwarder still records the block. `eval` is the verdict of the worker: the
    /// forwarder applies it and never evaluates the rules a second time.
    fn forward_udp<M: UdpFlowMeta + Send + 'static>(
        path: &UdpPathCtx<'_>,
        packet: &[u8],
        addr: &WinDivertAddress,
        meta: M,
        proc_id: ProcessIdentity,
        eval: crate::rules::RuleEvaluationResult,
        reject: bool,
    ) {
        if reject {
            Self::reject_udp_with_icmp(path.ctrl, path.api, path.net_handle, packet, addr, &meta);
        }

        let udp_payload = packet[meta.payload_range()].to_vec();
        let ctrl_async = path.ctrl.clone();
        let active_async = Arc::clone(path.active);
        let net_handle_async = Arc::clone(path.shared_net_handle);
        let reply_addr = *addr;
        let api_copy = *path.api;
        let proc_name = proc_id.name;
        let proc_path = proc_id.executable_path;
        let proc_pid = proc_id.pid;

        path.rt_handle.spawn(async move {
            let (client_addr, _) = meta.endpoints();
            let target = meta.socks_target();
            let Ok(reply_bytes) = ctrl_async
                .forward_evaluated_udp_datagram(
                    client_addr,
                    &proc_name,
                    Some(&proc_path),
                    proc_pid,
                    &target,
                    &udp_payload,
                    eval,
                )
                .await
            else {
                return;
            };
            if !active_async.load(Ordering::Relaxed) || reply_bytes.is_empty() {
                return;
            }
            if let Some(mut forged) = meta.forged_udp_reply(&reply_bytes) {
                // The engine may have stopped and zeroed the shared handle: nothing to inject into.
                let h_ptr = net_handle_async.load(Ordering::Acquire) as *mut c_void;
                Self::inject_inbound(
                    &ctrl_async,
                    &api_copy,
                    h_ptr,
                    &mut forged,
                    reply_addr,
                    InjectFailure::Silent,
                );
            }
        });
    }

    /// Answers an outbound UDP port-53 query: a DNS server process passes through, a query the
    /// fast path can answer gets a forged reply at once, any other query is resolved on the
    /// runtime and its reply injected when it arrives. `failure` is how a failed injection of
    /// the reply is reported (the two families report it differently).
    fn handle_udp_dns_query<M: UdpFlowMeta + Send + 'static>(
        path: &UdpPathCtx<'_>,
        packet: &[u8],
        addr: &WinDivertAddress,
        meta: M,
        failure: InjectFailure,
    ) {
        let ctrl = path.ctrl;
        let (src, dst) = meta.endpoints();
        let dns_payload = &packet[meta.payload_range()];
        if Self::handle_dns_server_udp(
            ctrl,
            path.api,
            path.net_handle,
            packet,
            addr,
            src.ip(),
            src.port(),
            dst.ip(),
            dns_payload,
        ) {
            return;
        }
        ctrl.record_orig_dns_resolver(dst);
        if let Some(fast_resp) = ctrl.resolve_dns_query_fast(dns_payload) {
            let final_resp = if let Ok(parsed_q) = parse_dns_query(dns_payload) {
                enforce_udp_truncation(&fast_resp, &parsed_q, parsed_q.max_udp_payload_bytes)
            } else {
                fast_resp
            };
            if let Some(mut forged) = meta.forged_udp_reply(&final_resp) {
                Self::inject_inbound(ctrl, path.api, path.net_handle, &mut forged, *addr, failure);
            }
            return;
        }

        // Slow async path (bypassed AD domain or enableFakeIp=false real DNS-over-TCP)
        let query_vec = dns_payload.to_vec();
        let ctrl_async = ctrl.clone();
        let active_async = Arc::clone(path.active);
        let net_handle_async = Arc::clone(path.shared_net_handle);
        let reply_addr = *addr;
        let api_copy = *path.api;
        path.rt_handle.spawn(async move {
            let resp_bytes = ctrl_async
                .resolve_dns_query_async(&query_vec, Some(dst), true)
                .await;
            if !active_async.load(Ordering::Relaxed) || resp_bytes.is_empty() {
                return;
            }
            if let Some(mut forged) = meta.forged_udp_reply(&resp_bytes) {
                let h_ptr = net_handle_async.load(Ordering::Acquire) as *mut c_void;
                Self::inject_inbound(
                    &ctrl_async,
                    &api_copy,
                    h_ptr,
                    &mut forged,
                    reply_addr,
                    failure,
                );
            }
        });
    }

    /// IPv4 entry point of [`Self::dispatch_udp`]: the datagram is injected on the shared handle
    /// current at the time of the call.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn dispatch_resolved_udp(
        ctrl: &RouteWardController,
        active: &Arc<AtomicBool>,
        api: &WinDivertApi,
        shared_net_handle: &Arc<AtomicUsize>,
        rt_handle: &tokio::runtime::Handle,
        packet: &[u8],
        addr: &WinDivertAddress,
        meta: Ipv4UdpPacketMeta,
        resolved: Option<(u32, PidResolutionSource)>,
    ) {
        let path = UdpPathCtx {
            ctrl,
            active,
            api,
            shared_net_handle,
            rt_handle,
            net_handle: shared_net_handle.load(Ordering::Acquire) as *mut c_void,
        };
        Self::dispatch_udp(&path, packet, addr, meta, resolved);
    }

    /// IPv6 entry point of [`Self::dispatch_udp`]: the datagram is injected on the shared handle
    /// current at the time of the call.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn dispatch_resolved_ipv6_udp(
        ctrl: &RouteWardController,
        active: &Arc<AtomicBool>,
        api: &WinDivertApi,
        shared_net_handle: &Arc<AtomicUsize>,
        rt_handle: &tokio::runtime::Handle,
        packet: &[u8],
        addr: &WinDivertAddress,
        meta: Ipv6TransportPacketMeta,
        resolved: Option<(u32, PidResolutionSource)>,
    ) {
        let path = UdpPathCtx {
            ctrl,
            active,
            api,
            shared_net_handle,
            rt_handle,
            net_handle: shared_net_handle.load(Ordering::Acquire) as *mut c_void,
        };
        Self::dispatch_udp(&path, packet, addr, meta, resolved);
    }

    /// Routes an outbound UDP datagram of either family once its owner is known (or known to be
    /// unresolvable). IPv6 has no Fake-IP pool, so the `*_any` controller helpers never report a
    /// Fake-IP destination for it and a Direct rule always passes the datagram.
    fn dispatch_udp<M: UdpFlowMeta + Send + 'static>(
        path: &UdpPathCtx<'_>,
        packet: &[u8],
        addr: &WinDivertAddress,
        meta: M,
        resolved: Option<(u32, PidResolutionSource)>,
    ) {
        let ctrl = path.ctrl;
        let (src, dst) = meta.endpoints();
        let pid_opt = resolved.map(|(p, _)| p);

        if ctrl
            .nat_table
            .is_loop_or_excluded(pid_opt, src.ip(), src.port(), dst.ip(), dst.port())
        {
            Self::send_packet_guarded(ctrl, path.api, path.net_handle, packet, addr);
            return;
        }

        let (pid, res_source) = resolved.unwrap_or((0, PidResolutionSource::TcpTableFallback));
        let proc_id = ctrl.process_resolver.resolve_by_pid(pid);
        let dst_ip_str = dst.ip().to_string();

        let eval = Self::evaluate_flow_rule(
            ctrl,
            &proc_id,
            src.port(),
            &dst_ip_str,
            dst.port(),
            TransportProtocol::Udp,
        );

        let is_fake_ip = ctrl.is_in_fake_subnet_any(&dst.ip());
        match decide_resolved_udp(&eval.action, is_fake_ip) {
            UdpPlan::PassDirect => {
                Self::pass_direct_udp(path, packet, addr, &meta, &proc_id, res_source, &eval);
            }
            UdpPlan::Forward { reject } => {
                Self::forward_udp(path, packet, addr, meta, proc_id, eval, reject);
            }
        }
    }
}

impl WinDivertInterceptor {
    /// Reports (rate limited) that the pending SYN queue was full and its oldest SYN was dropped;
    /// the client retransmits it, so the connection is delayed, never mis-routed.
    fn warn_pending_syn_overflow(ctrl: &RouteWardController, oldest_wait_ms: u64) {
        ctrl.push_rate_limited_warn(
            "pending_syn_overflow",
            COMPONENT_WINDIVERT,
            format!(
                "Pending SYN queue full (maxPendingSynPackets={}); dropped the oldest SYN after {oldest_wait_ms}ms (awaiting client retransmission)",
                ctrl.constants.network.max_pending_syn_packets
            ),
        );
    }

    /// Handles one fragment of a fragmented outbound UDP datagram.
    ///
    /// The first fragment (which carries the ports) is attributed, evaluated against the rules and
    /// given a verdict, remembered for the remaining fragments; a later fragment replays the
    /// remembered verdict and, when none exists (orphan), is dropped under the kill switch and
    /// released unchanged otherwise because it cannot be attributed on its own.
    fn handle_udp_fragment(
        ctrl: &RouteWardController,
        api: &WinDivertApi,
        net_handle: *mut c_void,
        packet: &[u8],
        addr: &WinDivertAddress,
        frag: &UdpFragmentMeta,
    ) {
        let verdict = match frag.kind {
            UdpFragmentKind::NonFirst => ctrl
                .nat_table
                .lookup_udp_fragment_verdict(&frag.key())
                .unwrap_or_else(|| decide_orphan_fragment(ctrl, frag)),
            UdpFragmentKind::First => {
                let verdict = Self::first_udp_fragment_verdict(ctrl, packet, frag);
                ctrl.nat_table
                    .record_udp_fragment_verdict(frag.key(), verdict);
                verdict
            }
        };
        if verdict == UdpFragmentVerdict::Reinject {
            Self::send_packet_guarded(ctrl, api, net_handle, packet, addr);
        }
    }

    fn first_udp_fragment_verdict(
        ctrl: &RouteWardController,
        packet: &[u8],
        frag: &UdpFragmentMeta,
    ) -> UdpFragmentVerdict {
        let ipv6 = frag.src_ip.is_ipv6();
        let resolved = ctrl.nat_table.try_resolve_pid_nonblocking(
            SocketKey::new(IPPROTO_UDP, ipv6, frag.src_port),
            ProcessResolver::find_pid_for_udp_port,
        );
        let pid_opt = resolved.map(|(pid, _)| pid);
        if ctrl.nat_table.is_self_udp_port(frag.src_port)
            || ctrl.nat_table.is_loop_or_excluded(
                pid_opt,
                frag.src_ip,
                frag.src_port,
                frag.dst_ip,
                frag.dst_port,
            )
        {
            return UdpFragmentVerdict::Reinject;
        }

        // A first fragment of a DNS server query follows the same rule as an unfragmented one,
        // including the DNS header check: a response or a short payload is not a query.
        let is_dns_query = first_fragment_is_dns_query(packet, frag);
        if frag.dst_port == ctrl.constants.dns.dns_standard_port && is_dns_query {
            match Self::dns_server_flow_action(
                ctrl,
                DnsProto::Udp,
                frag.src_ip,
                frag.src_port,
                pid_opt,
                frag.dst_ip,
            ) {
                Some(DnsServerFlowAction::Pass) => return UdpFragmentVerdict::Reinject,
                Some(DnsServerFlowAction::Drop) => return UdpFragmentVerdict::Drop,
                None => {}
            }
        }

        let (block_dot, block_quic) = {
            let prof = ctrl.profile.read();
            (
                prof.security_policy.block_encrypted_dns_bypass,
                prof.security_policy.block_quic_udp_443,
            )
        };
        if (block_dot && frag.dst_port == ctrl.constants.dns.dns_over_tls_port)
            || (block_quic && frag.dst_port == ctrl.constants.network.quic_default_port)
        {
            return UdpFragmentVerdict::Drop;
        }

        let process = pid_opt.map(|pid| ctrl.process_resolver.resolve_by_pid(pid));
        let decision = decide_first_udp_fragment(ctrl, process.as_ref(), frag);
        if decision.verdict == UdpFragmentVerdict::Drop {
            ctrl.push_rate_limited_warn(
                "udp_fragment_dropped",
                COMPONENT_WINDIVERT,
                format!(
                    "Dropped fragmented UDP datagram {}:{} -> {}:{} [rule=\"{}\"]",
                    frag.src_ip, frag.src_port, frag.dst_ip, frag.dst_port, decision.rule_name
                ),
            );
        }
        decision.verdict
    }

    fn record_quic_udp_443_blocked(
        ctrl_net: &RouteWardController,
        quic_port: u16,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    ) {
        let icmp_proto = if dst_ip.is_ipv6() { "ICMPv6" } else { "ICMP" };
        ctrl_net.push_rate_limited_warn(
            &format!("quic:{dst_ip}:{dst_port}"),
            COMPONENT_WINDIVERT,
            format!(
                "Rejected QUIC (UDP port {quic_port}) with {icmp_proto} Port Unreachable {src_ip}:{src_port} -> {dst_ip}:{dst_port} [blockQuicUdp443=true]"
            ),
        );
        ctrl_net.record_blocked_udp(
            SocketAddr::new(src_ip, src_port),
            BlockedRecord::new(
                BlockReason::QuicBlocked,
                TransportProtocol::Udp,
                QUIC_POLICY_RULE_NAME,
            )
            .process(QUIC_PROCESS_NAME, QUIC_PROCESS_NAME, 0)
            .target(dst_ip.to_string(), dst_port)
            .with_ip(Some(dst_ip.to_string()))
            .with_domain(match dst_ip {
                IpAddr::V4(v4) => ctrl_net.dns.resolve_fake_ip(&v4),
                IpAddr::V6(_) => None,
            })
            .with_rule_id(QUIC_POLICY_RULE_ID),
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_dot_blocked(
        ctrl_net: &RouteWardController,
        protocol: TransportProtocol,
        pid: u32,
        process_name: &str,
        process_path: &str,
        src_ip: IpAddr,
        src_port: u16,
        dst_ip: IpAddr,
        dst_port: u16,
    ) {
        let proto_label = match protocol {
            TransportProtocol::Tcp => "TCP",
            TransportProtocol::Udp => "UDP",
            TransportProtocol::Any => "ANY",
        };
        ctrl_net.telemetry.push_log(
            LogLevel::Warn,
            COMPONENT_WINDIVERT,
            format!(
                "Blocked encrypted DNS bypass ({proto_label} port {dst_port}) {src_ip}:{src_port} -> {dst_ip}:{dst_port}"
            ),
        );
        let record = BlockedRecord::new(
            BlockReason::EncryptedDnsBlocked,
            protocol,
            ENCRYPTED_DNS_POLICY_RULE_NAME,
        )
        .process(process_name, process_path, pid)
        .target(dst_ip.to_string(), dst_port)
        .with_ip(Some(dst_ip.to_string()))
        .with_rule_id(ENCRYPTED_DNS_POLICY_RULE_ID);
        if protocol == TransportProtocol::Udp {
            ctrl_net.record_blocked_udp(SocketAddr::new(src_ip, src_port), record);
        } else {
            ctrl_net
                .telemetry
                .record_connection(TrackedConnection::blocked(record), false);
        }
    }

    /// Starts the helper that recognises a DNS server process the periodic rescan has not seen
    /// yet (for example a `dns.exe` that was just restarted): the socket-layer listener hands it
    /// the PID of every socket event, and the helper resolves the image (a cached call) and
    /// registers a matching PID at once. Returns the sender for the listener; a full queue drops
    /// the PID, which only delays the exemption until the next rescan. The thread ends when the
    /// sender is dropped.
    pub(super) fn spawn_dns_server_pid_resolver(
        ctrl: RouteWardController,
    ) -> std::sync::mpsc::SyncSender<u32> {
        let (tx, rx) = std::sync::mpsc::sync_channel::<u32>(DNS_SERVER_PID_QUEUE_LEN);
        std::thread::spawn(move || {
            let mut checked: std::collections::HashMap<u32, Instant> =
                std::collections::HashMap::new();
            while let Ok(pid) = rx.recv() {
                if ctrl.dns_server_tracker.is_exempt_pid(pid) {
                    continue;
                }
                let now = Instant::now();
                if checked
                    .get(&pid)
                    .is_some_and(|at| now.duration_since(*at) < DNS_SERVER_PID_RECHECK)
                {
                    continue;
                }
                if checked.len() >= DNS_SERVER_PID_MAX_CHECKED {
                    checked.retain(|_, at| now.duration_since(*at) < DNS_SERVER_PID_RECHECK);
                    if checked.len() >= DNS_SERVER_PID_MAX_CHECKED {
                        checked.clear();
                    }
                }
                checked.insert(pid, now);
                let identity = ctrl.process_resolver.resolve_by_pid(pid);
                if identity.is_unattributed() {
                    continue;
                }
                ctrl.dns_server_tracker
                    .note_unknown_pid(pid, &identity.executable_path);
            }
        });
        tx
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn spawn_network_reflection_thread(
        active_net: Arc<AtomicBool>,
        ctrl_net: RouteWardController,
        api: WinDivertApi,
        recv_handle_usize: usize,
        shared_net_handle: Arc<AtomicUsize>,
        rt_handle: tokio::runtime::Handle,
        syn_queue_producer: PendingSynQueue<(Vec<u8>, WinDivertAddress)>,
        syn_v6_queue_producer: PendingSynQueue<
            (Vec<u8>, WinDivertAddress),
            Ipv6TransportPacketMeta,
        >,
        udp_queue_producer: PendingUdpQueue<(Vec<u8>, WinDivertAddress)>,
        udp_v6_queue_producer: PendingUdpQueue<
            (Vec<u8>, WinDivertAddress),
            Ipv6TransportPacketMeta,
        >,
    ) {
        let ports = NetworkPorts::from_constants(&ctrl_net.constants);
        std::thread::spawn(move || {
            let relay_port = ctrl_net.nat_table.transparent_relay_port();
            let ctx = NetLoopCtx {
                ctrl_net,
                api,
                handle: recv_handle_usize as *mut c_void,
                shared_net_handle,
                active_net,
                rt_handle,
                syn_queue_producer,
                syn_v6_queue_producer,
                udp_queue_producer,
                udp_v6_queue_producer,
                ports,
                relay_port,
            };
            let mut packet_buf = vec![0u8; PACKET_BUFFER_SIZE];
            let mut failures_in_a_row: u32 = 0;

            while ctx.active_net.load(Ordering::Relaxed) {
                let mut recv_len: u32 = 0;
                let mut addr = WinDivertAddress::default();
                let ok = unsafe {
                    (ctx.api.recv)(
                        ctx.handle,
                        packet_buf.as_mut_ptr() as *mut c_void,
                        packet_buf.len() as u32,
                        &mut recv_len,
                        &mut addr as *mut WinDivertAddress,
                    )
                };
                if ok == 0 {
                    // Read at once: any later call may overwrite it.
                    let win32_error = unsafe { windows_sys::Win32::Foundation::GetLastError() };
                    // A closed handle is expected on shutdown and when a live reload replaced this
                    // handle.
                    let replaced =
                        ctx.shared_net_handle.load(Ordering::Acquire) != recv_handle_usize;
                    if !ctx.active_net.load(Ordering::Relaxed) || replaced {
                        break;
                    }
                    failures_in_a_row = failures_in_a_row.saturating_add(1);
                    if recv_failure_action(win32_error, failures_in_a_row)
                        == RecvFailureAction::SkipPacket
                    {
                        ctx.ctrl_net.push_rate_limited_warn(
                            "windivert_oversized_packet",
                            COMPONENT_WINDIVERT,
                            format!(
                                "WinDivertRecv lost a packet larger than the receive buffer (Win32 error {win32_error})"
                            ),
                        );
                        continue;
                    }
                    // Any other failure leaves the interceptor blind, so report it and clear the
                    // active flag so the rest of the engine sees the interceptor stop.
                    ctx.ctrl_net.telemetry.push_log(
                        LogLevel::Error,
                        COMPONENT_WINDIVERT,
                        format!(
                            "WinDivertRecv failed on the network handle (Win32 error {win32_error}); packet interception has stopped"
                        ),
                    );
                    ctx.active_net.store(false, Ordering::SeqCst);
                    break;
                }
                failures_in_a_row = 0;

                let pkt_len = recv_len as usize;
                let packet = &mut packet_buf[..pkt_len];
                Self::handle_network_packet(&ctx, packet, &addr);
            }
        });
    }

    /// Handles one packet captured by the network handle: fragments, IPv6 UDP/TCP, IPv4 UDP, then
    /// IPv4 TCP. Every path ends with the packet sent (possibly rewritten), queued or dropped.
    fn handle_network_packet(ctx: &NetLoopCtx, packet: &mut [u8], addr: &WinDivertAddress) {
        let ctrl_net = &ctx.ctrl_net;
        let api = ctx.api;
        let handle = ctx.handle;
        // The caller never reads the address again: work on a copy, as the loop body did.
        let mut addr = *addr;
        let pkt_len = packet.len();
        let path = UdpPathCtx {
            ctrl: ctrl_net,
            active: &ctx.active_net,
            api: &api,
            shared_net_handle: &ctx.shared_net_handle,
            rt_handle: &ctx.rt_handle,
            net_handle: handle,
        };

        // Fragmented UDP is detected before any UDP parsing: a first fragment whose UDP
        // length exceeds the fragment would otherwise fail to parse and be reinjected
        // without ever meeting the rules or the kill switch.
        if let Some(frag) = parse_udp_fragment_meta(packet) {
            Self::handle_udp_fragment(ctrl_net, &api, handle, &packet[..pkt_len], &addr, &frag);
            return;
        }

        // A later fragment that is not UDP (the filter captures every IPv6 fragment and any
        // IPv4 one) carries no transport header: its payload must never be parsed as TCP
        // or UDP, so it is released untouched.
        if is_non_first_ip_fragment(packet) {
            Self::send_packet_guarded(ctrl_net, &api, handle, &packet[..pkt_len], &addr);
            return;
        }

        // Case 0: Outbound IPv6 UDP (DNS, DoT, QUIC, mDNS/LLMNR, general) or TCP
        if let Some(v6_meta) = parse_ipv6_transport_meta(packet) {
            if v6_meta.next_header == crate::interceptor::nat::IPPROTO_UDP
                && !ctrl_net.nat_table.is_self_udp_port(v6_meta.src_port)
            {
                if Self::handle_outbound_udp(
                    ctx.ports,
                    &path,
                    packet,
                    &addr,
                    v6_meta,
                    &ctx.udp_v6_queue_producer,
                ) {
                    return;
                }
            } else if parse_ipv6_tcp_meta(packet).is_some() {
                if !Self::handle_tcp_network_packet(
                    ctx,
                    packet,
                    &mut addr,
                    v6_meta,
                    &ctx.syn_v6_queue_producer,
                ) {
                    Self::send_packet_guarded(ctrl_net, &api, handle, &packet[..pkt_len], &addr);
                }
                return;
            }
        }

        // Case 1: Outbound IPv4 UDP DNS (53), DoQ (853), QUIC (443), mDNS (5353), LLMNR (5355),
        // NetBIOS-NS (137) or general interception
        if let Some(udp_meta) = parse_ipv4_udp_meta(packet) {
            if !ctrl_net.nat_table.is_self_udp_port(udp_meta.src_port)
                && Self::handle_outbound_udp(
                    ctx.ports,
                    &path,
                    packet,
                    &addr,
                    udp_meta,
                    &ctx.udp_queue_producer,
                )
            {
                return;
            }
        }

        if let Some(meta) = parse_ipv4_tcp_meta(packet) {
            if Self::handle_tcp_network_packet(
                ctx,
                packet,
                &mut addr,
                meta,
                &ctx.syn_queue_producer,
            ) {
                return;
            }
        }

        Self::send_packet_guarded(ctrl_net, &api, handle, &packet[..pkt_len], &addr);
    }

    /// Applies the outbound UDP policy of either family to a datagram of a socket that is not
    /// RouteWard's own: encrypted DNS, QUIC, local-name discovery, NetBIOS, DNS, then general
    /// interception (resolved at once, or queued until its owner is known).
    /// Returns `true` when the datagram has been consumed (sent, rejected, queued or dropped) and
    /// `false` when the caller should go on and send it unmodified.
    ///
    /// Per-family differences, each a branch on [`FlowMeta::IS_IPV6`]: the process label of the
    /// encrypted DNS record, the local-name discovery handling and the DNS reply injection failure
    /// reporting. NetBIOS is IPv4 only: the `classify_outbound_udp` classifier in `verdict.rs` gates
    /// it on IPv4 and never reports it for IPv6.
    fn handle_outbound_udp<M>(
        ports: NetworkPorts,
        path: &UdpPathCtx<'_>,
        packet: &[u8],
        addr: &WinDivertAddress,
        meta: M,
        pending_queue: &PendingUdpQueue<(Vec<u8>, WinDivertAddress), M>,
    ) -> bool
    where
        M: UdpFlowMeta + PacketSourcePort + Send + 'static,
    {
        let ctrl = path.ctrl;
        let (src, dst) = meta.endpoints();
        let (block_encrypted_dns, block_quic) = {
            let prof = ctrl.profile.read();
            (
                prof.security_policy.block_encrypted_dns_bypass,
                prof.security_policy.block_quic_udp_443,
            )
        };
        let udp_class = classify_outbound_udp(
            dst.ip(),
            dst.port(),
            UdpPolicy {
                ports,
                block_encrypted_dns,
                block_quic,
            },
            || {
                ctrl.nat_table
                    .is_loop_or_excluded(None, src.ip(), src.port(), dst.ip(), dst.port())
            },
        );
        match udp_class {
            UdpClass::EncryptedDnsBlocked => {
                let label = if M::IS_IPV6 {
                    UDP_DOT_LABEL_IPV6
                } else {
                    UDP_DOT_LABEL_IPV4
                };
                Self::record_dot_blocked(
                    ctrl,
                    TransportProtocol::Udp,
                    0,
                    label,
                    label,
                    src.ip(),
                    src.port(),
                    dst.ip(),
                    dst.port(),
                );
                Self::reject_udp_with_icmp(ctrl, path.api, path.net_handle, packet, addr, &meta);
                true
            }
            // QUIC (UDP 443): reject with an inbound ICMP (or ICMPv6) Port Unreachable, falling
            // back to drop.
            UdpClass::QuicBlocked => {
                Self::reject_udp_with_icmp(ctrl, path.api, path.net_handle, packet, addr, &meta);
                Self::record_quic_udp_443_blocked(
                    ctrl,
                    ports.quic,
                    src.ip(),
                    src.port(),
                    dst.ip(),
                    dst.port(),
                );
                true
            }
            UdpClass::LocalDiscovery => {
                Self::handle_local_discovery_udp(path, ports.llmnr, packet, addr, &meta);
                true
            }
            UdpClass::NetbiosNameService => {
                Self::handle_netbios_name_service_udp(path, ports.netbios_ns, packet, addr, &meta)
            }
            UdpClass::DnsQuery => {
                // IPv6 reports a failed reply injection, IPv4 stays silent.
                let failure = if M::IS_IPV6 {
                    InjectFailure::Warn
                } else {
                    InjectFailure::Silent
                };
                Self::handle_udp_dns_query(path, packet, addr, meta, failure);
                true
            }
            // General outbound UDP interception (skipping multicast/broadcast/loopback and
            // upstream proxy exclusions).
            UdpClass::General => {
                let resolved = ctrl.nat_table.try_resolve_pid_nonblocking(
                    SocketKey::new(IPPROTO_UDP, M::IS_IPV6, src.port()),
                    ProcessResolver::find_pid_for_udp_port,
                );
                if resolved.is_some() {
                    Self::dispatch_udp(
                        &path.with_current_net_handle(),
                        packet,
                        addr,
                        meta,
                        resolved,
                    );
                } else {
                    let kill_switch_enabled =
                        ctrl.profile.read().security_policy.kill_switch_enabled;
                    if let Some(evicted) = pending_queue.enqueue(
                        &ctrl.nat_table,
                        (packet.to_vec(), *addr),
                        meta,
                        kill_switch_enabled,
                    ) {
                        ctrl.log_pending_udp_outcome(&evicted);
                        if let PendingUdpOutcome::TimedOutReinject {
                            payload: (ev_pkt, ev_addr),
                            ..
                        } = evicted
                        {
                            Self::send_packet_guarded(
                                ctrl,
                                path.api,
                                path.net_handle,
                                &ev_pkt,
                                &ev_addr,
                            );
                        }
                    }
                }
                true
            }
            UdpClass::Unhandled => false,
        }
    }

    /// LLMNR (5355) and mDNS (5353): local names are sent on, public FQDNs and malformed queries
    /// are dropped. IPv4 logs and records the decision; IPv6 drops silently.
    fn handle_local_discovery_udp<M: UdpFlowMeta>(
        path: &UdpPathCtx<'_>,
        llmnr_port: u16,
        packet: &[u8],
        addr: &WinDivertAddress,
        meta: &M,
    ) {
        let ctrl = path.ctrl;
        let (src, dst) = meta.endpoints();
        let udp_payload = &packet[meta.payload_range()];
        let decision = ctrl.dns.classify_local_name_query(udp_payload);
        if M::IS_IPV6 {
            if matches!(decision, LocalNameQueryDecision::AllowLocal { .. }) {
                Self::send_packet_guarded(ctrl, path.api, path.net_handle, packet, addr);
            }
            return;
        }
        let proto_label = if dst.port() == llmnr_port {
            "LLMNR"
        } else {
            "mDNS"
        };
        match decision {
            LocalNameQueryDecision::AllowLocal { qname } => {
                ctrl.telemetry.push_log(
                    LogLevel::Debug,
                    COMPONENT_WINDIVERT,
                    format!(
                        "Allowed local {proto_label} query \"{qname}\" (UDP port {}) -> {}:{}",
                        dst.port(),
                        dst.ip(),
                        dst.port()
                    ),
                );
                Self::send_packet_guarded(ctrl, path.api, path.net_handle, packet, addr);
            }
            LocalNameQueryDecision::BlockPublicFqdn { qname } => {
                ctrl.push_rate_limited_warn(
                    &format!("{proto_label}:{qname}"),
                    COMPONENT_WINDIVERT,
                    format!(
                        "Blocked public FQDN \"{qname}\" over {proto_label} (UDP port {}) {}:{} -> {}:{}",
                        dst.port(),
                        src.ip(),
                        src.port(),
                        dst.ip(),
                        dst.port()
                    ),
                );
                ctrl.record_blocked_udp(
                    src,
                    BlockedRecord::new(
                        BlockReason::LocalNameGuard,
                        TransportProtocol::Udp,
                        format!("LocalNameGuard:{proto_label}"),
                    )
                    .process(proto_label.to_lowercase(), proto_label.to_lowercase(), 0)
                    .target(dst.ip().to_string(), dst.port())
                    .with_ip(Some(dst.ip().to_string()))
                    .with_domain(Some(qname)),
                );
            }
            LocalNameQueryDecision::BlockMalformed => {}
        }
    }

    /// NetBIOS-NS (137), IPv4 only: a datagram toward a public address is dropped and recorded, a
    /// local one is sent on. Returns `false` for a destination that is not IPv4, which the
    /// classifier never reports.
    fn handle_netbios_name_service_udp<M: UdpFlowMeta>(
        path: &UdpPathCtx<'_>,
        netbios_ns_port: u16,
        packet: &[u8],
        addr: &WinDivertAddress,
        meta: &M,
    ) -> bool {
        let ctrl = path.ctrl;
        let (src, dst) = meta.endpoints();
        let IpAddr::V4(dst_v4) = dst.ip() else {
            return false;
        };
        if !is_private_or_local_ipv4(dst_v4) {
            ctrl.push_rate_limited_warn(
                &format!("netbios:{dst_v4}"),
                COMPONENT_WINDIVERT,
                format!(
                    "Blocked NetBIOS-NS (UDP port {}) toward public IP {}:{}",
                    netbios_ns_port,
                    dst_v4,
                    dst.port()
                ),
            );
            ctrl.record_blocked_udp(
                src,
                BlockedRecord::new(
                    BlockReason::LocalNameGuard,
                    TransportProtocol::Udp,
                    "LocalNameGuard:NetBIOS",
                )
                .process("netbios-ns", "netbios-ns", 0)
                .target(dst_v4.to_string(), dst.port())
                .with_ip(Some(dst_v4.to_string())),
            );
            return true;
        }
        Self::send_packet_guarded(ctrl, path.api, path.net_handle, packet, addr);
        true
    }

    /// Handles an outbound TCP packet of either family in the network reflection loop.
    /// Returns `true` when the packet has already been consumed, reflected-and-sent, queued, or
    /// dropped, and `false` when the caller should pass it to `send_packet_guarded`.
    fn handle_tcp_network_packet<M: TcpFlowMeta>(
        ctx: &NetLoopCtx,
        packet: &mut [u8],
        addr: &mut WinDivertAddress,
        meta: M,
        pending_syn_queue: &PendingSynQueue<(Vec<u8>, WinDivertAddress), M>,
    ) -> bool {
        let ctrl_net = &ctx.ctrl_net;
        let api = &ctx.api;
        let handle = ctx.handle;
        let relay_port = ctx.relay_port;
        let dns_port = ctx.ports.dns;
        let (src, dst) = meta.endpoints();

        // Case A: Outbound reply from our local transparent relay back to the client
        if src.port() == relay_port {
            let Some(session) = ctrl_net
                .nat_table
                .get_session_by_relay_peer(dst.ip(), dst.port())
            else {
                // Never emit unreflected local relay teardown packets onto the wire
                return true;
            };
            if !Self::reflect_relay_reply_and_mark(api, packet, addr, &meta, &session) {
                return true;
            }
            return false;
        }

        if Self::dns_server_syn_before_session(ctrl_net, api, handle, packet, addr, &meta) {
            // Case B0: a DNS server SYN reusing a flow key that still has a stale
            // session: the handler removed the session and sent the SYN unmodified.
            return true;
        }

        if let Some(existing_session) = ctrl_net.nat_table.get_session_by_flow(&meta.flow_key()) {
            // Case B: Subsequent packets of an already-redirected 4-tuple flow
            if existing_session_reflects(&existing_session.action) {
                Self::reflect_outbound_and_mark(api, packet, addr, &meta, relay_port);
            }
            return false;
        }

        if meta.syn_only() {
            // Case C: New outbound TCP SYN -> try immediate non-blocking PID lookup
            let resolved = ctrl_net.nat_table.try_resolve_pid_nonblocking(
                meta.tcp_socket_key(),
                ProcessResolver::find_pid_for_tcp_port,
            );
            if syn_dispatch_now(resolved.is_some(), dst.port(), dns_port, || {
                ctrl_net.nat_table.is_self_tcp_port(src.port())
            }) {
                Self::dispatch_syn(ctrl_net, api, handle, packet, addr, meta, resolved);
                return true;
            }
            // Enqueue into non-blocking PendingSynQueue so the receive loop never stalls
            if let Some(evicted) = pending_syn_queue.enqueue((packet.to_vec(), *addr), meta) {
                Self::warn_pending_syn_overflow(
                    ctrl_net,
                    evicted.enqueued_at.elapsed().as_millis() as u64,
                );
            }
            return true;
        }

        false
    }
}

#[cfg(test)]
#[path = "worker_tests.rs"]
mod tests;
