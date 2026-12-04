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

//! Pure verdict helpers of the WinDivert reflection worker: every function answers one question
//! from plain values, so the IPv4 and IPv6 paths share one tested rule instead of two copies.
//! Kept OS-independent under `#[cfg(any(windows, test))]` so both Linux and Windows CI exercise it.

use super::decision::{
    is_local_discovery_udp_port, is_routable_unicast_ipv4_udp_dest,
    is_routable_unicast_ipv6_udp_dest, should_block_quic_udp, NetworkPorts,
};
use crate::config::RuleAction;
use std::net::IpAddr;

/// `true` when an existing NAT session of this action keeps reflecting later packets of its flow
/// to the local relay (a Block session never exists, but would never be reflected).
pub(super) fn existing_session_reflects(action: &RuleAction) -> bool {
    matches!(
        action,
        RuleAction::Proxy { .. } | RuleAction::Chain { .. } | RuleAction::Direct
    )
}

/// `true` when a TCP port-53 destination can belong to a real DNS server flow: loopback,
/// multicast and unspecified addresses never do.
pub(super) fn dns_server_dst_eligible(dst: IpAddr) -> bool {
    !dst.is_loopback() && !dst.is_multicast() && !dst.is_unspecified()
}

/// Cheap pre-filter of the DNS server handling that runs before an existing NAT session is looked
/// up: only a SYN to the DNS port, with a known DNS server process and a port RouteWard does not
/// own, can be a DNS server SYN. The tracker and port-ownership checks are closures evaluated in
/// that order, only when the cheaper operands before them did not already decide.
pub(super) fn dns_server_syn_prefilter(
    syn_only: bool,
    dst_port: u16,
    dns_port: u16,
    tracker_is_empty: impl FnOnce() -> bool,
    is_self_tcp_port: impl FnOnce() -> bool,
) -> bool {
    syn_only && dst_port == dns_port && !tracker_is_empty() && !is_self_tcp_port()
}

/// `true` when a new outbound TCP SYN must be dispatched at once even though its owner PID is not
/// known yet: a port-53 SYN is handled without the owner (DNS server or local resolver), unless
/// the source port belongs to RouteWard itself. Any other unresolved SYN is queued. The ownership
/// check is only evaluated for an unresolved SYN to the DNS port.
pub(super) fn syn_dispatch_now(
    pid_resolved: bool,
    dst_port: u16,
    dns_port: u16,
    is_self_tcp_port: impl FnOnce() -> bool,
) -> bool {
    pid_resolved || (dst_port == dns_port && !is_self_tcp_port())
}

/// `true` when an IPv6 TCP port-53 SYN is sent to the local resolver (reflected with the
/// `DNS:LocalResolver` session) before any loop or exclusion check.
///
/// This ordering is deliberate and differs from IPv4, where the same branch runs after
/// the loop/exclusion check: aligning IPv6 with IPv4 would leak link-local IPv6 DNS traffic that
/// the exclusion check lets through unmodified. The PID and port ownership checks are closures
/// evaluated in that order, only for a port-53 SYN.
pub(super) fn ipv6_tcp_dns_local_resolver(
    dst: IpAddr,
    dst_port: u16,
    dns_port: u16,
    is_self_pid: impl FnOnce() -> bool,
    is_self_tcp_port: impl FnOnce() -> bool,
) -> bool {
    dst_port == dns_port && !is_self_pid() && !is_self_tcp_port() && dns_server_dst_eligible(dst)
}

/// `true` when a Direct TCP SYN needs the relay to read the first payload bytes (TLS SNI or HTTP
/// Host) because a domain rule is enabled and the destination is a real address (not a Fake-IP).
/// The domain-rule lookup is a closure evaluated last, only for a TLS or inspected HTTP port.
pub(super) fn needs_payload_inspection(
    is_fake_ip: bool,
    dst_port: u16,
    tls_port: u16,
    http_host_ports: &[u16],
    has_enabled_domain_rules: impl FnOnce() -> bool,
) -> bool {
    !is_fake_ip
        && (dst_port == tls_port || http_host_ports.contains(&dst_port))
        && has_enabled_domain_rules()
}

/// What to do with a UDP datagram whose owner is resolved and whose rule is evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UdpPlan {
    /// Record the datagram on its DIRECT flow and send it unmodified.
    PassDirect,
    /// Forward the payload through the proxy path. `reject` also answers the application with an
    /// ICMP Port Unreachable first (a Block rule); the forwarder still records the block.
    Forward { reject: bool },
}

/// Chooses the plan of a resolved UDP datagram: a Direct rule passes the datagram unless the
/// destination is a Fake-IP (it has no real host to reach), anything else is forwarded.
pub(super) fn decide_resolved_udp(action: &RuleAction, is_fake_ip: bool) -> UdpPlan {
    if matches!(action, RuleAction::Direct) && !is_fake_ip {
        UdpPlan::PassDirect
    } else {
        UdpPlan::Forward {
            reject: matches!(action, RuleAction::Block),
        }
    }
}

/// Policy of an outbound UDP datagram, in the order the worker applies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UdpClass {
    /// DNS over TLS/QUIC port with the encrypted DNS policy on, and the flow not excluded.
    EncryptedDnsBlocked,
    /// QUIC port with the QUIC policy on.
    QuicBlocked,
    /// LLMNR or mDNS port: local-name discovery.
    LocalDiscovery,
    /// NetBIOS name service port. IPv4 only.
    NetbiosNameService,
    /// DNS port: answered by the DNS interception.
    DnsQuery,
    /// Routable unicast destination that is not excluded: general proxy and rule interception.
    General,
    /// None of the above: the datagram is sent unmodified.
    Unhandled,
}

/// Ports and policy flags a UDP classification depends on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct UdpPolicy {
    pub(super) ports: NetworkPorts,
    pub(super) block_encrypted_dns: bool,
    pub(super) block_quic: bool,
}

/// Classifies an outbound UDP datagram of a socket that is not RouteWard's own.
///
/// The order is the worker's order and matters: encrypted DNS, QUIC, local-name discovery,
/// NetBIOS (IPv4 only), DNS, then general interception. `is_excluded` reports whether the flow
/// targets an upstream endpoint or loops back through RouteWard; it is only called when the answer
/// can change the class.
pub(super) fn classify_outbound_udp(
    dst: IpAddr,
    dst_port: u16,
    policy: UdpPolicy,
    is_excluded: impl Fn() -> bool,
) -> UdpClass {
    let ports = policy.ports;
    if policy.block_encrypted_dns && dst_port == ports.dot && !is_excluded() {
        return UdpClass::EncryptedDnsBlocked;
    }
    if should_block_quic_udp(dst_port, ports.quic, policy.block_quic) {
        return UdpClass::QuicBlocked;
    }
    if is_local_discovery_udp_port(dst_port, ports) {
        return UdpClass::LocalDiscovery;
    }
    if dst.is_ipv4() && dst_port == ports.netbios_ns {
        return UdpClass::NetbiosNameService;
    }
    // IPv4 intercepts DNS toward every destination; IPv6 leaves loopback and multicast
    // destinations to the general path below, which skips them; the unspecified address is
    // routable and goes there too.
    if dst_port == ports.dns && (dst.is_ipv4() || dns_server_dst_eligible(dst)) {
        return UdpClass::DnsQuery;
    }
    let routable = match dst {
        IpAddr::V4(v4) => is_routable_unicast_ipv4_udp_dest(v4),
        IpAddr::V6(v6) => is_routable_unicast_ipv6_udp_dest(v6),
    };
    if routable && !is_excluded() {
        UdpClass::General
    } else {
        UdpClass::Unhandled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const DNS: u16 = 53;
    const DOT: u16 = 853;
    const QUIC: u16 = 443;
    const MDNS: u16 = 5353;
    const LLMNR: u16 = 5355;
    const NETBIOS: u16 = 137;
    const TLS_PORT: u16 = 443;
    const HTTP_PORT: u16 = 80;
    const HTTP_ALT_PORT: u16 = 8080;
    const OTHER_PORT: u16 = 9999;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(text: &str) -> IpAddr {
        IpAddr::V6(text.parse::<Ipv6Addr>().unwrap())
    }

    fn policy(block_encrypted_dns: bool, block_quic: bool) -> UdpPolicy {
        UdpPolicy {
            ports: NetworkPorts {
                dns: DNS,
                dot: DOT,
                quic: QUIC,
                mdns: MDNS,
                llmnr: LLMNR,
                netbios_ns: NETBIOS,
            },
            block_encrypted_dns,
            block_quic,
        }
    }

    fn proxy_action() -> RuleAction {
        RuleAction::Proxy {
            target_id: "p1".to_string(),
        }
    }

    fn chain_action() -> RuleAction {
        RuleAction::Chain {
            target_id: "c1".to_string(),
        }
    }

    #[test]
    fn existing_session_reflects_proxy_chain_and_direct_only() {
        assert!(existing_session_reflects(&proxy_action()));
        assert!(existing_session_reflects(&chain_action()));
        assert!(existing_session_reflects(&RuleAction::Direct));
        assert!(!existing_session_reflects(&RuleAction::Block));
    }

    #[test]
    fn dns_server_dst_eligibility_excludes_loopback_multicast_unspecified() {
        assert!(dns_server_dst_eligible(v4(10, 0, 0, 1)));
        assert!(dns_server_dst_eligible(v4(169, 254, 1, 1)));
        assert!(!dns_server_dst_eligible(v4(127, 0, 0, 1)));
        assert!(!dns_server_dst_eligible(v4(224, 0, 0, 1)));
        assert!(!dns_server_dst_eligible(v4(0, 0, 0, 0)));
        assert!(dns_server_dst_eligible(v6("fe80::1")));
        assert!(dns_server_dst_eligible(v6("2001:db8::1")));
        assert!(!dns_server_dst_eligible(v6("::1")));
        assert!(!dns_server_dst_eligible(v6("ff02::1")));
        assert!(!dns_server_dst_eligible(v6("::")));
    }

    #[test]
    fn dns_server_syn_prefilter_needs_every_condition() {
        let pf = |syn, port, empty, own| dns_server_syn_prefilter(syn, port, DNS, || empty, || own);
        assert!(pf(true, DNS, false, false));
        assert!(!pf(false, DNS, false, false));
        assert!(!pf(true, OTHER_PORT, false, false));
        assert!(!pf(true, DNS, true, false));
        assert!(!pf(true, DNS, false, true));
    }

    #[test]
    fn dns_server_syn_prefilter_evaluates_the_costly_checks_lazily() {
        let empty_calls = Cell::new(0u32);
        let own_calls = Cell::new(0u32);
        let tracker_empty = |value: bool| {
            let empty_calls = &empty_calls;
            move || {
                empty_calls.set(empty_calls.get() + 1);
                value
            }
        };
        let own_port = |value: bool| {
            let own_calls = &own_calls;
            move || {
                own_calls.set(own_calls.get() + 1);
                value
            }
        };
        // A cheap operand decides: neither closure runs.
        dns_server_syn_prefilter(false, DNS, DNS, tracker_empty(false), own_port(false));
        dns_server_syn_prefilter(true, OTHER_PORT, DNS, tracker_empty(false), own_port(false));
        assert_eq!((empty_calls.get(), own_calls.get()), (0, 0));
        // An empty tracker decides before the ownership check.
        dns_server_syn_prefilter(true, DNS, DNS, tracker_empty(true), own_port(false));
        assert_eq!((empty_calls.get(), own_calls.get()), (1, 0));
        // Otherwise both run, in that order.
        dns_server_syn_prefilter(true, DNS, DNS, tracker_empty(false), own_port(false));
        assert_eq!((empty_calls.get(), own_calls.get()), (2, 1));
    }

    #[test]
    fn syn_dispatch_now_handles_port_53_without_an_owner() {
        assert!(syn_dispatch_now(true, OTHER_PORT, DNS, || false));
        assert!(syn_dispatch_now(true, DNS, DNS, || true));
        assert!(syn_dispatch_now(false, DNS, DNS, || false));
        assert!(!syn_dispatch_now(false, DNS, DNS, || true));
        assert!(!syn_dispatch_now(false, OTHER_PORT, DNS, || false));
    }

    #[test]
    fn syn_dispatch_now_checks_ownership_only_for_an_unresolved_dns_syn() {
        let calls = Cell::new(0u32);
        let counted = || {
            calls.set(calls.get() + 1);
            false
        };
        syn_dispatch_now(true, DNS, DNS, counted);
        syn_dispatch_now(false, OTHER_PORT, DNS, counted);
        assert_eq!(calls.get(), 0);
        syn_dispatch_now(false, DNS, DNS, counted);
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn ipv6_tcp_dns_local_resolver_keeps_link_local_and_skips_special_destinations() {
        let lr = |dst: IpAddr, port, self_pid, self_port| {
            ipv6_tcp_dns_local_resolver(dst, port, DNS, || self_pid, || self_port)
        };
        // D12: a link-local resolver is reflected to the local resolver, not passed through.
        assert!(lr(v6("fe80::1"), DNS, false, false));
        assert!(lr(v6("2001:db8::1"), DNS, false, false));
        assert!(!lr(v6("ff02::1"), DNS, false, false));
        assert!(!lr(v6("::1"), DNS, false, false));
        assert!(!lr(v6("::"), DNS, false, false));
        assert!(!lr(v6("fe80::1"), OTHER_PORT, false, false));
        assert!(!lr(v6("fe80::1"), DNS, true, false));
        assert!(!lr(v6("fe80::1"), DNS, false, true));
    }

    #[test]
    fn ipv6_tcp_dns_local_resolver_evaluates_ownership_lazily_and_in_order() {
        let pid_calls = Cell::new(0u32);
        let port_calls = Cell::new(0u32);
        let run = |dst_port: u16, self_pid: bool| {
            ipv6_tcp_dns_local_resolver(
                v6("fe80::1"),
                dst_port,
                DNS,
                || {
                    pid_calls.set(pid_calls.get() + 1);
                    self_pid
                },
                || {
                    port_calls.set(port_calls.get() + 1);
                    false
                },
            )
        };
        // A non-DNS port decides before any ownership check.
        run(OTHER_PORT, false);
        assert_eq!((pid_calls.get(), port_calls.get()), (0, 0));
        // RouteWard's own PID decides before the port ownership check.
        run(DNS, true);
        assert_eq!((pid_calls.get(), port_calls.get()), (1, 0));
        run(DNS, false);
        assert_eq!((pid_calls.get(), port_calls.get()), (2, 1));
    }

    #[test]
    fn payload_inspection_needs_a_real_address_a_known_port_and_domain_rules() {
        let http = [HTTP_PORT, HTTP_ALT_PORT];
        let inspect = |fake, port, ports: &[u16], rules| {
            needs_payload_inspection(fake, port, TLS_PORT, ports, || rules)
        };
        assert!(inspect(false, TLS_PORT, &http, true));
        assert!(inspect(false, HTTP_PORT, &http, true));
        assert!(inspect(false, HTTP_ALT_PORT, &http, true));
        assert!(!inspect(true, TLS_PORT, &http, true));
        assert!(!inspect(false, OTHER_PORT, &http, true));
        assert!(!inspect(false, TLS_PORT, &http, false));
        assert!(!inspect(false, HTTP_PORT, &[], true));
    }

    #[test]
    fn payload_inspection_looks_up_domain_rules_last() {
        let calls = Cell::new(0u32);
        let counted = || {
            calls.set(calls.get() + 1);
            true
        };
        let http = [HTTP_PORT];
        needs_payload_inspection(true, TLS_PORT, TLS_PORT, &http, counted);
        needs_payload_inspection(false, OTHER_PORT, TLS_PORT, &http, counted);
        assert_eq!(calls.get(), 0);
        needs_payload_inspection(false, TLS_PORT, TLS_PORT, &http, counted);
        assert_eq!(calls.get(), 1);
        needs_payload_inspection(false, HTTP_PORT, TLS_PORT, &http, counted);
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn resolved_udp_direct_passes_unless_fake_ip() {
        assert_eq!(
            decide_resolved_udp(&RuleAction::Direct, false),
            UdpPlan::PassDirect
        );
        assert_eq!(
            decide_resolved_udp(&RuleAction::Direct, true),
            UdpPlan::Forward { reject: false }
        );
    }

    #[test]
    fn resolved_udp_block_rejects_and_still_forwards() {
        assert_eq!(
            decide_resolved_udp(&RuleAction::Block, false),
            UdpPlan::Forward { reject: true }
        );
        assert_eq!(
            decide_resolved_udp(&RuleAction::Block, true),
            UdpPlan::Forward { reject: true }
        );
    }

    #[test]
    fn resolved_udp_proxy_and_chain_forward_without_rejecting() {
        for action in [proxy_action(), chain_action()] {
            for is_fake_ip in [false, true] {
                assert_eq!(
                    decide_resolved_udp(&action, is_fake_ip),
                    UdpPlan::Forward { reject: false }
                );
            }
        }
    }

    #[test]
    fn classify_encrypted_dns_needs_policy_and_a_flow_that_is_not_excluded() {
        let on = policy(true, false);
        for dst in [v4(93, 184, 216, 34), v6("2001:db8::1")] {
            assert_eq!(
                classify_outbound_udp(dst, DOT, on, || false),
                UdpClass::EncryptedDnsBlocked
            );
            // Excluded: falls through to general interception, which is excluded too.
            assert_eq!(
                classify_outbound_udp(dst, DOT, on, || true),
                UdpClass::Unhandled
            );
            assert_eq!(
                classify_outbound_udp(dst, DOT, policy(false, false), || false),
                UdpClass::General
            );
        }
    }

    #[test]
    fn classify_quic_follows_the_policy_for_both_families() {
        for dst in [v4(93, 184, 216, 34), v6("2001:db8::1")] {
            assert_eq!(
                classify_outbound_udp(dst, QUIC, policy(false, true), || false),
                UdpClass::QuicBlocked
            );
            assert_eq!(
                classify_outbound_udp(dst, QUIC, policy(false, false), || false),
                UdpClass::General
            );
        }
    }

    #[test]
    fn classify_quic_wins_even_for_an_excluded_flow() {
        assert_eq!(
            classify_outbound_udp(v4(10, 0, 0, 1), QUIC, policy(false, true), || true),
            UdpClass::QuicBlocked
        );
    }

    #[test]
    fn classify_local_discovery_ports_for_both_families() {
        for dst in [v4(224, 0, 0, 251), v6("ff02::fb")] {
            for port in [MDNS, LLMNR] {
                assert_eq!(
                    classify_outbound_udp(dst, port, policy(false, false), || false),
                    UdpClass::LocalDiscovery
                );
            }
        }
    }

    #[test]
    fn classify_netbios_is_ipv4_only() {
        assert_eq!(
            classify_outbound_udp(v4(8, 8, 8, 8), NETBIOS, policy(false, false), || false),
            UdpClass::NetbiosNameService
        );
        // D3: IPv6 has no NetBIOS special case, port 137 is a general datagram.
        assert_eq!(
            classify_outbound_udp(v6("2001:db8::1"), NETBIOS, policy(false, false), || false),
            UdpClass::General
        );
    }

    #[test]
    fn classify_dns_ipv4_intercepts_every_destination() {
        let p = policy(false, false);
        for dst in [
            v4(8, 8, 8, 8),
            v4(127, 0, 0, 1),
            v4(224, 0, 0, 1),
            v4(0, 0, 0, 0),
        ] {
            assert_eq!(
                classify_outbound_udp(dst, DNS, p, || false),
                UdpClass::DnsQuery,
                "{dst}"
            );
        }
    }

    #[test]
    fn classify_dns_ipv6_guards_special_destinations() {
        // D13: loopback and multicast port-53 datagrams are not DNS queries, and the general
        // path skips them; the unspecified address is not unicast-filtered, so it stays general.
        let p = policy(false, false);
        assert_eq!(
            classify_outbound_udp(v6("2001:db8::1"), DNS, p, || false),
            UdpClass::DnsQuery
        );
        assert_eq!(
            classify_outbound_udp(v6("fe80::1"), DNS, p, || false),
            UdpClass::DnsQuery
        );
        assert_eq!(
            classify_outbound_udp(v6("::1"), DNS, p, || false),
            UdpClass::Unhandled
        );
        assert_eq!(
            classify_outbound_udp(v6("ff02::1"), DNS, p, || false),
            UdpClass::Unhandled
        );
        assert_eq!(
            classify_outbound_udp(v6("::"), DNS, p, || false),
            UdpClass::General
        );
    }

    #[test]
    fn classify_general_needs_a_routable_destination_that_is_not_excluded() {
        let p = policy(false, false);
        assert_eq!(
            classify_outbound_udp(v4(93, 184, 216, 34), OTHER_PORT, p, || false),
            UdpClass::General
        );
        assert_eq!(
            classify_outbound_udp(v4(93, 184, 216, 34), OTHER_PORT, p, || true),
            UdpClass::Unhandled
        );
        assert_eq!(
            classify_outbound_udp(v4(255, 255, 255, 255), OTHER_PORT, p, || false),
            UdpClass::Unhandled
        );
        assert_eq!(
            classify_outbound_udp(v4(127, 0, 0, 1), OTHER_PORT, p, || false),
            UdpClass::Unhandled
        );
        assert_eq!(
            classify_outbound_udp(v6("2001:db8::1"), OTHER_PORT, p, || false),
            UdpClass::General
        );
        // D4: an IPv6 link-local destination is not routable for general UDP.
        assert_eq!(
            classify_outbound_udp(v6("fe80::1"), OTHER_PORT, p, || false),
            UdpClass::Unhandled
        );
        assert_eq!(
            classify_outbound_udp(v6("ff02::1"), OTHER_PORT, p, || false),
            UdpClass::Unhandled
        );
    }

    #[test]
    fn classify_consults_the_exclusion_only_when_it_can_change_the_class() {
        let calls = Cell::new(0u32);
        let counted = || {
            calls.set(calls.get() + 1);
            false
        };
        // QUIC, local discovery, NetBIOS and DNS never ask.
        let p = policy(true, true);
        classify_outbound_udp(v4(1, 1, 1, 1), QUIC, p, counted);
        classify_outbound_udp(v4(1, 1, 1, 1), MDNS, p, counted);
        classify_outbound_udp(v4(1, 1, 1, 1), NETBIOS, p, counted);
        classify_outbound_udp(v4(1, 1, 1, 1), DNS, p, counted);
        assert_eq!(calls.get(), 0);
        // General asks once; encrypted DNS asks once.
        classify_outbound_udp(v4(1, 1, 1, 1), OTHER_PORT, p, counted);
        assert_eq!(calls.get(), 1);
        classify_outbound_udp(v4(1, 1, 1, 1), DOT, p, counted);
        assert_eq!(calls.get(), 2);
    }
}
