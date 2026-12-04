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

use super::*;
use crate::config::RuleAction;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::time::Duration;
use std::time::Instant;

#[test]
fn nat_sessions_keyed_by_4_tuple_and_validated_by_relay_peer_tuple() {
    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    let local_ip = Ipv4Addr::new(192, 0, 2, 136);
    let remote_ip_a = Ipv4Addr::new(93, 184, 215, 14);
    let remote_ip_b = Ipv4Addr::new(1, 1, 1, 1);

    let entry_a = NatSessionEntry {
        client_ip: IpAddr::V4(local_ip),
        client_port: 55000,
        orig_dst_ip: IpAddr::V4(remote_ip_a),
        orig_dst_port: 80,
        pid: 4632,
        process_name: "curl.exe".to_string(),
        process_path: "C:\\Windows\\System32\\curl.exe".to_string(),
        resolution_source: PidResolutionSource::SocketLayer,
        action: RuleAction::Proxy {
            target_id: "proxy-socks5-primary".to_string(),
        },
        matched_rule_name: "CLI Tools via SOCKS5 Proxy".to_string(),
        created_at: Instant::now(),
    };
    nat.insert_session(entry_a);

    // Exact 4-tuple lookup succeeds
    let key_a = OutboundFlowKey {
        local_ip: IpAddr::V4(local_ip),
        local_port: 55000,
        remote_ip: IpAddr::V4(remote_ip_a),
        remote_port: 80,
    };
    assert!(nat.get_session_by_flow(&key_a).is_some());

    // Different remote IP or remote port on the same local port does NOT falsely match
    let key_different_remote = OutboundFlowKey {
        local_ip: IpAddr::V4(local_ip),
        local_port: 55000,
        remote_ip: IpAddr::V4(remote_ip_b),
        remote_port: 443,
    };
    assert!(nat.get_session_by_flow(&key_different_remote).is_none());

    // Relay peer validation accepts the matching reflected peer tuple (remote_ip_a:55000)
    let valid_peer = SocketAddr::new(IpAddr::V4(remote_ip_a), 55000);
    let validated = nat
        .validate_relay_peer_addr(valid_peer)
        .expect("matching live NAT session");
    assert_eq!(validated.pid, 4632);
    assert_eq!(validated.orig_dst_port, 80);

    // Relay peer validation rejects unknown/unauthorized LAN connections to 0.0.0.0:10810
    let unauthorized_peer_wrong_ip = SocketAddr::new(IpAddr::V4(remote_ip_b), 55000);
    assert!(nat
        .validate_relay_peer_addr(unauthorized_peer_wrong_ip)
        .is_none());
    let unauthorized_peer_wrong_port = SocketAddr::new(IpAddr::V4(remote_ip_a), 55001);
    assert!(nat
        .validate_relay_peer_addr(unauthorized_peer_wrong_port)
        .is_none());

    // Removing session cleans up both maps
    assert!(nat
        .remove_session_by_relay_peer(remote_ip_a, 55000)
        .is_some());
    assert!(nat.get_session_by_flow(&key_a).is_none());
    assert!(nat.validate_relay_peer_addr(valid_peer).is_none());
}

#[test]
fn excludes_self_pid_loopback_and_upstream_proxy_from_interception() {
    let self_pid = 1234;
    let nat = TransparentNatTable::new(self_pid, 10810, 10808, 10809);
    let upstream_ip = Ipv4Addr::new(198, 51, 100, 10);
    nat.set_upstream_endpoints(vec![(IpAddr::V4(upstream_ip), 1080)]);

    let client_ip = Ipv4Addr::new(192, 168, 1, 50);
    let external_ip = Ipv4Addr::new(93, 184, 215, 14);

    assert!(nat.is_loop_or_excluded(Some(self_pid), client_ip, 50000, external_ip, 443));
    assert!(nat.is_loop_or_excluded(
        Some(4321),
        client_ip,
        50000,
        Ipv4Addr::new(127, 0, 0, 1),
        443
    ));
    assert!(nat.is_loop_or_excluded(Some(4321), client_ip, 50000, upstream_ip, 1080));
    assert!(!nat.is_loop_or_excluded(Some(4321), client_ip, 50000, external_ip, 443));
}

#[test]
fn fragment_verdicts_expire_and_stay_bounded() {
    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    nat.configure(
        Duration::from_secs(5),
        Duration::from_secs(60),
        Duration::from_millis(30),
        2,
    );
    let key = |id: u32| UdpFragmentKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
        protocol: IPPROTO_UDP,
        fragment_id: id,
    };
    nat.record_udp_fragment_verdict(key(1), UdpFragmentVerdict::Drop);
    assert_eq!(
        nat.lookup_udp_fragment_verdict(&key(1)),
        Some(UdpFragmentVerdict::Drop)
    );
    std::thread::sleep(Duration::from_millis(60));
    assert!(nat.lookup_udp_fragment_verdict(&key(1)).is_none());

    for id in 10..20 {
        nat.record_udp_fragment_verdict(key(id), UdpFragmentVerdict::Reinject);
    }
    assert!(nat.udp_fragment_verdicts.len() <= 2);
}

#[test]
fn fragment_verdict_eviction_spares_drop_verdicts_while_a_reinject_entry_exists() {
    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    nat.configure(
        Duration::from_secs(5),
        Duration::from_secs(60),
        Duration::from_secs(60),
        2,
    );
    let key = |id: u32| UdpFragmentKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
        protocol: IPPROTO_UDP,
        fragment_id: id,
    };
    nat.record_udp_fragment_verdict(key(1), UdpFragmentVerdict::Drop);
    nat.record_udp_fragment_verdict(key(2), UdpFragmentVerdict::Reinject);
    // At capacity: the Reinject entry is the victim, never the Drop entry.
    nat.record_udp_fragment_verdict(key(3), UdpFragmentVerdict::Drop);
    assert_eq!(
        nat.lookup_udp_fragment_verdict(&key(1)),
        Some(UdpFragmentVerdict::Drop)
    );
    assert!(nat.lookup_udp_fragment_verdict(&key(2)).is_none());
    assert_eq!(
        nat.lookup_udp_fragment_verdict(&key(3)),
        Some(UdpFragmentVerdict::Drop)
    );

    // Only Drop entries left: one of them is evicted so the table stays bounded.
    nat.record_udp_fragment_verdict(key(4), UdpFragmentVerdict::Drop);
    assert_eq!(nat.udp_fragment_verdicts.len(), 2);
    assert_eq!(
        nat.lookup_udp_fragment_verdict(&key(4)),
        Some(UdpFragmentVerdict::Drop)
    );
}

#[test]
fn fragment_verdict_eviction_removes_the_oldest_entry_of_each_kind() {
    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    nat.configure(
        Duration::from_secs(5),
        Duration::from_secs(60),
        Duration::from_secs(60),
        3,
    );
    let key = |id: u32| UdpFragmentKey {
        src_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        dst_ip: IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)),
        protocol: IPPROTO_UDP,
        fragment_id: id,
    };
    let pause = || std::thread::sleep(Duration::from_millis(5));
    nat.record_udp_fragment_verdict(key(1), UdpFragmentVerdict::Reinject);
    pause();
    nat.record_udp_fragment_verdict(key(2), UdpFragmentVerdict::Reinject);
    pause();
    nat.record_udp_fragment_verdict(key(3), UdpFragmentVerdict::Reinject);
    pause();
    nat.record_udp_fragment_verdict(key(4), UdpFragmentVerdict::Drop);
    // The oldest Reinject entry (1) is gone, the newer ones survive.
    assert!(nat.lookup_udp_fragment_verdict(&key(1)).is_none());
    assert!(nat.lookup_udp_fragment_verdict(&key(2)).is_some());
    assert!(nat.lookup_udp_fragment_verdict(&key(3)).is_some());
    assert!(nat.lookup_udp_fragment_verdict(&key(4)).is_some());

    // Only Drop entries: the oldest one is evicted.
    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    nat.configure(
        Duration::from_secs(5),
        Duration::from_secs(60),
        Duration::from_secs(60),
        2,
    );
    nat.record_udp_fragment_verdict(key(1), UdpFragmentVerdict::Drop);
    pause();
    nat.record_udp_fragment_verdict(key(2), UdpFragmentVerdict::Drop);
    pause();
    nat.record_udp_fragment_verdict(key(3), UdpFragmentVerdict::Drop);
    assert!(nat.lookup_udp_fragment_verdict(&key(1)).is_none());
    assert!(nat.lookup_udp_fragment_verdict(&key(2)).is_some());
    assert!(nat.lookup_udp_fragment_verdict(&key(3)).is_some());
}

#[test]
fn socket_pid_cache_is_keyed_by_protocol_family_and_port_and_forgets_closed_sockets() {
    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    let tcp4 = SocketKey::new(IPPROTO_TCP, false, 40000);
    let udp4 = SocketKey::new(IPPROTO_UDP, false, 40000);
    let tcp6 = SocketKey::new(IPPROTO_TCP, true, 40000);
    nat.record_socket_event(tcp4, 111);

    assert_eq!(
        nat.try_resolve_pid_nonblocking(tcp4, |_| None),
        Some((111, PidResolutionSource::SocketLayer))
    );
    // Same port number, other protocol or address family: no inherited owner.
    assert!(nat.try_resolve_pid_nonblocking(udp4, |_| None).is_none());
    assert!(nat.try_resolve_pid_nonblocking(tcp6, |_| None).is_none());

    // A Close event of another PID must not evict the owner; the owner's Close does.
    nat.record_socket_close(tcp4, 222);
    assert!(nat.try_resolve_pid_nonblocking(tcp4, |_| None).is_some());
    nat.record_socket_close(tcp4, 111);
    assert!(nat.try_resolve_pid_nonblocking(tcp4, |_| None).is_none());
}

#[test]
fn socket_pid_cache_entries_expire_after_the_configured_ttl() {
    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    nat.configure(
        Duration::from_millis(20),
        Duration::from_secs(60),
        Duration::from_secs(10),
        16,
    );
    let key = SocketKey::new(IPPROTO_UDP, false, 41000);
    nat.record_socket_event(key, 77);
    assert!(nat.try_resolve_pid_nonblocking(key, |_| None).is_some());
    std::thread::sleep(Duration::from_millis(50));
    assert!(nat.try_resolve_pid_nonblocking(key, |_| None).is_none());
    nat.sweep_expired();
    assert!(nat.socket_pid_cache.is_empty());
}

fn sample_session(client_port: u16, created_at: Instant) -> NatSessionEntry {
    NatSessionEntry {
        client_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 25)),
        client_port,
        orig_dst_ip: IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14)),
        orig_dst_port: 443,
        pid: 1,
        process_name: "x.exe".to_string(),
        process_path: "x.exe".to_string(),
        resolution_source: PidResolutionSource::SocketLayer,
        action: RuleAction::Direct,
        matched_rule_name: "r".to_string(),
        created_at,
    }
}

#[test]
fn half_open_sessions_expire_but_sessions_adopted_by_the_relay_survive() {
    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    let old = Instant::now() - Duration::from_secs(120);
    nat.insert_session(sample_session(50001, old));
    nat.insert_session(sample_session(50002, old));
    nat.insert_session(sample_session(50003, Instant::now()));
    assert_eq!(nat.session_count(), 3);

    // The relay accepted 50002: it is a live connection, however old.
    let peer = (IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14)), 50002);
    assert!(nat
        .validate_relay_peer_addr(SocketAddr::new(peer.0, peer.1))
        .is_some());

    assert_eq!(nat.sweep_expired(), 1);
    assert_eq!(nat.session_count(), 2);
    assert!(nat
        .get_session_by_relay_peer(IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14)), 50001)
        .is_none());
    assert!(nat
        .get_session_by_relay_peer(IpAddr::V4(Ipv4Addr::new(93, 184, 215, 14)), 50002)
        .is_some());

    // Closing the adopted session removes it for good.
    assert!(nat.remove_session_by_relay_peer(peer.0, peer.1).is_some());
    assert_eq!(nat.session_count(), 1);
}
