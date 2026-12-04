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

use super::test_support::build_sample_ipv4_tcp_syn;
use super::*;
use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Duration;

#[test]
fn nonblocking_pending_syn_queue_resolves_or_times_out_fail_open() {
    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    let queue: PendingSynQueue<Vec<u8>> = PendingSynQueue::new();

    let client_ip = Ipv4Addr::new(192, 0, 2, 136);
    let dst_ip = Ipv4Addr::new(93, 184, 215, 14);
    let pkt_resolved = build_sample_ipv4_tcp_syn(client_ip, dst_ip, 51001, 80);
    let meta_resolved = parse_ipv4_tcp_meta(&pkt_resolved).unwrap();

    let pkt_timeout = build_sample_ipv4_tcp_syn(client_ip, dst_ip, 51002, 80);
    let meta_timeout = parse_ipv4_tcp_meta(&pkt_timeout).unwrap();

    // Both SYNs arrive before SOCKET event or TCP table entry exists
    assert!(nat
        .try_resolve_pid_nonblocking(SocketKey::new(IPPROTO_TCP, false, 51001), |_| None)
        .is_none());
    queue.enqueue(pkt_resolved.clone(), meta_resolved);
    queue.enqueue(pkt_timeout.clone(), meta_timeout);
    assert_eq!(queue.len(), 2);

    // Poll 1: neither is resolved yet, timeout (50 ms) has not elapsed -> both remain queued
    let outcomes_1 = queue.poll_ready(&nat, Duration::from_millis(50), true, |_| None);
    assert!(outcomes_1.is_empty());
    assert_eq!(queue.len(), 2);

    // Late SOCKET event arrives for port 51001
    nat.record_socket_event(SocketKey::new(IPPROTO_TCP, false, 51001), 4632);
    let outcomes_2 = queue.poll_ready(&nat, Duration::from_millis(50), true, |_| None);
    assert_eq!(outcomes_2.len(), 1);
    assert_eq!(
        outcomes_2[0],
        PendingSynOutcome::Resolved {
            payload: pkt_resolved,
            meta: meta_resolved,
            pid: 4632,
            source: PidResolutionSource::SocketLayer,
        }
    );
    assert_eq!(queue.len(), 1);

    // Poll 3 with 0ms timeout and killSwitchEnabled=true: unresolved SYN is dropped (not reinjected)
    let outcomes_3 = queue.poll_ready(&nat, Duration::ZERO, true, |_| None);
    assert_eq!(outcomes_3.len(), 1);
    match &outcomes_3[0] {
        PendingSynOutcome::TimedOutDropped {
            meta, drop_count, ..
        } => {
            assert_eq!(meta.src_port, 51002);
            assert_eq!(*drop_count, 1);
        }
        other => panic!("Expected TimedOutDropped, got {other:?}"),
    }
    assert_eq!(nat.dropped_unattributed_syn_count(), 1);
    assert_eq!(nat.reinjected_unattributed_syn_count(), 0);
    assert!(queue.is_empty());

    // Poll 4 with 0ms timeout and killSwitchEnabled=false: unresolved SYN is returned for reinjection
    queue.enqueue(pkt_timeout.clone(), meta_timeout);
    let outcomes_4 = queue.poll_ready(&nat, Duration::ZERO, false, |_| None);
    assert_eq!(outcomes_4.len(), 1);
    match &outcomes_4[0] {
        PendingSynOutcome::TimedOutReinject {
            payload,
            meta,
            reinject_count,
            ..
        } => {
            assert_eq!(payload, &pkt_timeout);
            assert_eq!(meta.src_port, 51002);
            assert_eq!(*reinject_count, 1);
        }
        other => panic!("Expected TimedOutReinject, got {other:?}"),
    }
    assert_eq!(nat.reinjected_unattributed_syn_count(), 1);
    assert!(queue.is_empty());
}

#[test]
fn bounded_pending_udp_queue_resolves_evicts_and_times_out_per_killswitch() {
    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    let queue: PendingUdpQueue<Vec<u8>> = PendingUdpQueue::new(2);

    let client_ip = Ipv4Addr::new(192, 0, 2, 136);
    let dst_ip = Ipv4Addr::new(162, 159, 200, 1);

    let pkt1 = build_forged_ipv4_udp_reply(client_ip, 52001, dst_ip, 123, b"ntp1").unwrap();
    let meta1 = parse_ipv4_udp_meta(&pkt1).unwrap();
    let pkt2 = build_forged_ipv4_udp_reply(client_ip, 52002, dst_ip, 123, b"ntp2").unwrap();
    let meta2 = parse_ipv4_udp_meta(&pkt2).unwrap();
    let pkt3 = build_forged_ipv4_udp_reply(client_ip, 52003, dst_ip, 123, b"ntp3").unwrap();
    let meta3 = parse_ipv4_udp_meta(&pkt3).unwrap();

    assert!(queue.enqueue(&nat, pkt1.clone(), meta1, true).is_none());
    assert!(queue.enqueue(&nat, pkt2.clone(), meta2, true).is_none());
    assert_eq!(queue.len(), 2);

    // Enqueuing a 3rd packet into a capacity-2 queue evicts the oldest packet (52001)
    let evicted = queue
        .enqueue(&nat, pkt3.clone(), meta3, true)
        .expect("oldest packet evicted when capacity exceeded");
    match evicted {
        PendingUdpOutcome::TimedOutDropped {
            meta, drop_count, ..
        } => {
            assert_eq!(meta.src_port, 52001);
            assert_eq!(drop_count, 1);
        }
        other => panic!("Expected TimedOutDropped on overflow, got {other:?}"),
    }
    assert_eq!(queue.len(), 2);

    // Late SOCKET event resolves 52002
    nat.record_socket_event(SocketKey::new(IPPROTO_UDP, false, 52002), 7744);
    let outcomes = queue.poll_ready(&nat, Duration::from_millis(50), true, |_| None);
    assert_eq!(outcomes.len(), 1);
    assert_eq!(
        outcomes[0],
        PendingUdpOutcome::Resolved {
            payload: pkt2,
            meta: meta2,
            pid: 7744,
            source: PidResolutionSource::SocketLayer,
        }
    );
    assert_eq!(queue.len(), 1);

    // Remaining packet (52003) expires: with killSwitchEnabled=true it is dropped
    let expired_drop = queue.poll_ready(&nat, Duration::ZERO, true, |_| None);
    assert_eq!(expired_drop.len(), 1);
    assert!(matches!(
        expired_drop[0],
        PendingUdpOutcome::TimedOutDropped { drop_count: 2, .. }
    ));
    assert_eq!(nat.dropped_unattributed_udp_count(), 2);

    // With killSwitchEnabled=false, expired packet is returned for reinjection
    queue.enqueue(&nat, pkt3.clone(), meta3, false);
    let expired_reinject = queue.poll_ready(&nat, Duration::ZERO, false, |_| None);
    assert_eq!(expired_reinject.len(), 1);
    match &expired_reinject[0] {
        PendingUdpOutcome::TimedOutReinject {
            payload,
            meta,
            reinject_count,
            ..
        } => {
            assert_eq!(payload, &pkt3);
            assert_eq!(meta.src_port, 52003);
            assert_eq!(*reinject_count, 1);
        }
        other => panic!("Expected TimedOutReinject, got {other:?}"),
    }
    assert_eq!(nat.reinjected_unattributed_udp_count(), 1);
}

#[test]
fn pending_syn_queue_is_bounded_and_evicts_the_oldest_entry() {
    let queue: PendingSynQueue<Vec<u8>> = PendingSynQueue::with_capacity(2);
    let client_ip = Ipv4Addr::new(192, 0, 2, 136);
    let dst_ip = Ipv4Addr::new(93, 184, 215, 14);
    let mut metas = Vec::new();
    for port in [51101u16, 51102, 51103] {
        let pkt = build_sample_ipv4_tcp_syn(client_ip, dst_ip, port, 80);
        metas.push((pkt.clone(), parse_ipv4_tcp_meta(&pkt).unwrap()));
    }
    assert!(queue.enqueue(metas[0].0.clone(), metas[0].1).is_none());
    assert!(queue.enqueue(metas[1].0.clone(), metas[1].1).is_none());
    let evicted = queue
        .enqueue(metas[2].0.clone(), metas[2].1)
        .expect("oldest SYN evicted at capacity");
    assert_eq!(evicted.meta.src_port, 51101);
    assert_eq!(queue.len(), 2);
}

#[test]
fn poll_ready_resolves_outside_the_lock_and_memoizes_the_fallback_per_port() {
    use std::sync::atomic::AtomicUsize;
    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    let queue: PendingSynQueue<Vec<u8>> = PendingSynQueue::new();
    let client_ip = Ipv4Addr::new(192, 0, 2, 136);
    let dst_ip = Ipv4Addr::new(93, 184, 215, 14);
    // Three SYNs from the same local port (retransmissions) and one from another.
    for port in [51201u16, 51201, 51201, 51202] {
        let pkt = build_sample_ipv4_tcp_syn(client_ip, dst_ip, port, 80);
        queue.enqueue(pkt.clone(), parse_ipv4_tcp_meta(&pkt).unwrap());
    }
    let calls = AtomicUsize::new(0);
    let outcomes = queue.poll_ready(&nat, Duration::from_secs(5), true, |port| {
        calls.fetch_add(1, Ordering::SeqCst);
        (port == 51201).then_some(4321)
    });
    assert_eq!(outcomes.len(), 3);
    // One table lookup per distinct port, never one per queued entry.
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    // The unresolved SYN stays queued, and enqueueing remains possible afterwards.
    assert_eq!(queue.len(), 1);
}
