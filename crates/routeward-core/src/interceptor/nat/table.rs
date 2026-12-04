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

use super::flow::{NatSessionEntry, OutboundFlowKey, PidResolutionSource, SocketKey};
use super::fragment::{UdpFragmentKey, UdpFragmentVerdict};
use super::{IPPROTO_TCP, IPPROTO_UDP};
use dashmap::DashMap;
use parking_lot::RwLock;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

/// Fallback `socket_pid_cache` TTL used until the daemon applies `socketPidCacheTtlMs` through
/// [`TransparentNatTable::configure`]. Mirrors the `system_constants.json` default.
const DEFAULT_SOCKET_PID_CACHE_TTL_MS: u64 = 5_000;
/// Fallback half-open NAT session TTL (mirrors `natHalfOpenSessionTtlSecs`).
const DEFAULT_NAT_HALF_OPEN_SESSION_TTL_SECS: u64 = 60;
/// Fallback UDP fragment verdict TTL (mirrors `udpFragmentVerdictTtlMs`).
const DEFAULT_UDP_FRAGMENT_VERDICT_TTL_MS: u64 = 10_000;
/// Fallback UDP fragment verdict capacity (mirrors `maxUdpFragmentVerdicts`).
const DEFAULT_MAX_UDP_FRAGMENT_VERDICTS: usize = 4_096;

/// RAII guard that unregisters a self-owned local UDP or TCP port from [`TransparentNatTable`] when dropped.
pub struct SelfPortGuard {
    map: Arc<DashMap<u16, Instant>>,
    port: u16,
}

impl Drop for SelfPortGuard {
    fn drop(&mut self) {
        self.map.remove(&self.port);
    }
}

/// Thread-safe NAT state table and loop-prevention registry for transparent TCP redirection.
#[derive(Clone)]
pub struct TransparentNatTable {
    socket_pid_cache: Arc<DashMap<SocketKey, (u32, Instant)>>,
    socket_cache_ttl_ms: Arc<AtomicU64>,
    half_open_session_ttl_secs: Arc<AtomicU64>,
    fragment_verdict_ttl_ms: Arc<AtomicU64>,
    fragment_verdict_capacity: Arc<AtomicUsize>,
    udp_fragment_verdicts: Arc<DashMap<UdpFragmentKey, (UdpFragmentVerdict, Instant)>>,
    /// Flows whose reflected SYN has been accepted by the local relay; the sweep never expires them.
    adopted_flows: Arc<DashMap<OutboundFlowKey, ()>>,
    self_udp_ports: Arc<DashMap<u16, Instant>>,
    self_tcp_ports: Arc<DashMap<u16, Instant>>,
    sessions_by_flow: Arc<DashMap<OutboundFlowKey, NatSessionEntry>>,
    peer_to_flow: Arc<DashMap<(IpAddr, u16), OutboundFlowKey>>,
    self_pid: u32,
    transparent_relay_port: u16,
    local_socks_port: u16,
    local_http_port: u16,
    upstream_endpoints: Arc<RwLock<Vec<(IpAddr, u16)>>>,
    dropped_unattributed_syn_count: Arc<AtomicU64>,
    reinjected_unattributed_syn_count: Arc<AtomicU64>,
    dropped_unattributed_udp_count: Arc<AtomicU64>,
    reinjected_unattributed_udp_count: Arc<AtomicU64>,
}

impl TransparentNatTable {
    /// Creates a new `TransparentNatTable` protecting `self_pid` and local relay ports.
    pub fn new(
        self_pid: u32,
        transparent_relay_port: u16,
        local_socks_port: u16,
        local_http_port: u16,
    ) -> Self {
        Self {
            socket_pid_cache: Arc::new(DashMap::new()),
            socket_cache_ttl_ms: Arc::new(AtomicU64::new(DEFAULT_SOCKET_PID_CACHE_TTL_MS)),
            half_open_session_ttl_secs: Arc::new(AtomicU64::new(
                DEFAULT_NAT_HALF_OPEN_SESSION_TTL_SECS,
            )),
            fragment_verdict_ttl_ms: Arc::new(AtomicU64::new(DEFAULT_UDP_FRAGMENT_VERDICT_TTL_MS)),
            fragment_verdict_capacity: Arc::new(AtomicUsize::new(
                DEFAULT_MAX_UDP_FRAGMENT_VERDICTS,
            )),
            udp_fragment_verdicts: Arc::new(DashMap::new()),
            adopted_flows: Arc::new(DashMap::new()),
            self_udp_ports: Arc::new(DashMap::new()),
            self_tcp_ports: Arc::new(DashMap::new()),
            sessions_by_flow: Arc::new(DashMap::new()),
            peer_to_flow: Arc::new(DashMap::new()),
            self_pid,
            transparent_relay_port,
            local_socks_port,
            local_http_port,
            upstream_endpoints: Arc::new(RwLock::new(Vec::new())),
            dropped_unattributed_syn_count: Arc::new(AtomicU64::new(0)),
            reinjected_unattributed_syn_count: Arc::new(AtomicU64::new(0)),
            dropped_unattributed_udp_count: Arc::new(AtomicU64::new(0)),
            reinjected_unattributed_udp_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Applies the tunable lifetimes of the socket-to-PID cache, half-open NAT sessions and UDP
    /// fragment verdicts (`socketPidCacheTtlMs`, `natHalfOpenSessionTtlSecs`,
    /// `udpFragmentVerdictTtlMs`, `maxUdpFragmentVerdicts`). Clones of the table share the values.
    pub fn configure(
        &self,
        socket_cache_ttl: Duration,
        half_open_session_ttl: Duration,
        fragment_verdict_ttl: Duration,
        fragment_verdict_capacity: usize,
    ) {
        self.socket_cache_ttl_ms
            .store(socket_cache_ttl.as_millis() as u64, Ordering::Relaxed);
        self.half_open_session_ttl_secs
            .store(half_open_session_ttl.as_secs(), Ordering::Relaxed);
        self.fragment_verdict_ttl_ms
            .store(fragment_verdict_ttl.as_millis() as u64, Ordering::Relaxed);
        self.fragment_verdict_capacity
            .store(fragment_verdict_capacity.max(1), Ordering::Relaxed);
    }

    fn socket_cache_ttl(&self) -> Duration {
        Duration::from_millis(self.socket_cache_ttl_ms.load(Ordering::Relaxed))
    }

    /// Returns the configured half-open NAT session TTL.
    pub fn half_open_session_ttl(&self) -> Duration {
        Duration::from_secs(self.half_open_session_ttl_secs.load(Ordering::Relaxed))
    }

    /// Records the verdict applied to the first fragment of a UDP datagram so later fragments of
    /// the same datagram (same addresses, protocol and identification) receive the same verdict.
    pub fn record_udp_fragment_verdict(&self, key: UdpFragmentKey, verdict: UdpFragmentVerdict) {
        let capacity = self.fragment_verdict_capacity.load(Ordering::Relaxed);
        if self.udp_fragment_verdicts.len() >= capacity {
            let ttl = Duration::from_millis(self.fragment_verdict_ttl_ms.load(Ordering::Relaxed));
            self.udp_fragment_verdicts
                .retain(|_, (_, at)| at.elapsed() < ttl);
            if self.udp_fragment_verdicts.len() >= capacity {
                // Evict the OLDEST Reinject entry first: losing a Drop verdict would turn the
                // remaining fragments of a blocked datagram into orphans that leak when the
                // kill switch is off. The oldest Drop entry goes only when no Reinject exists.
                let oldest = |wanted: UdpFragmentVerdict| {
                    self.udp_fragment_verdicts
                        .iter()
                        .filter(|e| e.value().0 == wanted)
                        .min_by_key(|e| e.value().1)
                        .map(|e| *e.key())
                };
                let victim = oldest(UdpFragmentVerdict::Reinject)
                    .or_else(|| oldest(UdpFragmentVerdict::Drop));
                if let Some(victim) = victim {
                    self.udp_fragment_verdicts.remove(&victim);
                }
            }
        }
        self.udp_fragment_verdicts
            .insert(key, (verdict, Instant::now()));
    }

    /// Returns the cached verdict for a fragment's datagram, if one was recorded within the TTL.
    pub fn lookup_udp_fragment_verdict(&self, key: &UdpFragmentKey) -> Option<UdpFragmentVerdict> {
        let ttl = Duration::from_millis(self.fragment_verdict_ttl_ms.load(Ordering::Relaxed));
        let entry = self.udp_fragment_verdicts.get(key)?;
        let (verdict, at) = *entry.value();
        drop(entry);
        if at.elapsed() < ttl {
            Some(verdict)
        } else {
            self.udp_fragment_verdicts.remove(key);
            None
        }
    }

    /// Removes expired socket-to-PID cache entries, half-open NAT sessions that never reached the
    /// local relay and expired UDP fragment verdicts. Returns the number of removed NAT sessions.
    pub fn sweep_expired(&self) -> usize {
        let socket_ttl = self.socket_cache_ttl();
        self.socket_pid_cache
            .retain(|_, (_, at)| at.elapsed() < socket_ttl);
        let verdict_ttl =
            Duration::from_millis(self.fragment_verdict_ttl_ms.load(Ordering::Relaxed));
        self.udp_fragment_verdicts
            .retain(|_, (_, at)| at.elapsed() < verdict_ttl);
        self.sweep_expired_sessions(self.half_open_session_ttl())
    }

    /// Removes NAT sessions older than `ttl` whose reflected SYN was never accepted by the local
    /// relay (half-open). Sessions adopted by a live relay connection are removed by the relay on
    /// close and are never expired here, so long-lived connections keep working.
    pub fn sweep_expired_sessions(&self, ttl: Duration) -> usize {
        let expired: Vec<OutboundFlowKey> = self
            .sessions_by_flow
            .iter()
            .filter(|e| {
                e.value().created_at.elapsed() >= ttl && !self.adopted_flows.contains_key(e.key())
            })
            .map(|e| *e.key())
            .collect();
        let mut removed = 0;
        for flow_key in expired {
            if let Some((_, entry)) = self.sessions_by_flow.remove(&flow_key) {
                let peer_key = entry.relay_peer_key();
                // Only unlink the peer index when it still points at this flow.
                self.peer_to_flow
                    .remove_if(&peer_key, |_, mapped| *mapped == flow_key);
                removed += 1;
            }
        }
        self.adopted_flows
            .retain(|flow, _| self.sessions_by_flow.contains_key(flow));
        removed
    }

    /// Returns the number of tracked NAT sessions.
    pub fn session_count(&self) -> usize {
        self.sessions_by_flow.len()
    }

    /// Registers a local UDP port bound by RouteWard itself so `WinDivert` passes its packets through without interception.
    pub fn register_self_udp_port(&self, port: u16) -> SelfPortGuard {
        let now = Instant::now();
        self.self_udp_ports.insert(port, now);
        for ipv6 in [false, true] {
            self.socket_pid_cache.insert(
                SocketKey::new(IPPROTO_UDP, ipv6, port),
                (self.self_pid, now),
            );
        }
        SelfPortGuard {
            map: Arc::clone(&self.self_udp_ports),
            port,
        }
    }

    /// Returns `true` if `port` is currently registered as a RouteWard-owned local UDP socket port.
    pub fn is_self_udp_port(&self, port: u16) -> bool {
        self.self_udp_ports.contains_key(&port)
    }

    /// Registers a local TCP port bound by RouteWard itself so `WinDivert` passes its packets through without interception.
    pub fn register_self_tcp_port(&self, port: u16) -> SelfPortGuard {
        let now = Instant::now();
        self.self_tcp_ports.insert(port, now);
        for ipv6 in [false, true] {
            self.socket_pid_cache.insert(
                SocketKey::new(IPPROTO_TCP, ipv6, port),
                (self.self_pid, now),
            );
        }
        SelfPortGuard {
            map: Arc::clone(&self.self_tcp_ports),
            port,
        }
    }

    /// Returns `true` if `port` is currently registered as a RouteWard-owned local TCP socket port.
    pub fn is_self_tcp_port(&self, port: u16) -> bool {
        self.self_tcp_ports.contains_key(&port)
    }

    /// Increments and returns the 1-based counter of timed-out Pending SYNs dropped while `killSwitchEnabled=true`.
    pub fn record_dropped_unattributed_syn(&self) -> u64 {
        self.dropped_unattributed_syn_count
            .fetch_add(1, Ordering::SeqCst)
            + 1
    }

    /// Returns the total number of timed-out Pending SYNs dropped while `killSwitchEnabled=true`.
    pub fn dropped_unattributed_syn_count(&self) -> u64 {
        self.dropped_unattributed_syn_count.load(Ordering::SeqCst)
    }

    /// Increments and returns the 1-based counter of timed-out Pending SYNs reinjected while `killSwitchEnabled=false`.
    pub fn record_reinjected_unattributed_syn(&self) -> u64 {
        self.reinjected_unattributed_syn_count
            .fetch_add(1, Ordering::SeqCst)
            + 1
    }

    /// Returns the total number of timed-out Pending SYNs reinjected while `killSwitchEnabled=false`.
    pub fn reinjected_unattributed_syn_count(&self) -> u64 {
        self.reinjected_unattributed_syn_count
            .load(Ordering::SeqCst)
    }

    /// Increments and returns the 1-based counter of timed-out Pending UDP datagrams dropped while `killSwitchEnabled=true`.
    pub fn record_dropped_unattributed_udp(&self) -> u64 {
        self.dropped_unattributed_udp_count
            .fetch_add(1, Ordering::SeqCst)
            + 1
    }

    /// Returns the total number of timed-out Pending UDP datagrams dropped while `killSwitchEnabled=true`.
    pub fn dropped_unattributed_udp_count(&self) -> u64 {
        self.dropped_unattributed_udp_count.load(Ordering::SeqCst)
    }

    /// Increments and returns the 1-based counter of timed-out Pending UDP datagrams reinjected while `killSwitchEnabled=false`.
    pub fn record_reinjected_unattributed_udp(&self) -> u64 {
        self.reinjected_unattributed_udp_count
            .fetch_add(1, Ordering::SeqCst)
            + 1
    }

    /// Returns the total number of timed-out Pending UDP datagrams reinjected while `killSwitchEnabled=false`.
    pub fn reinjected_unattributed_udp_count(&self) -> u64 {
        self.reinjected_unattributed_udp_count
            .load(Ordering::SeqCst)
    }

    /// Updates the list of upstream proxy endpoints excluded from interception to avoid loops.
    pub fn set_upstream_endpoints(&self, endpoints: Vec<(IpAddr, u16)>) {
        *self.upstream_endpoints.write() = endpoints;
    }

    /// Returns a snapshot of the upstream proxy endpoints excluded from interception.
    pub fn upstream_endpoints(&self) -> Vec<(IpAddr, u16)> {
        self.upstream_endpoints.read().clone()
    }

    /// Records a `(protocol, family, local_port) -> pid` mapping observed on `WINDIVERT_LAYER_SOCKET`.
    pub fn record_socket_event(&self, key: SocketKey, pid: u32) {
        if key.local_port != 0 && pid != 0 {
            self.socket_pid_cache.insert(key, (pid, Instant::now()));
        }
    }

    /// Forgets the owner of a socket that has been closed so a process reusing the port number
    /// never inherits the previous owner's rule. Only an entry recorded for the closing `pid` is removed.
    pub fn record_socket_close(&self, key: SocketKey, pid: u32) {
        self.socket_pid_cache
            .remove_if(&key, |_, (cached_pid, _)| pid == 0 || *cached_pid == pid);
    }

    /// Attempts to resolve the owning PID for a socket immediately without sleeping.
    ///
    /// First checks the `SOCKET` layer cache; if absent, performs a single non-blocking call to `fallback_fn`.
    pub fn try_resolve_pid_nonblocking<F>(
        &self,
        key: SocketKey,
        fallback_fn: F,
    ) -> Option<(u32, PidResolutionSource)>
    where
        F: Fn(u16) -> Option<u32>,
    {
        if let Some(entry) = self.socket_pid_cache.get(&key) {
            if entry.value().1.elapsed() <= self.socket_cache_ttl() {
                return Some((entry.value().0, PidResolutionSource::SocketLayer));
            }
        }

        if let Some(pid) = fallback_fn(key.local_port) {
            if pid != 0 {
                self.record_socket_event(key, pid);
                return Some((pid, PidResolutionSource::TcpTableFallback));
            }
        }

        None
    }

    /// Returns `true` when `pid` matches RouteWard's own process ID.
    pub fn is_self_pid(&self, pid: Option<u32>) -> bool {
        pid == Some(self.self_pid)
    }

    /// Checks whether a connection must bypass interception to prevent routing loops.
    pub fn is_loop_or_excluded(
        &self,
        pid: Option<u32>,
        src_ip: impl Into<IpAddr>,
        src_port: u16,
        dst_ip: impl Into<IpAddr>,
        dst_port: u16,
    ) -> bool {
        if pid == Some(self.self_pid)
            || self.is_self_tcp_port(src_port)
            || self.is_self_udp_port(src_port)
        {
            return true;
        }
        let src_ip = src_ip.into();
        let dst_ip = dst_ip.into();
        let addr_excluded = |ip: IpAddr| match ip {
            IpAddr::V4(v4) => {
                v4.is_loopback() || v4.is_broadcast() || v4.is_multicast() || v4.is_unspecified()
            }
            IpAddr::V6(v6) => {
                v6.is_loopback()
                    || v6.is_multicast()
                    || v6.is_unspecified()
                    || v6.is_unicast_link_local()
            }
        };
        if addr_excluded(src_ip) || addr_excluded(dst_ip) {
            return true;
        }
        if src_port == self.transparent_relay_port
            || dst_port == self.transparent_relay_port
            || dst_port == self.local_socks_port
            || dst_port == self.local_http_port
        {
            return true;
        }

        let upstreams = self.upstream_endpoints.read();
        upstreams
            .iter()
            .any(|(up_ip, up_port)| *up_ip == dst_ip && *up_port == dst_port)
    }

    /// Inserts a NAT session entry keyed by its full outbound 4-tuple and indexed by its reflected relay peer tuple.
    pub fn insert_session(&self, entry: NatSessionEntry) {
        let flow_key = entry.outbound_flow_key();
        let peer_key = entry.relay_peer_key();
        self.peer_to_flow.insert(peer_key, flow_key);
        // A re-inserted flow (new SYN on a reused 4-tuple) starts half-open again.
        self.adopted_flows.remove(&flow_key);
        self.sessions_by_flow.insert(flow_key, entry);
    }

    /// Retrieves a cloned NAT session entry by its full outbound 4-tuple `(local_ip, local_port, remote_ip, remote_port)`.
    pub fn get_session_by_flow(&self, flow_key: &OutboundFlowKey) -> Option<NatSessionEntry> {
        self.sessions_by_flow
            .get(flow_key)
            .map(|e| e.value().clone())
    }

    /// Retrieves a cloned NAT session entry by the reflected `(peer_ip, peer_port)` tuple seen by the relay.
    pub fn get_session_by_relay_peer(
        &self,
        peer_ip: impl Into<IpAddr>,
        peer_port: u16,
    ) -> Option<NatSessionEntry> {
        let flow_key = *self.peer_to_flow.get(&(peer_ip.into(), peer_port))?.value();
        self.get_session_by_flow(&flow_key)
    }

    /// Validates a peer `SocketAddr` accepted by the transparent TCP relay against live NAT sessions.
    ///
    /// A validated peer has reached the local relay, so its session is marked as adopted and is no
    /// longer subject to the half-open expiry sweep.
    pub fn validate_relay_peer_addr(&self, peer_addr: SocketAddr) -> Option<NatSessionEntry> {
        let session = self.get_session_by_relay_peer(peer_addr.ip(), peer_addr.port())?;
        self.adopted_flows.insert(session.outbound_flow_key(), ());
        Some(session)
    }

    /// Removes the NAT session entry associated with the reflected relay peer `(peer_ip, peer_port)`.
    pub fn remove_session_by_relay_peer(
        &self,
        peer_ip: impl Into<IpAddr>,
        peer_port: u16,
    ) -> Option<NatSessionEntry> {
        let (_, flow_key) = self.peer_to_flow.remove(&(peer_ip.into(), peer_port))?;
        self.adopted_flows.remove(&flow_key);
        self.sessions_by_flow.remove(&flow_key).map(|(_, v)| v)
    }

    /// Removes the NAT session of a flow, if any, together with its relay peer index entry.
    /// Used when a flow turns out to be exempt (a DNS server process) so that later segments of the
    /// 4-tuple are not reflected to the relay by a stale session.
    pub fn remove_session_by_flow(&self, flow_key: &OutboundFlowKey) -> Option<NatSessionEntry> {
        let (_, entry) = self.sessions_by_flow.remove(flow_key)?;
        self.peer_to_flow
            .remove_if(&entry.relay_peer_key(), |_, mapped| mapped == flow_key);
        self.adopted_flows.remove(flow_key);
        Some(entry)
    }

    /// Returns the transparent relay TCP port.
    pub fn transparent_relay_port(&self) -> u16 {
        self.transparent_relay_port
    }
}

#[cfg(test)]
#[path = "table_tests.rs"]
mod tests;
