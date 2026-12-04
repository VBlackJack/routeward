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

use super::flow::{Ipv4TcpPacketMeta, Ipv4UdpPacketMeta, PacketSourcePort, PidResolutionSource};
use super::table::TransparentNatTable;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

/// Default bound of a [`PendingSynQueue`] built with [`PendingSynQueue::new`].
const DEFAULT_PENDING_SYN_QUEUE_CAPACITY: usize = 1_024;

/// Queued outbound SYN packet awaiting asynchronous PID resolution outside the network receive loop.
#[derive(Debug, Clone)]
pub struct PendingSynEntry<T, M = Ipv4TcpPacketMeta> {
    pub payload: T,
    pub meta: M,
    pub enqueued_at: Instant,
}

/// Outcome of polling a queued SYN packet in `PendingSynQueue`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingSynOutcome<T, M = Ipv4TcpPacketMeta> {
    /// PID was resolved before timeout via `SocketLayer` or `TcpTableFallback`.
    Resolved {
        payload: T,
        meta: M,
        pid: u32,
        source: PidResolutionSource,
    },
    /// Timeout expired without resolving a PID while `killSwitchEnabled=true`; the SYN payload is
    /// dropped without response so the client retransmits the SYN (~1 s later) after attribution succeeds.
    TimedOutDropped {
        meta: M,
        elapsed_ms: u64,
        drop_count: u64,
    },
    /// Timeout expired without resolving a PID while `killSwitchEnabled=false`; caller reinjects the SYN unmodified (fail-open).
    TimedOutReinject {
        payload: T,
        meta: M,
        elapsed_ms: u64,
        reinject_count: u64,
    },
}

/// Non-blocking queue holding unresolved outbound SYN packets so the main `NETWORK` receive loop never sleeps.
#[derive(Clone)]
pub struct PendingSynQueue<T, M = Ipv4TcpPacketMeta> {
    inner: Arc<Mutex<VecDeque<PendingSynEntry<T, M>>>>,
    max_capacity: usize,
}

impl<T, M> Default for PendingSynQueue<T, M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, M> PendingSynQueue<T, M> {
    /// Creates an empty `PendingSynQueue` bounded to the default capacity.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_PENDING_SYN_QUEUE_CAPACITY)
    }

    /// Creates an empty `PendingSynQueue` bounded to `max_capacity` entries (at least one).
    pub fn with_capacity(max_capacity: usize) -> Self {
        let cap = max_capacity.max(1);
        Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(cap.min(256)))),
            max_capacity: cap,
        }
    }

    /// Enqueues an unresolved SYN packet with the current timestamp. When the queue is full the
    /// oldest entry is evicted and returned so the caller can log it: the client retransmits the
    /// SYN, so dropping the oldest never lets a connection bypass attribution.
    pub fn enqueue(&self, payload: T, meta: M) -> Option<PendingSynEntry<T, M>> {
        let mut queue = self.inner.lock();
        let evicted = if queue.len() >= self.max_capacity {
            queue.pop_front()
        } else {
            None
        };
        queue.push_back(PendingSynEntry {
            payload,
            meta,
            enqueued_at: Instant::now(),
        });
        evicted
    }

    /// Returns the number of currently queued SYN packets.
    pub fn len(&self) -> usize {
        self.inner.lock().len()
    }

    /// Returns `true` if no SYN packets are waiting in the queue.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().is_empty()
    }
}

impl<T, M: PacketSourcePort> PendingSynQueue<T, M> {
    /// Polls all queued SYN packets without sleeping, returning resolved, dropped (`killSwitchEnabled=true`),
    /// or reinjected (`killSwitchEnabled=false`) outcomes and keeping still-pending entries in the queue.
    pub fn poll_ready<F>(
        &self,
        nat: &TransparentNatTable,
        timeout: Duration,
        kill_switch_enabled: bool,
        fallback_fn: F,
    ) -> Vec<PendingSynOutcome<T, M>>
    where
        F: Fn(u16) -> Option<u32>,
    {
        // Take the snapshot under the lock and resolve outside it: the PID fallback walks the OS
        // socket table, which must never block the receive loop enqueueing new SYNs.
        let snapshot: VecDeque<PendingSynEntry<T, M>> = std::mem::take(&mut *self.inner.lock());
        let mut outcomes = Vec::new();
        let mut still_pending = VecDeque::new();
        let memo = memoize_fallback(fallback_fn);

        for entry in snapshot {
            if let Some((pid, source)) =
                nat.try_resolve_pid_nonblocking(entry.meta.socket_key(), &memo)
            {
                outcomes.push(PendingSynOutcome::Resolved {
                    payload: entry.payload,
                    meta: entry.meta,
                    pid,
                    source,
                });
            } else {
                let elapsed = entry.enqueued_at.elapsed();
                if elapsed >= timeout {
                    let elapsed_ms = elapsed.as_millis() as u64;
                    if kill_switch_enabled {
                        let drop_count = nat.record_dropped_unattributed_syn();
                        outcomes.push(PendingSynOutcome::TimedOutDropped {
                            meta: entry.meta,
                            elapsed_ms,
                            drop_count,
                        });
                    } else {
                        let reinject_count = nat.record_reinjected_unattributed_syn();
                        outcomes.push(PendingSynOutcome::TimedOutReinject {
                            payload: entry.payload,
                            meta: entry.meta,
                            elapsed_ms,
                            reinject_count,
                        });
                    }
                } else {
                    still_pending.push_back(entry);
                }
            }
        }

        if !still_pending.is_empty() {
            // Entries enqueued while resolving are newer: keep the pending ones in front.
            let mut queue = self.inner.lock();
            while let Some(entry) = still_pending.pop_back() {
                queue.push_front(entry);
            }
        }

        outcomes
    }
}

/// Wraps a PID fallback lookup so each distinct local port is resolved at most once per poll cycle.
fn memoize_fallback<F: Fn(u16) -> Option<u32>>(fallback_fn: F) -> impl Fn(u16) -> Option<u32> {
    let cache: std::cell::RefCell<HashMap<u16, Option<u32>>> =
        std::cell::RefCell::new(HashMap::new());
    move |port| {
        if let Some(hit) = cache.borrow().get(&port) {
            return *hit;
        }
        let resolved = fallback_fn(port);
        cache.borrow_mut().insert(port, resolved);
        resolved
    }
}

/// Queued outbound UDP packet awaiting asynchronous PID resolution outside the network receive loop.
#[derive(Debug, Clone)]
pub struct PendingUdpEntry<T, M = Ipv4UdpPacketMeta> {
    pub payload: T,
    pub meta: M,
    pub enqueued_at: Instant,
}

/// Outcome of polling or evicting a queued UDP packet in [`PendingUdpQueue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingUdpOutcome<T, M = Ipv4UdpPacketMeta> {
    /// PID was resolved before timeout via `SocketLayer` or `GetExtendedUdpTable` (`TcpTableFallback`).
    Resolved {
        payload: T,
        meta: M,
        pid: u32,
        source: PidResolutionSource,
    },
    /// Timeout expired or bounded queue overflowed while `killSwitchEnabled=true`; datagram is dropped.
    TimedOutDropped {
        meta: M,
        elapsed_ms: u64,
        drop_count: u64,
    },
    /// Timeout expired or bounded queue overflowed while `killSwitchEnabled=false`; caller reinjects datagram unmodified.
    TimedOutReinject {
        payload: T,
        meta: M,
        elapsed_ms: u64,
        reinject_count: u64,
    },
}

/// Bounded non-blocking queue holding unresolved first outbound UDP datagrams so the main `NETWORK` receive loop never sleeps.
#[derive(Clone)]
pub struct PendingUdpQueue<T, M = Ipv4UdpPacketMeta> {
    inner: Arc<Mutex<VecDeque<PendingUdpEntry<T, M>>>>,
    max_capacity: usize,
}

impl<T, M> Default for PendingUdpQueue<T, M> {
    fn default() -> Self {
        Self::new(256)
    }
}

impl<T, M> PendingUdpQueue<T, M> {
    /// Creates an empty `PendingUdpQueue` bounded to `max_capacity` entries.
    pub fn new(max_capacity: usize) -> Self {
        let cap = max_capacity.max(1);
        Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(cap))),
            max_capacity: cap,
        }
    }

    /// Enqueues an unresolved UDP packet. If the queue is at `max_capacity`, evicts the oldest entry
    /// and returns its drop/reinject outcome according to `kill_switch_enabled`.
    pub fn enqueue(
        &self,
        nat: &TransparentNatTable,
        payload: T,
        meta: M,
        kill_switch_enabled: bool,
    ) -> Option<PendingUdpOutcome<T, M>> {
        let mut queue = self.inner.lock();
        let evicted = if queue.len() >= self.max_capacity {
            queue.pop_front().map(|oldest| {
                let elapsed_ms = oldest.enqueued_at.elapsed().as_millis() as u64;
                if kill_switch_enabled {
                    let drop_count = nat.record_dropped_unattributed_udp();
                    PendingUdpOutcome::TimedOutDropped {
                        meta: oldest.meta,
                        elapsed_ms,
                        drop_count,
                    }
                } else {
                    let reinject_count = nat.record_reinjected_unattributed_udp();
                    PendingUdpOutcome::TimedOutReinject {
                        payload: oldest.payload,
                        meta: oldest.meta,
                        elapsed_ms,
                        reinject_count,
                    }
                }
            })
        } else {
            None
        };

        queue.push_back(PendingUdpEntry {
            payload,
            meta,
            enqueued_at: Instant::now(),
        });
        evicted
    }

    /// Returns the number of currently queued UDP datagrams.
    pub fn len(&self) -> usize {
        self.inner.lock().len()
    }

    /// Returns `true` if no UDP datagrams are waiting in the queue.
    pub fn is_empty(&self) -> bool {
        self.inner.lock().is_empty()
    }
}

impl<T, M: PacketSourcePort> PendingUdpQueue<T, M> {
    /// Polls all queued UDP datagrams without sleeping, returning resolved, dropped (`killSwitchEnabled=true`),
    /// or reinjected (`killSwitchEnabled=false`) outcomes and keeping still-pending entries in the queue.
    pub fn poll_ready<F>(
        &self,
        nat: &TransparentNatTable,
        timeout: Duration,
        kill_switch_enabled: bool,
        fallback_fn: F,
    ) -> Vec<PendingUdpOutcome<T, M>>
    where
        F: Fn(u16) -> Option<u32>,
    {
        // Snapshot under the lock, resolve outside it (see `PendingSynQueue::poll_ready`).
        let snapshot: VecDeque<PendingUdpEntry<T, M>> = std::mem::take(&mut *self.inner.lock());
        let mut outcomes = Vec::new();
        let mut still_pending = VecDeque::new();
        let memo = memoize_fallback(fallback_fn);

        for entry in snapshot {
            if let Some((pid, source)) =
                nat.try_resolve_pid_nonblocking(entry.meta.socket_key(), &memo)
            {
                outcomes.push(PendingUdpOutcome::Resolved {
                    payload: entry.payload,
                    meta: entry.meta,
                    pid,
                    source,
                });
            } else {
                let elapsed = entry.enqueued_at.elapsed();
                if elapsed >= timeout {
                    let elapsed_ms = elapsed.as_millis() as u64;
                    if kill_switch_enabled {
                        let drop_count = nat.record_dropped_unattributed_udp();
                        outcomes.push(PendingUdpOutcome::TimedOutDropped {
                            meta: entry.meta,
                            elapsed_ms,
                            drop_count,
                        });
                    } else {
                        let reinject_count = nat.record_reinjected_unattributed_udp();
                        outcomes.push(PendingUdpOutcome::TimedOutReinject {
                            payload: entry.payload,
                            meta: entry.meta,
                            elapsed_ms,
                            reinject_count,
                        });
                    }
                } else {
                    still_pending.push_back(entry);
                }
            }
        }

        if !still_pending.is_empty() {
            let mut queue = self.inner.lock();
            while let Some(entry) = still_pending.pop_back() {
                queue.push_front(entry);
            }
        }

        outcomes
    }
}
