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

use crate::config::TransportProtocol;
use crate::error::{RouteWardError, RouteWardResult, ERR_KEY_RULE_BLOCKED};
use crate::interceptor::{RouteWardController, COMPONENT_DNS, COMPONENT_ENGINE};
use crate::proxy::sni::TlsSniExtractor;
use crate::telemetry::{BlockReason, BlockedRecord, LogLevel, TrackedConnection};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Process name shown on records produced by the Fake-IP egress guard.
const FAKE_IP_GUARD_PROCESS_NAME: &str = "fake-ip-guard";
/// Rule name shown on records produced by the Fake-IP egress guard.
const FAKE_IP_GUARD_RULE_NAME: &str = "SecurityPolicy:FakeIpEgressGuard";

impl RouteWardController {
    pub(in crate::interceptor) fn is_in_fake_subnet_any(&self, ip: &IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.dns.is_in_fake_subnet(v4),
            IpAddr::V6(_) => false,
        }
    }

    pub(in crate::interceptor) fn resolve_fake_ip_any(&self, ip: &IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => self.dns.resolve_fake_ip(v4),
            IpAddr::V6(_) => None,
        }
    }

    /// Flushes the OS client DNS resolver cache (`dnsapi.dll!DnsFlushResolverCache` / `ipconfig /flushdns`
    /// on Windows; `resolvectl flush-caches` on Linux if `systemd-resolved` is active).
    /// Returns whether the flush succeeded.
    pub fn flush_os_dns_cache(&self, stage: &str) -> bool {
        match crate::dns::flush_os_dns_cache() {
            Ok(method) => {
                self.telemetry.push_log(
                    LogLevel::Info,
                    COMPONENT_DNS,
                    format!(
                        "{} ({stage} via {method})",
                        self.i18n.t_english("cli.engine.startup.dns_cache_flushed")
                    ),
                );
                true
            }
            Err(detail) => {
                self.telemetry.push_log(
                    LogLevel::Debug,
                    COMPONENT_DNS,
                    format!("Skipped OS DNS cache flush on {stage}: {detail}"),
                );
                false
            }
        }
    }

    /// Records the most recently observed non-loopback (or non-53/10853 safe loopback) original DNS resolver targeted by the OS.
    pub fn record_orig_dns_resolver(&self, addr: SocketAddr) {
        if let IpAddr::V4(v4) = addr.ip() {
            if self.dns.is_in_fake_subnet(&v4) {
                return;
            }
        }
        let dns_port = self.constants.dns.dns_standard_port;
        let local_dns_listen_port = self.constants.network.default_dns_listen_port;
        let is_safe_loopback = addr.ip().is_loopback()
            && addr.port() != dns_port
            && addr.port() != local_dns_listen_port;
        if (!addr.ip().is_loopback() || is_safe_loopback) && !addr.ip().is_unspecified() {
            *self.last_seen_orig_resolver.write() = Some(addr);
        }
    }

    /// Final egress guard ensuring no outbound TCP or UDP connection or datagram is ever emitted
    /// toward an untranslated IPv4 address belonging to the configured Fake-IP pool (`198.18.0.0/15`).
    /// Logs a rate-limited `WARN` and records a `Blocked` `TrackedConnection` when triggered.
    pub fn ensure_not_fake_ip_egress(
        &self,
        target_ip: IpAddr,
        target_port: u16,
        protocol: TransportProtocol,
        context: &str,
    ) -> RouteWardResult<()> {
        if let IpAddr::V4(v4) = target_ip {
            if self.dns.is_in_fake_subnet(&v4) {
                let mapped_domain = self.dns.resolve_fake_ip(&v4);
                self.push_rate_limited_warn(
                    "fake_ip_egress_guard",
                    COMPONENT_ENGINE,
                    format!(
                        "Final Fake-IP egress guard blocked untranslated {:?} destination {}:{} (domain={:?}, context={})",
                        protocol, v4, target_port, mapped_domain, context
                    ),
                );
                self.telemetry.record_connection(
                    TrackedConnection::blocked(
                        BlockedRecord::new(
                            BlockReason::FakeIpEgressGuard,
                            protocol,
                            FAKE_IP_GUARD_RULE_NAME,
                        )
                        .process(FAKE_IP_GUARD_PROCESS_NAME, context, 0)
                        .target(v4.to_string(), target_port)
                        .with_ip(Some(v4.to_string()))
                        .with_domain(mapped_domain),
                    ),
                    false,
                );
                return Err(RouteWardError::BlockedByPolicy {
                    key: ERR_KEY_RULE_BLOCKED,
                    rule_name: FAKE_IP_GUARD_RULE_NAME.to_string(),
                });
            }
        }
        Ok(())
    }

    /// Inspects a raw IPv4 packet before outbound driver reinjection (`WinDivert`) and blocks it
    /// with a `WARN` log and `Blocked` connection record if `is_outbound` is `true` and its destination
    /// IPv4 address belongs to the Fake-IP pool (`198.18.0.0/15`).
    pub fn check_and_block_outbound_fake_ip_packet(
        &self,
        packet: &[u8],
        is_outbound: bool,
        component: &str,
    ) -> bool {
        if !is_outbound || packet.len() < 20 || (packet[0] >> 4) != 4 {
            return false;
        }
        let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        if !self.dns.is_in_fake_subnet(&dst_ip) {
            return false;
        }
        let proto_byte = packet[9];
        let protocol = match proto_byte {
            6 => TransportProtocol::Tcp,
            17 => TransportProtocol::Udp,
            _ => TransportProtocol::Any,
        };
        let ihl = ((packet[0] & 0x0f) as usize) * 4;
        let dst_port = if packet.len() >= ihl + 4 {
            u16::from_be_bytes([packet[ihl + 2], packet[ihl + 3]])
        } else {
            0
        };
        let mapped_domain = self.dns.resolve_fake_ip(&dst_ip);
        self.push_rate_limited_warn(
            "fake_ip_packet_egress_guard",
            component,
            format!(
                "Final Fake-IP egress guard dropped outbound {:?} packet to untranslated Fake-IP {}:{} (domain={:?})",
                protocol, dst_ip, dst_port, mapped_domain
            ),
        );
        self.telemetry.record_connection(
            TrackedConnection::blocked(
                BlockedRecord::new(
                    BlockReason::FakeIpEgressGuard,
                    protocol,
                    FAKE_IP_GUARD_RULE_NAME,
                )
                .process(FAKE_IP_GUARD_PROCESS_NAME, component, 0)
                .target(dst_ip.to_string(), dst_port)
                .with_ip(Some(dst_ip.to_string()))
                .with_domain(mapped_domain)
                .with_tx_bytes(packet.len() as u64),
            ),
            false,
        );
        true
    }

    pub fn allocate_fake_ip(&self, domain: &str) -> Option<String> {
        let ip = self.dns.allocate_or_get(domain)?;
        self.telemetry
            .push_log(LogLevel::Debug, COMPONENT_DNS, format!("{domain} -> {ip}"));
        Some(ip.to_string())
    }

    pub fn extract_sni_from_payload(&self, packet: &[u8]) -> Option<String> {
        TlsSniExtractor::extract_sni(packet)
    }
}
