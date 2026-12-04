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

use super::{tls, AsyncTunnelStream, ProxyConnector};
use crate::config::{ChainStrategy, ProtocolConstants, ProxyNode, ProxyProtocol, SystemConstants};
use crate::error::{
    RouteWardError, RouteWardResult, ERR_KEY_CHAIN_EMPTY, ERR_KEY_CONNECTION_TIMEOUT,
};
use std::time::Duration;
use tokio::time::timeout;

impl ProxyConnector {
    pub async fn connect_single(
        node: &ProxyNode,
        target_host: &str,
        target_port: u16,
        constants: &SystemConstants,
    ) -> RouteWardResult<Box<dyn AsyncTunnelStream>> {
        Self::connect_single_with_spn(node, None, target_host, target_port, constants).await
    }

    pub async fn connect_single_with_spn(
        node: &ProxyNode,
        spn_host_override: Option<&str>,
        target_host: &str,
        target_port: u16,
        constants: &SystemConstants,
    ) -> RouteWardResult<Box<dyn AsyncTunnelStream>> {
        let connect_timeout = Duration::from_millis(constants.network.tcp_connect_timeout_ms);
        let handshake_timeout = Duration::from_millis(constants.network.proxy_handshake_timeout_ms);
        let fwmark = constants.network.linux_fwmark;
        let proxy_addr = Self::format_host_port(&node.host, node.port);
        let effective_spn = spn_host_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| node.sni.as_deref().map(str::trim).filter(|s| !s.is_empty()))
            .unwrap_or(node.host.as_str());

        if matches!(node.protocol, ProxyProtocol::Http | ProxyProtocol::Https) {
            return Self::connect_http_single_with_reconnect(
                node,
                &proxy_addr,
                effective_spn,
                target_host,
                target_port,
                constants,
            )
            .await;
        }

        let mut stream: Box<dyn AsyncTunnelStream> = Box::new(
            timeout(
                connect_timeout,
                Self::connect_tcp_marked(&proxy_addr, fwmark),
            )
            .await
            .map_err(|_| RouteWardError::ConnectionTimeout {
                key: ERR_KEY_CONNECTION_TIMEOUT,
            })?
            .map_err(RouteWardError::Io)?,
        );

        if Self::requires_tls(node) {
            let sni_host = tls::resolve_tls_server_name(node, spn_host_override);
            stream = timeout(
                handshake_timeout,
                tls::wrap_client_stream(stream, &sni_host, node.tls_skip_verify),
            )
            .await
            .map_err(|_| RouteWardError::ConnectionTimeout {
                key: ERR_KEY_CONNECTION_TIMEOUT,
            })??;
        }

        timeout(
            handshake_timeout,
            Self::negotiate_hop_with_spn(
                &mut stream,
                node,
                Some(effective_spn),
                target_host,
                target_port,
                &constants.protocols,
            ),
        )
        .await
        .map_err(|_| RouteWardError::ConnectionTimeout {
            key: ERR_KEY_CONNECTION_TIMEOUT,
        })??;

        Ok(stream)
    }

    pub async fn connect_chain(
        hops: &[ProxyNode],
        target_host: &str,
        target_port: u16,
        constants: &SystemConstants,
    ) -> RouteWardResult<Box<dyn AsyncTunnelStream>> {
        let with_spns: Vec<(ProxyNode, Option<String>)> =
            hops.iter().map(|h| (h.clone(), None)).collect();
        Self::connect_chain_with_spns(&with_spns, target_host, target_port, constants).await
    }

    pub async fn connect_chain_with_spns(
        hops: &[(ProxyNode, Option<String>)],
        target_host: &str,
        target_port: u16,
        constants: &SystemConstants,
    ) -> RouteWardResult<Box<dyn AsyncTunnelStream>> {
        if hops.is_empty() {
            return Err(RouteWardError::EmptyProxyChain {
                key: ERR_KEY_CHAIN_EMPTY,
            });
        }

        let connect_timeout = Duration::from_millis(constants.network.tcp_connect_timeout_ms);
        let handshake_timeout = Duration::from_millis(constants.network.proxy_handshake_timeout_ms);
        let fwmark = constants.network.linux_fwmark;

        let (first_hop, first_spn) = &hops[0];
        let entry_addr = Self::format_host_port(&first_hop.host, first_hop.port);
        let mut stream: Box<dyn AsyncTunnelStream> = Box::new(
            timeout(
                connect_timeout,
                Self::connect_tcp_marked(&entry_addr, fwmark),
            )
            .await
            .map_err(|_| RouteWardError::ConnectionTimeout {
                key: ERR_KEY_CONNECTION_TIMEOUT,
            })?
            .map_err(RouteWardError::Io)?,
        );

        if Self::requires_tls(first_hop) {
            let sni_host = tls::resolve_tls_server_name(first_hop, first_spn.as_deref());
            stream = timeout(
                handshake_timeout,
                tls::wrap_client_stream(stream, &sni_host, first_hop.tls_skip_verify),
            )
            .await
            .map_err(|_| RouteWardError::ConnectionTimeout {
                key: ERR_KEY_CONNECTION_TIMEOUT,
            })??;
        }

        for idx in 0..hops.len() {
            let (current_hop, current_spn) = &hops[idx];
            let (next_host, next_port, next_hop_opt) = if idx + 1 < hops.len() {
                let (next_node, next_spn) = &hops[idx + 1];
                let connect_target = next_spn.as_deref().unwrap_or(&next_node.host);
                (connect_target, next_node.port, Some((next_node, next_spn)))
            } else {
                (target_host, target_port, None)
            };

            timeout(
                handshake_timeout,
                Self::negotiate_hop_with_spn(
                    &mut stream,
                    current_hop,
                    current_spn.as_deref(),
                    next_host,
                    next_port,
                    &constants.protocols,
                ),
            )
            .await
            .map_err(|_| RouteWardError::ConnectionTimeout {
                key: ERR_KEY_CONNECTION_TIMEOUT,
            })??;

            if let Some((next_hop, next_spn)) = next_hop_opt {
                if Self::requires_tls(next_hop) {
                    let sni_host = tls::resolve_tls_server_name(next_hop, next_spn.as_deref());
                    stream = timeout(
                        handshake_timeout,
                        tls::wrap_client_stream(stream, &sni_host, next_hop.tls_skip_verify),
                    )
                    .await
                    .map_err(|_| RouteWardError::ConnectionTimeout {
                        key: ERR_KEY_CONNECTION_TIMEOUT,
                    })??;
                }
            }
        }

        Ok(stream)
    }

    pub async fn connect_group(
        strategy: ChainStrategy,
        hops: &[ProxyNode],
        round_robin_index: usize,
        target_host: &str,
        target_port: u16,
        constants: &SystemConstants,
    ) -> RouteWardResult<Box<dyn AsyncTunnelStream>> {
        let with_spns: Vec<(ProxyNode, Option<String>)> =
            hops.iter().map(|h| (h.clone(), None)).collect();
        Self::connect_group_with_spns(
            strategy,
            &with_spns,
            round_robin_index,
            target_host,
            target_port,
            constants,
        )
        .await
    }

    pub async fn connect_group_with_spns(
        strategy: ChainStrategy,
        hops: &[(ProxyNode, Option<String>)],
        round_robin_index: usize,
        target_host: &str,
        target_port: u16,
        constants: &SystemConstants,
    ) -> RouteWardResult<Box<dyn AsyncTunnelStream>> {
        let enabled_hops: Vec<(ProxyNode, Option<String>)> =
            hops.iter().filter(|(n, _)| n.enabled).cloned().collect();
        if enabled_hops.is_empty() {
            return Err(RouteWardError::EmptyProxyChain {
                key: ERR_KEY_CHAIN_EMPTY,
            });
        }

        match strategy {
            ChainStrategy::Sequence => {
                Self::connect_chain_with_spns(&enabled_hops, target_host, target_port, constants)
                    .await
            }
            ChainStrategy::Failover => {
                let mut last_err = None;
                for (node, spn) in &enabled_hops {
                    match Self::connect_single_with_spn(
                        node,
                        spn.as_deref(),
                        target_host,
                        target_port,
                        constants,
                    )
                    .await
                    {
                        Ok(stream) => return Ok(stream),
                        Err(err) => last_err = Some(err),
                    }
                }
                Err(last_err.unwrap_or(RouteWardError::ConnectionTimeout {
                    key: ERR_KEY_CONNECTION_TIMEOUT,
                }))
            }
            ChainStrategy::LowestLatency => {
                let mut sorted = enabled_hops;
                sorted.sort_by_key(|(n, _)| n.last_latency_ms.unwrap_or(u64::MAX));
                let mut last_err = None;
                for (node, spn) in &sorted {
                    match Self::connect_single_with_spn(
                        node,
                        spn.as_deref(),
                        target_host,
                        target_port,
                        constants,
                    )
                    .await
                    {
                        Ok(stream) => return Ok(stream),
                        Err(err) => last_err = Some(err),
                    }
                }
                Err(last_err.unwrap_or(RouteWardError::ConnectionTimeout {
                    key: ERR_KEY_CONNECTION_TIMEOUT,
                }))
            }
            ChainStrategy::LoadBalance => {
                let count = enabled_hops.len();
                let mut last_err = None;
                for offset in 0..count {
                    let idx = (round_robin_index + offset) % count;
                    let (ref node, ref spn) = enabled_hops[idx];
                    match Self::connect_single_with_spn(
                        node,
                        spn.as_deref(),
                        target_host,
                        target_port,
                        constants,
                    )
                    .await
                    {
                        Ok(stream) => return Ok(stream),
                        Err(err) => last_err = Some(err),
                    }
                }
                Err(last_err.unwrap_or(RouteWardError::ConnectionTimeout {
                    key: ERR_KEY_CONNECTION_TIMEOUT,
                }))
            }
        }
    }

    pub async fn negotiate_hop<S: AsyncTunnelStream>(
        stream: &mut S,
        node: &ProxyNode,
        target_host: &str,
        target_port: u16,
        proto: &ProtocolConstants,
    ) -> RouteWardResult<()> {
        Self::negotiate_hop_with_spn(stream, node, None, target_host, target_port, proto).await
    }

    pub async fn negotiate_hop_with_spn<S: AsyncTunnelStream>(
        stream: &mut S,
        node: &ProxyNode,
        spn_host: Option<&str>,
        target_host: &str,
        target_port: u16,
        proto: &ProtocolConstants,
    ) -> RouteWardResult<()> {
        match node.protocol {
            ProxyProtocol::Socks5 => Self::negotiate_socks5(
                stream,
                node,
                target_host,
                target_port,
                proto.socks5_cmd_connect,
                proto,
            )
            .await
            .map(|_| ()),
            ProxyProtocol::Socks4 => {
                Self::negotiate_socks4(stream, node, target_host, target_port, proto).await
            }
            ProxyProtocol::Http | ProxyProtocol::Https => {
                let effective_spn = spn_host
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or(node.sni.as_deref())
                    .unwrap_or(node.host.as_str());
                Self::negotiate_http_connect_with_spn(
                    stream,
                    node,
                    effective_spn,
                    target_host,
                    target_port,
                )
                .await
            }
        }
    }
}
