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

use super::evidence::NegotiationTrace;
use super::{ensure_safe_target_host, AsyncTunnelStream, ProxyConnector};
use crate::config::{ProtocolConstants, ProxyNode};
use crate::error::{
    RouteWardError, RouteWardResult, ERR_KEY_AUTH_REJECTED, ERR_KEY_HANDSHAKE_FAILED,
    ERR_KEY_UDP_NOT_SUPPORTED,
};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// SOCKS4 reply codes refusing the user: no identd to ask, or identd naming someone else.
const SOCKS4_IDENTITY_REJECTED_CODES: [u8; 2] = [92, 93];
const SOCKS4A_SENTINEL_IPV4: [u8; 4] = [0, 0, 0, 1];
const MAX_SOCKS4A_DOMAIN_LEN: usize = 255;
/// Maximum length of a SOCKS5 domain name (one length byte on the wire).
const MAX_SOCKS5_DOMAIN_BYTES: usize = u8::MAX as usize;

impl ProxyConnector {
    pub async fn negotiate_socks4<S: AsyncTunnelStream>(
        stream: &mut S,
        node: &ProxyNode,
        target_host: &str,
        target_port: u16,
        proto: &ProtocolConstants,
    ) -> RouteWardResult<()> {
        let mut trace = NegotiationTrace::default();
        Self::negotiate_socks4_traced(stream, node, target_host, target_port, proto, &mut trace)
            .await
    }

    pub(super) async fn negotiate_socks4_traced<S: AsyncTunnelStream>(
        stream: &mut S,
        node: &ProxyNode,
        target_host: &str,
        target_port: u16,
        proto: &ProtocolConstants,
        trace: &mut NegotiationTrace,
    ) -> RouteWardResult<()> {
        let clean_host = target_host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']');
        if clean_host.is_empty() || clean_host.as_bytes().contains(&0) {
            return Err(RouteWardError::ProtocolHandshake {
                key: ERR_KEY_HANDSHAKE_FAILED,
                detail: "Invalid SOCKS4 target host".to_string(),
            });
        }
        if IpAddr::from_str(clean_host).is_err() {
            ensure_safe_target_host(clean_host)?;
        }

        let userid = node
            .auth
            .as_ref()
            .map(|a| a.username.as_str())
            .unwrap_or("");
        if userid.as_bytes().contains(&0) {
            return Err(RouteWardError::ProtocolHandshake {
                key: ERR_KEY_HANDSHAKE_FAILED,
                detail: "SOCKS4 user ID must not contain NUL bytes".to_string(),
            });
        }

        if let Some(creds) = &node.auth {
            if !creds.password_str().is_empty() {
                tracing::warn!(
                    target: "routeward::proxy::socks4",
                    "SOCKS4/4a ignores proxy password field; only USERID is sent on the wire"
                );
            }
        }

        let parsed_ip = IpAddr::from_str(clean_host).ok();
        if matches!(parsed_ip, Some(IpAddr::V6(_))) {
            return Err(RouteWardError::ProtocolHandshake {
                key: ERR_KEY_HANDSHAKE_FAILED,
                detail: format!("SOCKS4 does not support IPv6 targets ({clean_host})"),
            });
        }

        let mut req = Vec::with_capacity(16 + userid.len() + clean_host.len());
        req.push(proto.socks4_version);
        req.push(proto.socks4_cmd_connect);
        req.extend_from_slice(&target_port.to_be_bytes());

        match parsed_ip {
            Some(IpAddr::V4(v4)) => {
                req.extend_from_slice(&v4.octets());
                req.extend_from_slice(userid.as_bytes());
                req.push(0);
            }
            None => {
                if clean_host.len() > MAX_SOCKS4A_DOMAIN_LEN {
                    return Err(RouteWardError::ProtocolHandshake {
                        key: ERR_KEY_HANDSHAKE_FAILED,
                        detail: "SOCKS4a domain exceeds 255 bytes".to_string(),
                    });
                }
                req.extend_from_slice(&SOCKS4A_SENTINEL_IPV4);
                req.extend_from_slice(userid.as_bytes());
                req.push(0);
                req.extend_from_slice(clean_host.as_bytes());
                req.push(0);
            }
            Some(IpAddr::V6(_)) => unreachable!(),
        }

        trace.request_sent = true;
        stream.write_all(&req).await?;
        let mut resp = [0u8; 8];
        stream.read_exact(&mut resp).await?;
        if resp[0] != proto.socks4_reply_version {
            return Err(RouteWardError::ProtocolHandshake {
                key: ERR_KEY_HANDSHAKE_FAILED,
                detail: format!("Unexpected SOCKS4 reply version 0x{:02X}", resp[0]),
            });
        }
        if resp[1] != proto.socks4_reply_granted {
            trace.refusal_received = true;
            trace.identity_rejected = SOCKS4_IDENTITY_REJECTED_CODES.contains(&resp[1]);
            return Err(RouteWardError::ProtocolHandshake {
                key: ERR_KEY_HANDSHAKE_FAILED,
                detail: format!("SOCKS4 request rejected with code {}", resp[1]),
            });
        }
        Ok(())
    }

    pub async fn negotiate_socks5<S: AsyncTunnelStream>(
        stream: &mut S,
        node: &ProxyNode,
        target_host: &str,
        target_port: u16,
        command: u8,
        proto: &ProtocolConstants,
    ) -> RouteWardResult<Option<SocketAddr>> {
        let mut trace = NegotiationTrace::default();
        Self::negotiate_socks5_traced(
            stream,
            node,
            target_host,
            target_port,
            command,
            proto,
            &mut trace,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn negotiate_socks5_traced<S: AsyncTunnelStream>(
        stream: &mut S,
        node: &ProxyNode,
        target_host: &str,
        target_port: u16,
        command: u8,
        proto: &ProtocolConstants,
        trace: &mut NegotiationTrace,
    ) -> RouteWardResult<Option<SocketAddr>> {
        if IpAddr::from_str(target_host).is_err() {
            ensure_safe_target_host(target_host)?;
        }
        let has_auth = node
            .auth
            .as_ref()
            .map(|a| !a.username.is_empty() || !a.password_str().is_empty())
            .unwrap_or(false);

        let greeting = if has_auth {
            vec![
                proto.socks5_version,
                2,
                proto.socks5_auth_none,
                proto.socks5_auth_password,
            ]
        } else {
            vec![proto.socks5_version, 1, proto.socks5_auth_none]
        };

        trace.request_sent = true;
        stream.write_all(&greeting).await?;

        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;

        if choice[0] != proto.socks5_version {
            return Err(RouteWardError::ProtocolHandshake {
                key: ERR_KEY_HANDSHAKE_FAILED,
                detail: format!("Invalid SOCKS5 version: {}", choice[0]),
            });
        }

        if choice[1] == proto.socks5_auth_password {
            let creds = node
                .auth
                .as_ref()
                .ok_or(RouteWardError::AuthenticationRejected {
                    key: ERR_KEY_AUTH_REJECTED,
                })?;
            let user_bytes = creds.username.as_bytes();
            let pass_bytes = creds.password_str().as_bytes();
            if user_bytes.is_empty()
                || user_bytes.len() > u8::MAX as usize
                || pass_bytes.len() > u8::MAX as usize
            {
                return Err(RouteWardError::ProtocolHandshake {
                    key: ERR_KEY_HANDSHAKE_FAILED,
                    detail: "SOCKS5 RFC 1929 credentials must fit within 1..=255 bytes".to_string(),
                });
            }

            let mut auth_pkt = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
            auth_pkt.push(proto.socks5_password_auth_version);
            auth_pkt.push(user_bytes.len() as u8);
            auth_pkt.extend_from_slice(user_bytes);
            auth_pkt.push(pass_bytes.len() as u8);
            auth_pkt.extend_from_slice(pass_bytes);

            stream.write_all(&auth_pkt).await?;

            let mut auth_resp = [0u8; 2];
            stream.read_exact(&mut auth_resp).await?;
            if auth_resp[1] != proto.socks5_reply_succeeded {
                return Err(RouteWardError::AuthenticationRejected {
                    key: ERR_KEY_AUTH_REJECTED,
                });
            }
        } else if choice[1] != proto.socks5_auth_none {
            return Err(RouteWardError::AuthenticationRejected {
                key: ERR_KEY_AUTH_REJECTED,
            });
        }

        let mut req = vec![proto.socks5_version, command, 0x00];
        Self::encode_socks5_address(&mut req, target_host, target_port, proto)?;
        trace.answered = true;
        stream.write_all(&req).await?;

        let mut reply_head = [0u8; 4];
        stream.read_exact(&mut reply_head).await?;
        if reply_head[1] != proto.socks5_reply_succeeded {
            trace.refusal_received = reply_head[0] == proto.socks5_version;
            if command == proto.socks5_cmd_udp_associate
                && reply_head[1] == proto.socks5_reply_command_not_supported
            {
                return Err(RouteWardError::UdpAssociateUnsupported {
                    key: ERR_KEY_UDP_NOT_SUPPORTED,
                    proxy_id: node.id.clone(),
                });
            }
            return Err(RouteWardError::ProtocolHandshake {
                key: ERR_KEY_HANDSHAKE_FAILED,
                detail: format!("SOCKS5 reply code: {}", reply_head[1]),
            });
        }

        let bound_addr = match reply_head[3] {
            atyp if atyp == proto.socks5_atyp_ipv4 => {
                let mut ip_bytes = [0u8; 4];
                stream.read_exact(&mut ip_bytes).await?;
                let mut port_bytes = [0u8; 2];
                stream.read_exact(&mut port_bytes).await?;
                Some(SocketAddr::new(
                    IpAddr::from(ip_bytes),
                    u16::from_be_bytes(port_bytes),
                ))
            }
            atyp if atyp == proto.socks5_atyp_ipv6 => {
                let mut ip_bytes = [0u8; 16];
                stream.read_exact(&mut ip_bytes).await?;
                let mut port_bytes = [0u8; 2];
                stream.read_exact(&mut port_bytes).await?;
                Some(SocketAddr::new(
                    IpAddr::from(ip_bytes),
                    u16::from_be_bytes(port_bytes),
                ))
            }
            atyp if atyp == proto.socks5_atyp_domain => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await?;
                let mut domain_buf = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut domain_buf).await?;
                None
            }
            unknown => {
                return Err(RouteWardError::ProtocolHandshake {
                    key: ERR_KEY_HANDSHAKE_FAILED,
                    detail: format!("SOCKS5 reply has unknown address type: {unknown:#04x}"),
                });
            }
        };

        Ok(bound_addr)
    }

    pub fn encode_socks5_address(
        buf: &mut Vec<u8>,
        target_host: &str,
        target_port: u16,
        proto: &ProtocolConstants,
    ) -> RouteWardResult<()> {
        if let Ok(ip) = IpAddr::from_str(target_host) {
            match ip {
                IpAddr::V4(v4) => {
                    buf.push(proto.socks5_atyp_ipv4);
                    buf.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    buf.push(proto.socks5_atyp_ipv6);
                    buf.extend_from_slice(&v6.octets());
                }
            }
        } else {
            let domain_bytes = target_host.as_bytes();
            if domain_bytes.len() > MAX_SOCKS5_DOMAIN_BYTES {
                return Err(RouteWardError::ProtocolHandshake {
                    key: ERR_KEY_HANDSHAKE_FAILED,
                    detail: "SOCKS5 domain name exceeds 255 bytes".to_string(),
                });
            }
            buf.push(proto.socks5_atyp_domain);
            buf.push(domain_bytes.len() as u8);
            buf.extend_from_slice(domain_bytes);
        }
        buf.extend_from_slice(&target_port.to_be_bytes());
        Ok(())
    }
}

#[cfg(test)]
#[path = "socks_tests.rs"]
mod tests;
