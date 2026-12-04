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
use crate::config::{ProxyNode, SystemConstants};
use crate::error::{RouteWardError, RouteWardResult, ERR_KEY_CONNECTION_TIMEOUT};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

impl ProxyConnector {
    /// Applies `SO_MARK` (`fwmark`) to an existing `UdpSocket` on Linux (no-op on other platforms)
    /// so RouteWard's own UDP sockets bypass transparent `nftables` interception.
    pub fn apply_platform_mark_udp(socket: &tokio::net::UdpSocket, fwmark: u32) {
        #[cfg(target_os = "linux")]
        if fwmark != 0 {
            use std::os::fd::AsRawFd;
            let mark: libc::c_uint = fwmark;
            unsafe {
                let _ = libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &mark as *const libc::c_uint as *const libc::c_void,
                    std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                );
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = socket;
            let _ = fwmark;
        }
    }

    /// Opens an outbound TCP stream, setting `SO_MARK` (`fwmark`) prior to `connect()` on Linux
    /// so RouteWard's own outbound traffic bypasses the `nftables` `output` NAT hook.
    pub async fn connect_tcp_marked(addr: &str, fwmark: u32) -> std::io::Result<TcpStream> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            use tokio::net::{lookup_host, TcpSocket};

            let mut last_err = None;
            for sock_addr in lookup_host(addr).await? {
                let socket = match &sock_addr {
                    SocketAddr::V4(_) => TcpSocket::new_v4()?,
                    SocketAddr::V6(_) => TcpSocket::new_v6()?,
                };
                if fwmark != 0 {
                    let mark: libc::c_uint = fwmark;
                    unsafe {
                        let _ = libc::setsockopt(
                            socket.as_raw_fd(),
                            libc::SOL_SOCKET,
                            libc::SO_MARK,
                            &mark as *const libc::c_uint as *const libc::c_void,
                            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
                        );
                    }
                }
                match socket.connect(sock_addr).await {
                    Ok(stream) => return Ok(stream),
                    Err(err) => last_err = Some(err),
                }
            }
            Err(last_err.unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "could not resolve any socket address",
                )
            }))
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = fwmark;
            TcpStream::connect(addr).await
        }
    }

    pub(super) async fn open_single_transport(
        node: &ProxyNode,
        proxy_addr: &str,
        spn_host_override: Option<&str>,
        constants: &SystemConstants,
    ) -> RouteWardResult<Box<dyn AsyncTunnelStream>> {
        let (stream, _local, _peer) =
            Self::open_transport_with_addrs(node, proxy_addr, spn_host_override, constants).await?;
        Ok(stream)
    }

    /// Opens the TCP (and TLS, when the node requires it) transport to `node` and also returns the
    /// local and peer socket addresses of the underlying TCP connection.
    pub(crate) async fn open_transport_with_addrs(
        node: &ProxyNode,
        proxy_addr: &str,
        spn_host_override: Option<&str>,
        constants: &SystemConstants,
    ) -> RouteWardResult<(
        Box<dyn AsyncTunnelStream>,
        Option<SocketAddr>,
        Option<SocketAddr>,
    )> {
        let connect_timeout = Duration::from_millis(constants.network.tcp_connect_timeout_ms);
        let handshake_timeout = Duration::from_millis(constants.network.proxy_handshake_timeout_ms);
        let tcp_stream = timeout(
            connect_timeout,
            Self::connect_tcp_marked(proxy_addr, constants.network.linux_fwmark),
        )
        .await
        .map_err(|_| RouteWardError::ConnectionTimeout {
            key: ERR_KEY_CONNECTION_TIMEOUT,
        })?
        .map_err(RouteWardError::Io)?;
        let local_addr = tcp_stream.local_addr().ok();
        let peer_addr = tcp_stream.peer_addr().ok();
        let mut stream: Box<dyn AsyncTunnelStream> = Box::new(tcp_stream);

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

        Ok((stream, local_addr, peer_addr))
    }
}
