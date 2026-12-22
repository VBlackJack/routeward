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

use super::EngineListeners;
use crate::error::{RouteWardError, RouteWardResult, ERR_KEY_DAEMON_IPC_ERROR};
use crate::interceptor::nftables::NftablesInterceptor;
use crate::interceptor::{RouteWardController, COMPONENT_ENGINE, COMPONENT_TRANSPARENT};
use crate::proxy::ProxyConnector;
use crate::telemetry::LogLevel;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};

impl RouteWardController {
    /// Binds a TCP listener synchronously (so a failure is reported before anything is spawned).
    pub(in crate::interceptor) fn bind_tcp_listener_now(
        addr: &str,
    ) -> std::io::Result<TcpListener> {
        let std_listener = std::net::TcpListener::bind(addr)?;
        std_listener.set_nonblocking(true)?;
        TcpListener::from_std(std_listener)
    }

    /// Binds a UDP socket synchronously (so a failure is reported before anything is spawned).
    ///
    /// On Windows the socket is created through the raw Winsock API so `SO_EXCLUSIVEADDRUSE` is set
    /// before `bind`: no other local process can then bind the same UDP port and receive the
    /// redirected queries. Elsewhere the standard library binding is used (it never sets
    /// `SO_REUSEADDR` on UDP sockets).
    pub(in crate::interceptor) fn bind_udp_socket_now(addr: &str) -> std::io::Result<UdpSocket> {
        #[cfg(windows)]
        {
            if let Ok(SocketAddr::V4(v4)) = addr.parse::<SocketAddr>() {
                return Self::bind_udp_v4_exclusive(v4);
            }
        }
        let std_socket = std::net::UdpSocket::bind(addr)?;
        std_socket.set_nonblocking(true)?;
        UdpSocket::from_std(std_socket)
    }

    /// Binds an IPv4 UDP socket with `SO_EXCLUSIVEADDRUSE` set before `bind` (Windows only).
    #[cfg(windows)]
    pub(in crate::interceptor) fn bind_udp_v4_exclusive(
        addr: std::net::SocketAddrV4,
    ) -> std::io::Result<UdpSocket> {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            bind, AF_INET, IN_ADDR, IN_ADDR_0, SOCKADDR, SOCKADDR_IN, SOCKET_ERROR,
        };
        let std_sock = Self::new_uninherited_udp_socket(AF_INET)?;
        let raw_handle = std_sock.as_raw_socket() as _;
        Self::set_exclusive_addr_use(raw_handle)?;
        let sockaddr = SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: addr.port().to_be(),
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(addr.ip().octets()),
                },
            },
            sin_zero: [0; 8],
        };
        let rc = unsafe {
            bind(
                raw_handle,
                &sockaddr as *const SOCKADDR_IN as *const SOCKADDR,
                std::mem::size_of::<SOCKADDR_IN>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            return Err(std::io::Error::last_os_error());
        }
        std_sock.set_nonblocking(true)?;
        UdpSocket::from_std(std_sock)
    }

    /// Creates an unbound overlapped UDP socket that child processes do not inherit. A handle
    /// from `socket()` is inheritable: a child spawned while the engine runs would keep the port
    /// bound after the engine stopped.
    #[cfg(windows)]
    fn new_uninherited_udp_socket(family: u16) -> std::io::Result<std::net::UdpSocket> {
        use std::os::windows::io::FromRawSocket;
        use windows_sys::Win32::Networking::WinSock::{
            WSASocketW, INVALID_SOCKET, IPPROTO_UDP, SOCK_DGRAM, WSA_FLAG_NO_HANDLE_INHERIT,
            WSA_FLAG_OVERLAPPED,
        };
        // Trigger Rust std Winsock initialization before the raw call.
        let _ = tokio::net::TcpSocket::new_v4();
        // SAFETY: a null protocol information pointer and a zero group are documented values;
        // the other arguments are plain integers.
        let raw = unsafe {
            WSASocketW(
                i32::from(family),
                SOCK_DGRAM,
                IPPROTO_UDP,
                std::ptr::null(),
                0,
                WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
            )
        };
        if raw == INVALID_SOCKET {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw` was just returned by `WSASocketW` and is owned by nothing else.
        Ok(unsafe { std::net::UdpSocket::from_raw_socket(raw as _) })
    }

    /// Sets `SO_EXCLUSIVEADDRUSE` on a raw Winsock socket (must run before `bind`).
    #[cfg(windows)]
    fn set_exclusive_addr_use(
        raw_handle: windows_sys::Win32::Networking::WinSock::SOCKET,
    ) -> std::io::Result<()> {
        use windows_sys::Win32::Networking::WinSock::{
            setsockopt, SOCKET_ERROR, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
        };
        let on: i32 = 1;
        let rc = unsafe {
            setsockopt(
                raw_handle,
                SOL_SOCKET,
                SO_EXCLUSIVEADDRUSE,
                &on as *const i32 as *const u8,
                std::mem::size_of::<i32>() as i32,
            )
        };
        if rc == SOCKET_ERROR {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Logs a listener bind failure at error level and converts it into the startup error.
    fn listener_bind_failure(
        &self,
        label: &str,
        addr: &str,
        err: std::io::Error,
    ) -> RouteWardError {
        let detail = format!("Failed to bind the {label} listener on {addr}: {err}");
        self.telemetry
            .push_log(LogLevel::Error, COMPONENT_ENGINE, detail.clone());
        RouteWardError::DaemonError {
            key: ERR_KEY_DAEMON_IPC_ERROR,
            detail,
        }
    }

    /// Binds every mandatory IPv4 listener of the engine. Nothing is spawned before all of them
    /// are bound, so a failure leaves no half-started engine behind.
    pub(super) fn bind_engine_listeners(&self) -> RouteWardResult<EngineListeners> {
        let net = &self.constants.network;
        let relay_addr = format!("{}:{}", net.local_bind_host, net.default_relay_tcp_port);
        let transparent_addr = format!(
            "{}:{}",
            net.transparent_bind_host, net.default_transparent_tcp_port
        );
        let dns_addr = format!(
            "{}:{}",
            net.transparent_bind_host, net.default_dns_listen_port
        );
        let local_name_addr = format!(
            "{}:{}",
            net.transparent_bind_host, net.default_local_name_inspect_port
        );

        let relay = Self::bind_tcp_listener_now(&relay_addr)
            .map_err(|e| self.listener_bind_failure("SOCKS5 relay", &relay_addr, e))?;
        let transparent = Self::bind_tcp_listener_now(&transparent_addr)
            .map_err(|e| self.listener_bind_failure("transparent TCP", &transparent_addr, e))?;
        let dns_udp = Self::bind_udp_socket_now(&dns_addr)
            .map_err(|e| self.listener_bind_failure("UDP DNS", &dns_addr, e))?;
        let dns_tcp = Self::bind_tcp_listener_now(&dns_addr)
            .map_err(|e| self.listener_bind_failure("TCP DNS", &dns_addr, e))?;
        let local_name = Self::bind_udp_socket_now(&local_name_addr)
            .map_err(|e| self.listener_bind_failure("TPROXY UDP", &local_name_addr, e))?;

        ProxyConnector::apply_platform_mark_udp(&dns_udp, net.linux_fwmark);
        NftablesInterceptor::enable_udp_pktinfo(&dns_udp);
        ProxyConnector::apply_platform_mark_udp(&local_name, net.linux_fwmark);
        if let Err(err) = NftablesInterceptor::enable_udp_tproxy_options(&local_name) {
            self.telemetry.push_log(
                LogLevel::Warn,
                COMPONENT_ENGINE,
                format!(
                    "Could not enable IP_TRANSPARENT/IP_RECVORIGDSTADDR on {local_name_addr}: {err}"
                ),
            );
        }
        NftablesInterceptor::enable_udp_pktinfo(&local_name);

        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_ENGINE,
            format!(
                "{}: {relay_addr}",
                self.i18n.t_english("cli.engine.startup.listening_socks")
            ),
        );
        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_TRANSPARENT,
            format!(
                "{}: {transparent_addr}",
                self.i18n
                    .t_english("cli.engine.startup.listening_transparent")
            ),
        );
        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_ENGINE,
            format!("Listening for local/redirected UDP DNS queries on {dns_addr}"),
        );
        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_ENGINE,
            format!("Listening for local/redirected TCP DNS queries on {dns_addr}"),
        );
        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_ENGINE,
            format!("Listening for TPROXY UDP and LLMNR/mDNS inspection on {local_name_addr}"),
        );

        Ok(EngineListeners {
            relay,
            transparent,
            dns_udp: Arc::new(dns_udp),
            dns_tcp,
            local_name: Arc::new(local_name),
        })
    }

    pub(in crate::interceptor) fn ipv6_counterpart(bind_host: &str) -> Option<Ipv6Addr> {
        match bind_host.trim() {
            "0.0.0.0" => Some(Ipv6Addr::UNSPECIFIED),
            "127.0.0.1" => Some(Ipv6Addr::LOCALHOST),
            _ => None,
        }
    }

    pub(in crate::interceptor) fn bind_tcp_v6_only(
        ip: Ipv6Addr,
        port: u16,
    ) -> std::io::Result<TcpListener> {
        let sock = tokio::net::TcpSocket::new_v6()?;
        // Windows: SO_REUSEADDR would let another local process share the port; the default
        // exclusive-per-user semantics apply instead. Elsewhere it only eases quick restarts.
        #[cfg(not(windows))]
        sock.set_reuseaddr(true)?;
        Self::set_ipv6_only_tcp(&sock)?;
        sock.bind(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)))?;
        sock.listen(1024)
    }

    pub(in crate::interceptor) fn bind_udp_v6_only(
        ip: Ipv6Addr,
        port: u16,
    ) -> std::io::Result<UdpSocket> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::FromRawFd;
            let fd =
                unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
            let on: libc::c_int = 1;
            // No SO_REUSEADDR on UDP: it would let an unprivileged local user bind the same
            // port and receive redirected DNS datagrams.
            unsafe {
                if libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    &on as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                ) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                let addr = libc::sockaddr_in6 {
                    sin6_family: libc::AF_INET6 as libc::sa_family_t,
                    sin6_port: port.to_be(),
                    sin6_flowinfo: 0,
                    sin6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                    sin6_scope_id: 0,
                };
                if libc::bind(
                    fd,
                    &addr as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                ) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            std_sock.set_nonblocking(true)?;
            UdpSocket::from_std(std_sock)
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            use windows_sys::Win32::Networking::WinSock::{
                bind, setsockopt, AF_INET6, IN6_ADDR, IN6_ADDR_0, IPPROTO_IPV6, IPV6_V6ONLY,
                SOCKADDR, SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKET_ERROR,
            };
            let std_sock = Self::new_uninherited_udp_socket(AF_INET6)?;
            let on: i32 = 1;
            let raw_handle = std_sock.as_raw_socket() as _;
            Self::set_exclusive_addr_use(raw_handle)?;
            unsafe {
                let rc = setsockopt(
                    raw_handle,
                    IPPROTO_IPV6,
                    IPV6_V6ONLY,
                    &on as *const i32 as *const u8,
                    std::mem::size_of::<i32>() as i32,
                );
                if rc == SOCKET_ERROR {
                    return Err(std::io::Error::last_os_error());
                }
                let addr = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: port.to_be(),
                    sin6_flowinfo: 0,
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 { Byte: ip.octets() },
                    },
                    Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
                };
                let brc = bind(
                    raw_handle,
                    &addr as *const SOCKADDR_IN6 as *const SOCKADDR,
                    std::mem::size_of::<SOCKADDR_IN6>() as i32,
                );
                if brc == SOCKET_ERROR {
                    return Err(std::io::Error::last_os_error());
                }
            }
            std_sock.set_nonblocking(true)?;
            UdpSocket::from_std(std_sock)
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let std_sock =
                std::net::UdpSocket::bind(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, 0)))?;
            std_sock.set_nonblocking(true)?;
            UdpSocket::from_std(std_sock)
        }
    }

    pub(in crate::interceptor) fn set_ipv6_only_tcp(
        sock: &tokio::net::TcpSocket,
    ) -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            let on: libc::c_int = 1;
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    &on as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            use windows_sys::Win32::Networking::WinSock::{
                setsockopt, IPPROTO_IPV6, IPV6_V6ONLY, SOCKET_ERROR,
            };
            let on: i32 = 1;
            let rc = unsafe {
                setsockopt(
                    sock.as_raw_socket() as usize,
                    IPPROTO_IPV6,
                    IPV6_V6ONLY,
                    &on as *const i32 as *const u8,
                    std::mem::size_of::<i32>() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            let _ = sock;
            Ok(())
        }
    }
}

#[cfg(all(test, windows))]
mod tests {
    use crate::interceptor::RouteWardController;
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
    use std::os::windows::io::AsRawSocket;
    use std::time::Duration;
    use tokio::net::UdpSocket;
    use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};

    /// Generous, for a loaded machine.
    const RECEIVE_PATIENCE: Duration = Duration::from_secs(30);

    async fn assert_uninherited_and_receiving(listener: UdpSocket) {
        let mut flags = 0u32;
        // SAFETY: the handle belongs to `listener`, which outlives the call, and `flags` is a
        // writable integer.
        let read = unsafe { GetHandleInformation(listener.as_raw_socket() as _, &mut flags) };
        assert_ne!(read, 0, "{}", std::io::Error::last_os_error());
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0, "the socket is inheritable");

        let target = listener.local_addr().expect("listener address");
        let sender = UdpSocket::bind((target.ip(), 0)).await.expect("sender");
        sender.send_to(b"ping", target).await.expect("send");
        let mut buf = [0u8; 16];
        let (len, _) = tokio::time::timeout(RECEIVE_PATIENCE, listener.recv_from(&mut buf))
            .await
            .expect("datagram in time")
            .expect("receive");
        assert_eq!(&buf[..len], b"ping");
    }

    #[tokio::test]
    async fn udp_listeners_are_not_inheritable_and_still_receive() {
        let v4 =
            RouteWardController::bind_udp_v4_exclusive(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
                .expect("IPv4 listener");
        assert_uninherited_and_receiving(v4).await;

        if std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_ok() {
            let v6 = RouteWardController::bind_udp_v6_only(Ipv6Addr::LOCALHOST, 0)
                .expect("IPv6 listener");
            assert_uninherited_and_receiving(v6).await;
        }
    }
}
