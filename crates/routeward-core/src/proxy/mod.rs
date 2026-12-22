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

pub mod evidence;
pub mod http_host;
pub mod ntlm;
pub mod sni;
pub mod tls;
pub mod udp;
pub mod uri;

mod connect;
mod http_connect;
mod socks;
mod transport;

use crate::config::{ProxyNode, ProxyProtocol};
use crate::error::{RouteWardError, RouteWardResult, ERR_KEY_HANDSHAKE_FAILED};
use tokio::io::{AsyncRead, AsyncWrite};

/// Maximum length of a textual host name (RFC 1035, without the root label).
const MAX_HOSTNAME_BYTES: usize = 253;
/// Maximum length of one host name label (RFC 1035).
const MAX_HOSTNAME_LABEL_BYTES: usize = 63;

pub trait AsyncTunnelStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> AsyncTunnelStream for T {}

pub struct ProxyConnector;

/// Returns true when `name` is safe to embed in a text protocol request line (HTTP CONNECT) or a
/// SOCKS5 domain field: non-empty, at most 253 bytes, labels at most 63 bytes, and no ASCII
/// control characters, whitespace or non-printable characters. Underscores and other printable
/// characters stay accepted (no strict LDH enforcement).
pub fn is_safe_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_HOSTNAME_BYTES {
        return false;
    }
    if name.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    name.split('.')
        .all(|label| label.len() <= MAX_HOSTNAME_LABEL_BYTES)
}

fn ensure_safe_target_host(host: &str) -> RouteWardResult<()> {
    if is_safe_hostname(host) {
        Ok(())
    } else {
        Err(RouteWardError::ProtocolHandshake {
            key: ERR_KEY_HANDSHAKE_FAILED,
            detail: "Refusing target host with control characters, whitespace or invalid length"
                .to_string(),
        })
    }
}

impl ProxyConnector {
    pub fn requires_tls(node: &ProxyNode) -> bool {
        node.tls || matches!(node.protocol, ProxyProtocol::Https)
    }

    pub fn format_host_port(host: &str, port: u16) -> String {
        if host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        }
    }
}

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostname_validation_rejects_injection_and_oversize_but_keeps_underscores() {
        assert!(is_safe_hostname("_dmarc.example.com"));
        assert!(is_safe_hostname("2001:db8::1"));
        assert!(!is_safe_hostname(""));
        assert!(!is_safe_hostname("a.com\r\nHost: evil"));
        assert!(!is_safe_hostname("a b.com"));
        assert!(!is_safe_hostname("a\u{7f}.com"));
        assert!(!is_safe_hostname("a\u{0}.com"));
        let label_63 = "a".repeat(63);
        let label_64 = "a".repeat(64);
        assert!(is_safe_hostname(&format!("{label_63}.com")));
        assert!(!is_safe_hostname(&format!("{label_64}.com")));
        let name_253 = format!("{label_63}.{label_63}.{label_63}.{}", "a".repeat(61));
        assert_eq!(name_253.len(), 253);
        assert!(is_safe_hostname(&name_253));
        assert!(!is_safe_hostname(&format!("{name_253}a")));
    }
}
