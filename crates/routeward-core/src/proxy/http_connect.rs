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

use super::evidence::{
    classify_negotiation, Destination, NegotiationTrace, ProxyObserver, ProxyOutcome, Request,
};
use super::ntlm::{
    extract_challenge_token, select_sspi_scheme, sspi_step_async, SspiClientSession, SspiScheme,
};
use super::{ensure_safe_target_host, AsyncTunnelStream, ProxyConnector};
use crate::config::{ProxyNode, SystemConstants};
use crate::error::{
    RouteWardError, RouteWardResult, ERR_KEY_AUTH_REJECTED, ERR_KEY_CONNECTION_TIMEOUT,
    ERR_KEY_HANDSHAKE_FAILED,
};
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine;
use std::collections::HashSet;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const HTTP_HEADER_TERMINATOR: &[u8] = b"\r\n\r\n";
const MAX_HTTP_RESPONSE_HEADER_BYTES: usize = 8192;
const MAX_HTTP_BODY_DRAIN_BYTES: usize = 65536;
const MAX_HTTP_AUTH_ATTEMPTS: usize = 4;
/// Prefix of a Basic `Proxy-Authorization` header line.
const BASIC_AUTH_HEADER_PREFIX: &str = "Proxy-Authorization: Basic ";
/// Authentication scheme name offered by Basic proxies in `Proxy-Authenticate`.
const BASIC_SCHEME_NAME: &str = "Basic";
/// Start of the status line of a well-formed HTTP answer.
const HTTP_VERSION_PREFIX: &str = "HTTP/";

enum HttpConnectOutcome {
    Connected,
    ContinueSameStream,
    ReconnectRequired,
}

struct ParsedHttpResponse {
    status_code: u16,
    status_line: String,
    proxy_auth_challenges: Vec<String>,
    content_length: Option<usize>,
    is_chunked: bool,
    connection_close: bool,
}

/// In-memory set of proxy endpoints that already accepted Basic credentials, so later connections
/// to a known Basic-only proxy skip the extra 407 round trip. Keyed by id, host and port so an
/// edited node never inherits the verdict of a previous configuration.
fn basic_accepted_nodes() -> &'static Mutex<HashSet<String>> {
    static CACHE: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Cache key of a node: id, endpoint and a hash of the username, so changing the credentials of a
/// node does not inherit the previous Basic verdict. Only a hash of the username is kept in
/// memory; the password never enters the key.
fn basic_cache_key(node: &ProxyNode) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    node.auth
        .as_ref()
        .map(|creds| creds.username.as_str())
        .unwrap_or("")
        .hash(&mut hasher);
    format!(
        "{}|{}:{}|{:016x}",
        node.id,
        node.host,
        node.port,
        hasher.finish()
    )
}

fn remember_basic_accepted(node: &ProxyNode) {
    if let Ok(mut set) = basic_accepted_nodes().lock() {
        set.insert(basic_cache_key(node));
    }
}

fn forget_basic_accepted(node: &ProxyNode) {
    if let Ok(mut set) = basic_accepted_nodes().lock() {
        set.remove(&basic_cache_key(node));
    }
}

fn is_basic_known_accepted(node: &ProxyNode) -> bool {
    basic_accepted_nodes()
        .lock()
        .map(|set| set.contains(&basic_cache_key(node)))
        .unwrap_or(false)
}

/// Header sent on the first CONNECT. Basic credentials are pre-emptive only when the hop to the
/// proxy is TLS (or the node is already known to accept Basic); otherwise nothing is sent until
/// the proxy challenges with a 407.
fn initial_basic_auth_header(node: &ProxyNode) -> Option<String> {
    if !ProxyConnector::requires_tls(node) && !is_basic_known_accepted(node) {
        return None;
    }
    basic_auth_header(node)
}

fn basic_auth_header(node: &ProxyNode) -> Option<String> {
    let creds = node.auth.as_ref()?;
    let pass = creds.password_str();
    if creds.username.is_empty() && pass.is_empty() {
        return None;
    }
    let token = BASE64_STANDARD.encode(format!("{}:{pass}", creds.username));
    Some(format!("{BASIC_AUTH_HEADER_PREFIX}{token}\r\n"))
}

fn challenges_offer_basic(challenges: &[String]) -> bool {
    challenges.iter().any(|value| {
        value.split(',').any(|raw| {
            raw.split_whitespace()
                .next()
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case(BASIC_SCHEME_NAME))
        })
    })
}

async fn read_http_response_headers<S: AsyncTunnelStream>(
    stream: &mut S,
) -> RouteWardResult<ParsedHttpResponse> {
    let mut response_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    let mut header_complete = false;
    while response_buf.len() < MAX_HTTP_RESPONSE_HEADER_BYTES {
        stream.read_exact(&mut byte).await?;
        response_buf.push(byte[0]);
        if response_buf.ends_with(HTTP_HEADER_TERMINATOR) {
            header_complete = true;
            break;
        }
    }
    if !header_complete {
        return Err(RouteWardError::ProtocolHandshake {
            key: ERR_KEY_HANDSHAKE_FAILED,
            detail: "HTTP CONNECT response header exceeded maximum allowed size".to_string(),
        });
    }

    let response_str = String::from_utf8_lossy(&response_buf);
    let mut lines = response_str.split("\r\n");
    let status_line = lines.next().unwrap_or("HTTP Error").trim().to_string();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);

    let mut proxy_auth_challenges = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut connection_close = false;

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            let trimmed_name = name.trim();
            let trimmed_val = val.trim();
            if trimmed_name.eq_ignore_ascii_case("Proxy-Authenticate") {
                proxy_auth_challenges.push(trimmed_val.to_string());
            } else if trimmed_name.eq_ignore_ascii_case("Content-Length") {
                if let Ok(len) = trimmed_val.parse::<usize>() {
                    content_length = Some(len);
                }
            } else if trimmed_name.eq_ignore_ascii_case("Transfer-Encoding")
                && trimmed_val.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if (trimmed_name.eq_ignore_ascii_case("Connection")
                || trimmed_name.eq_ignore_ascii_case("Proxy-Connection"))
                && trimmed_val.to_ascii_lowercase().contains("close")
            {
                connection_close = true;
            }
        }
    }

    Ok(ParsedHttpResponse {
        status_code,
        status_line,
        proxy_auth_challenges,
        content_length,
        is_chunked,
        connection_close,
    })
}

async fn read_crlf_line<S: AsyncTunnelStream>(stream: &mut S) -> RouteWardResult<String> {
    let mut line = Vec::with_capacity(64);
    let mut b = [0u8; 1];
    while line.len() < 1024 {
        stream.read_exact(&mut b).await?;
        line.push(b[0]);
        if line.ends_with(b"\r\n") {
            return Ok(String::from_utf8_lossy(&line[..line.len() - 2]).to_string());
        }
    }
    Err(RouteWardError::ProtocolHandshake {
        key: ERR_KEY_HANDSHAKE_FAILED,
        detail: "HTTP chunked response line exceeded limit".to_string(),
    })
}

async fn drain_http_body<S: AsyncTunnelStream>(
    stream: &mut S,
    parsed: &ParsedHttpResponse,
) -> RouteWardResult<()> {
    if parsed.is_chunked {
        let mut total_drained = 0usize;
        loop {
            let size_line = read_crlf_line(stream).await?;
            let size_hex = size_line.split(';').next().unwrap_or("").trim();
            let chunk_len = usize::from_str_radix(size_hex, 16).map_err(|_| {
                RouteWardError::ProtocolHandshake {
                    key: ERR_KEY_HANDSHAKE_FAILED,
                    detail: "Invalid chunked body size in 407 response".to_string(),
                }
            })?;
            if chunk_len == 0 {
                // Consume trailing headers until empty line
                loop {
                    let trailer = read_crlf_line(stream).await?;
                    if trailer.is_empty() {
                        break;
                    }
                }
                break;
            }
            total_drained = total_drained.saturating_add(chunk_len);
            if total_drained > MAX_HTTP_BODY_DRAIN_BYTES {
                return Err(RouteWardError::ProtocolHandshake {
                    key: ERR_KEY_HANDSHAKE_FAILED,
                    detail: "407 chunked response body exceeded maximum drain size".to_string(),
                });
            }
            let mut sink = vec![0u8; chunk_len];
            stream.read_exact(&mut sink).await?;
            let mut crlf = [0u8; 2];
            stream.read_exact(&mut crlf).await?;
        }
    } else if let Some(len) = parsed.content_length {
        if len > MAX_HTTP_BODY_DRAIN_BYTES {
            return Err(RouteWardError::ProtocolHandshake {
                key: ERR_KEY_HANDSHAKE_FAILED,
                detail: "407 Content-Length exceeded maximum drain size".to_string(),
            });
        }
        if len > 0 {
            let mut sink = vec![0u8; len];
            stream.read_exact(&mut sink).await?;
        }
    }
    Ok(())
}

fn format_sspi_auth_header(scheme: SspiScheme, token_b64: &str) -> String {
    format!(
        "Proxy-Authorization: {} {token_b64}\r\n",
        scheme.as_header_scheme()
    )
}

impl ProxyConnector {
    pub(super) async fn connect_http_single_with_reconnect(
        node: &ProxyNode,
        proxy_addr: &str,
        effective_spn: &str,
        target_host: &str,
        target_port: u16,
        constants: &SystemConstants,
        observer: &dyn ProxyObserver,
    ) -> RouteWardResult<Box<dyn AsyncTunnelStream>> {
        let handshake_timeout = Duration::from_millis(constants.network.proxy_handshake_timeout_ms);
        let mut sspi_session: Option<SspiClientSession> = None;
        let mut pending_auth_header: Option<String> = initial_basic_auth_header(node);

        for _attempt in 0..MAX_HTTP_AUTH_ATTEMPTS {
            let mut stream =
                Self::open_single_transport(node, proxy_addr, Some(effective_spn), constants)
                    .await
                    .inspect_err(|_| observer.observe(&node.id, ProxyOutcome::Down))?;
            let mut should_reconnect = false;
            for _step in 0..MAX_HTTP_AUTH_ATTEMPTS {
                let mut trace = NegotiationTrace::default();
                let step = timeout(
                    handshake_timeout,
                    Self::negotiate_http_connect_step(
                        &mut stream,
                        node,
                        effective_spn,
                        target_host,
                        target_port,
                        &mut pending_auth_header,
                        &mut sspi_session,
                        &mut trace,
                    ),
                )
                .await
                .map_err(|_| RouteWardError::ConnectionTimeout {
                    key: ERR_KEY_CONNECTION_TIMEOUT,
                })
                .and_then(|step| step);
                let request = Request {
                    protocol: node.protocol,
                    target_host,
                    target_port,
                    destination: Destination::Traffic,
                };
                // An intermediate authentication step says nothing yet.
                let conclusive = match &step {
                    Ok(HttpConnectOutcome::Connected) => {
                        classify_negotiation(Ok(()), trace, request)
                    }
                    Ok(_) => None,
                    Err(err) => classify_negotiation(Err(err), trace, request),
                };
                if let Some(outcome) = conclusive {
                    observer.observe(&node.id, outcome);
                }
                match step? {
                    HttpConnectOutcome::Connected => return Ok(stream),
                    HttpConnectOutcome::ContinueSameStream => continue,
                    HttpConnectOutcome::ReconnectRequired => {
                        should_reconnect = true;
                        break;
                    }
                }
            }
            if !should_reconnect {
                break;
            }
        }

        observer.observe(&node.id, ProxyOutcome::Down);
        Err(RouteWardError::AuthenticationRejected {
            key: ERR_KEY_AUTH_REJECTED,
        })
    }

    pub async fn negotiate_http_connect<S: AsyncTunnelStream>(
        stream: &mut S,
        node: &ProxyNode,
        target_host: &str,
        target_port: u16,
    ) -> RouteWardResult<()> {
        let spn = node.sni.as_deref().unwrap_or(&node.host);
        Self::negotiate_http_connect_with_spn(stream, node, spn, target_host, target_port).await
    }

    pub async fn negotiate_http_connect_with_spn<S: AsyncTunnelStream>(
        stream: &mut S,
        node: &ProxyNode,
        effective_spn: &str,
        target_host: &str,
        target_port: u16,
    ) -> RouteWardResult<()> {
        let mut trace = NegotiationTrace::default();
        Self::negotiate_http_connect_traced(
            stream,
            node,
            effective_spn,
            target_host,
            target_port,
            &mut trace,
        )
        .await
    }

    pub(super) async fn negotiate_http_connect_traced<S: AsyncTunnelStream>(
        stream: &mut S,
        node: &ProxyNode,
        effective_spn: &str,
        target_host: &str,
        target_port: u16,
        trace: &mut NegotiationTrace,
    ) -> RouteWardResult<()> {
        let mut sspi_session: Option<SspiClientSession> = None;
        let mut pending_auth_header = initial_basic_auth_header(node);

        for _ in 0..MAX_HTTP_AUTH_ATTEMPTS {
            match Self::negotiate_http_connect_step(
                stream,
                node,
                effective_spn,
                target_host,
                target_port,
                &mut pending_auth_header,
                &mut sspi_session,
                trace,
            )
            .await?
            {
                HttpConnectOutcome::Connected => return Ok(()),
                HttpConnectOutcome::ContinueSameStream => continue,
                HttpConnectOutcome::ReconnectRequired => {
                    return Err(RouteWardError::AuthenticationRejected {
                        key: ERR_KEY_AUTH_REJECTED,
                    });
                }
            }
        }

        Err(RouteWardError::AuthenticationRejected {
            key: ERR_KEY_AUTH_REJECTED,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn negotiate_http_connect_step<S: AsyncTunnelStream>(
        stream: &mut S,
        node: &ProxyNode,
        effective_spn: &str,
        target_host: &str,
        target_port: u16,
        pending_auth_header: &mut Option<String>,
        sspi_session: &mut Option<SspiClientSession>,
        trace: &mut NegotiationTrace,
    ) -> RouteWardResult<HttpConnectOutcome> {
        ensure_safe_target_host(target_host)?;
        let host_port = Self::format_host_port(target_host, target_port);
        let auth_hdr = pending_auth_header.take().unwrap_or_default();
        let sent_basic = auth_hdr.starts_with(BASIC_AUTH_HEADER_PREFIX);
        let request = format!(
            "CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\n{auth_hdr}Proxy-Connection: Keep-Alive\r\n\r\n"
        );
        trace.request_sent = true;
        stream.write_all(request.as_bytes()).await?;

        let parsed = read_http_response_headers(stream).await?;
        if (200..300).contains(&parsed.status_code) {
            if sent_basic {
                remember_basic_accepted(node);
            }
            return Ok(HttpConnectOutcome::Connected);
        }

        if parsed.status_code == 407 {
            if sent_basic {
                forget_basic_accepted(node);
            }
            let Some(scheme) = select_sspi_scheme(&parsed.proxy_auth_challenges) else {
                // Reactive Basic: only when the proxy offers it, nothing stronger was available
                // and Basic was not already rejected on this attempt.
                if !sent_basic && challenges_offer_basic(&parsed.proxy_auth_challenges) {
                    if let Some(header) = basic_auth_header(node) {
                        if !parsed.connection_close {
                            drain_http_body(stream, &parsed).await?;
                        }
                        *pending_auth_header = Some(header);
                        return Ok(if parsed.connection_close {
                            HttpConnectOutcome::ReconnectRequired
                        } else {
                            HttpConnectOutcome::ContinueSameStream
                        });
                    }
                }
                tracing::warn!(
                    target: "routeward::proxy::http_connect",
                    "HTTP proxy rejected CONNECT with 407: {}",
                    parsed.status_line
                );
                return Err(RouteWardError::AuthenticationRejected {
                    key: ERR_KEY_AUTH_REJECTED,
                });
            };

            let challenge_token = extract_challenge_token(&parsed.proxy_auth_challenges, scheme);
            if !parsed.connection_close {
                drain_http_body(stream, &parsed).await?;
            }

            let spn_owned = effective_spn.to_string();
            let creds_opt = node.auth.clone();
            let sess = match sspi_session.take() {
                Some(existing) if !parsed.connection_close || challenge_token.is_some() => existing,
                _ => {
                    tokio::task::spawn_blocking(move || {
                        SspiClientSession::acquire(scheme, &spn_owned, creds_opt.as_ref())
                    })
                    .await
                    .map_err(|err| {
                        tracing::warn!(target: "routeward::proxy::sspi", "SSPI acquire join error: {err}");
                        RouteWardError::AuthenticationRejected {
                            key: ERR_KEY_AUTH_REJECTED,
                        }
                    })??
                }
            };

            let had_challenge = challenge_token.is_some();
            let (updated_sess, token_b64, _complete) =
                sspi_step_async(sess, challenge_token).await?;

            if parsed.connection_close {
                if had_challenge {
                    // Proxy dropped the connection during/after a Type 2 challenge: do not replay
                    // a Type 3 token on a new TCP socket; reset state for a clean retry.
                    *sspi_session = None;
                    *pending_auth_header = None;
                } else {
                    // Proxy closed the unauthenticated 407 socket right before accepting Type 1:
                    // keep the SSPI context and Type 1 token so Type 2 completes on the next socket.
                    *sspi_session = Some(updated_sess);
                    *pending_auth_header = Some(format_sspi_auth_header(scheme, &token_b64));
                }
                return Ok(HttpConnectOutcome::ReconnectRequired);
            }

            *sspi_session = Some(updated_sess);
            *pending_auth_header = Some(format_sspi_auth_header(scheme, &token_b64));
            return Ok(HttpConnectOutcome::ContinueSameStream);
        }

        trace.refusal_received =
            parsed.status_code != 0 && parsed.status_line.starts_with(HTTP_VERSION_PREFIX);
        Err(RouteWardError::ProtocolHandshake {
            key: ERR_KEY_HANDSHAKE_FAILED,
            detail: parsed.status_line,
        })
    }
}

#[cfg(test)]
#[path = "http_connect_tests.rs"]
mod tests;
