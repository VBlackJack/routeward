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

use crate::config::{ProxyCredentials, ProxyNode, ProxyProtocol};

pub(super) fn http_test_node(id: &str, tls: bool, with_auth: bool) -> ProxyNode {
    ProxyNode {
        id: id.to_string(),
        name: "HTTP".to_string(),
        protocol: ProxyProtocol::Http,
        host: "127.0.0.1".to_string(),
        port: 8080,
        auth: with_auth.then(|| ProxyCredentials::new("alice", "secret")),
        tls,
        tls_skip_verify: false,
        sni: None,
        udp_enabled: false,
        enabled: true,
        last_latency_ms: None,
        exit_ip: None,
    }
}
