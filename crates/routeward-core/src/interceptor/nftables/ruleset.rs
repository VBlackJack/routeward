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

use super::*;

/// Fallback Fake-IP network (RFC 2544 benchmarking range) used when none is configured.
pub(super) const DEFAULT_FAKE_IP_CIDR: &str = "198.18.0.0/15";

/// Parses [`DEFAULT_FAKE_IP_CIDR`] into an [`Ipv4Net`].
pub(crate) fn default_fake_ip_net() -> Ipv4Net {
    DEFAULT_FAKE_IP_CIDR
        .parse()
        .expect("DEFAULT_FAKE_IP_CIDR is a valid IPv4 CIDR")
}

/// Declares the two user id sets of the exempt DNS server processes inside a table.
fn dns_server_set_declarations() -> String {
    format!(
        "    set {NFT_SET_DNS_SERVER_UIDS} {{\n        type uid;\n    }}\n    set {NFT_SET_DNS_SERVER_BLOCK_UIDS} {{\n        type uid;\n    }}\n"
    )
}

/// Rules placed in the NAT output chain before the port-53 redirect: DNS egress of an exempt
/// user id is left alone (no redirect to the Fake-IP resolver).
fn dns_server_exempt_rules(dns_standard_port: u16) -> String {
    format!(
        "        meta skuid @{NFT_SET_DNS_SERVER_UIDS} udp dport {dns_standard_port} return\n        meta skuid @{NFT_SET_DNS_SERVER_UIDS} tcp dport {dns_standard_port} return\n"
    )
}

/// Rules placed in the filter output chain: DNS egress of a user id whose process is targeted by
/// an explicit Block rule is dropped.
fn dns_server_block_rules(dns_standard_port: u16) -> String {
    format!(
        "        meta skuid @{NFT_SET_DNS_SERVER_BLOCK_UIDS} udp dport {dns_standard_port} drop\n        meta skuid @{NFT_SET_DNS_SERVER_BLOCK_UIDS} tcp dport {dns_standard_port} drop\n"
    )
}

/// Builds the `nft` commands that load `exempt` and `block` into the sets of `table_name`
/// (family `ip` or `ip6`). Empty sets produce no command (an empty element list is invalid).
/// With `flush` the current elements are removed first, in the same transaction.
#[cfg(any(target_os = "linux", test))]
pub(super) fn build_dns_server_uid_elements(
    family: &str,
    table_name: &str,
    exempt: &BTreeSet<u32>,
    block: &BTreeSet<u32>,
    flush: bool,
) -> String {
    let mut script = String::new();
    for (set_name, uids) in [
        (NFT_SET_DNS_SERVER_UIDS, exempt),
        (NFT_SET_DNS_SERVER_BLOCK_UIDS, block),
    ] {
        if flush {
            script.push_str(&format!("flush set {family} {table_name} {set_name}\n"));
        }
        if !uids.is_empty() {
            let list: Vec<String> = uids.iter().map(u32::to_string).collect();
            script.push_str(&format!(
                "add element {family} {table_name} {set_name} {{ {} }}\n",
                list.join(", ")
            ));
        }
    }
    script
}

impl NftablesInterceptor {
    /// Generates the dedicated IPv4 `nftables` ruleset with explicit `tproxy_fwmark` and the
    /// configured Fake-IP network used by the kernel egress drop rules.
    #[allow(clippy::too_many_arguments)]
    pub fn build_nft_table_ruleset_with_fake_ip(
        table_name: &str,
        chain_name: &str,
        fwmark: u32,
        tproxy_fwmark: u32,
        relay_port: u16,
        dns_listen_port: u16,
        local_name_inspect_port: u16,
        dns_standard_port: u16,
        dot_port: u16,
        quic_port: u16,
        mdns_port: u16,
        llmnr_port: u16,
        netbios_ns_port: u16,
        block_encrypted_dns: bool,
        block_quic_udp_443: bool,
        upstream_endpoints: &[(Ipv4Addr, u16)],
        fake_ip_net: Ipv4Net,
    ) -> String {
        let mut script = String::with_capacity(1536);
        script.push_str(&format!("table ip {table_name} {{\n"));
        script.push_str(&dns_server_set_declarations());
        script.push_str(&format!("    chain {chain_name} {{\n"));
        script.push_str("        type nat hook output priority -100; policy accept;\n");
        script.push_str(&format!("        meta mark {fwmark} return\n"));
        script.push_str("        ip daddr 127.0.0.0/8 return\n");
        script.push_str(&dns_server_exempt_rules(dns_standard_port));
        script.push_str(&format!(
            "        udp dport {dns_standard_port} redirect to :{dns_listen_port}\n"
        ));
        script.push_str(&format!(
            "        tcp dport {dns_standard_port} redirect to :{dns_listen_port}\n"
        ));
        for (ip, port) in upstream_endpoints {
            if !ip.is_loopback() {
                script.push_str(&format!("        ip daddr {ip} tcp dport {port} return\n"));
            }
        }
        script.push_str(&format!(
            "        tcp dport 1-65535 redirect to :{relay_port}\n"
        ));
        script.push_str("    }\n");

        script.push_str("    chain route_output {\n");
        script.push_str("        type route hook output priority -150; policy accept;\n");
        script.push_str(&format!("        meta mark {fwmark} return\n"));
        script.push_str("        ip daddr 127.0.0.0/8 return\n");
        script.push_str(&format!("        udp dport {dns_standard_port} return\n"));
        if block_encrypted_dns {
            script.push_str(&format!("        udp dport {dot_port} return\n"));
        }
        if block_quic_udp_443 {
            script.push_str(&format!("        udp dport {quic_port} return\n"));
        }
        script.push_str(&format!("        udp dport {netbios_ns_port} return\n"));
        for (ip, port) in upstream_endpoints {
            if !ip.is_loopback() {
                script.push_str(&format!("        ip daddr {ip} udp dport {port} return\n"));
            }
        }
        script.push_str(&format!(
            "        ip daddr {{ 224.0.0.0/4, 255.255.255.255 }} udp dport != {{ {mdns_port}, {llmnr_port} }} return\n"
        ));
        script.push_str(&format!(
            "        meta l4proto udp meta mark set {tproxy_fwmark}\n"
        ));
        script.push_str("    }\n");

        script.push_str("    chain prerouting {\n");
        script.push_str("        type filter hook prerouting priority -150; policy accept;\n");
        script.push_str(&format!(
            "        meta mark {tproxy_fwmark} meta l4proto udp tproxy to 127.0.0.1:{local_name_inspect_port} accept\n"
        ));
        script.push_str("    }\n");

        script.push_str("    chain filter_output {\n");
        script.push_str("        type filter hook output priority 0; policy accept;\n");
        script.push_str(&format!(
            "        meta mark {fwmark} ip daddr {fake_ip_net} drop\n"
        ));
        script.push_str(&format!("        meta mark {fwmark} return\n"));
        script.push_str("        ip daddr 127.0.0.0/8 return\n");
        script.push_str(&dns_server_block_rules(dns_standard_port));
        if block_encrypted_dns {
            script.push_str(&format!("        udp dport {dot_port} reject\n"));
        }
        if block_quic_udp_443 {
            script.push_str(&format!("        udp dport {quic_port} reject\n"));
        }
        script.push_str(&format!(
            "        udp dport {netbios_ns_port} ip daddr != {{ 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 }} drop\n"
        ));
        script.push_str(&format!(
            "        meta mark != {tproxy_fwmark} ip daddr {fake_ip_net} drop\n"
        ));
        script.push_str("    }\n");
        script.push_str("}\n");
        script
    }

    /// Generates the dedicated IPv6 `nftables` ruleset (`table ip6 <table_name>`) covering:
    /// - outbound IPv6 DNS (port 53 UDP and TCP) redirection to `dns_listen_port`
    /// - outbound IPv6 TCP transparent NAT redirect (`tcp dport 1-65535 redirect to :relay_port`)
    /// - outbound IPv6 UDP `TPROXY` marking and local prerouting redirection to `[::1]:local_name_inspect_port`
    /// - optional blocking of outbound IPv6 DoT/DoQ (port 853) and QUIC (UDP 443) in `filter_output`
    #[allow(clippy::too_many_arguments)]
    pub fn build_nft_ip6_table_ruleset_with_tproxy(
        table_name: &str,
        chain_name: &str,
        fwmark: u32,
        tproxy_fwmark: u32,
        relay_port: u16,
        dns_listen_port: u16,
        local_name_inspect_port: u16,
        dns_standard_port: u16,
        dot_port: u16,
        quic_port: u16,
        mdns_port: u16,
        llmnr_port: u16,
        block_encrypted_dns: bool,
        block_quic_udp_443: bool,
        upstream_v6_endpoints: &[(Ipv6Addr, u16)],
    ) -> String {
        let mut script = String::with_capacity(1536);
        script.push_str(&format!("table ip6 {table_name} {{\n"));
        script.push_str(&dns_server_set_declarations());
        script.push_str(&format!("    chain {chain_name} {{\n"));
        script.push_str("        type nat hook output priority -100; policy accept;\n");
        script.push_str(&format!("        meta mark {fwmark} return\n"));
        script.push_str("        ip6 daddr ::1 return\n");
        script.push_str(&dns_server_exempt_rules(dns_standard_port));
        script.push_str(&format!(
            "        udp dport {dns_standard_port} redirect to :{dns_listen_port}\n"
        ));
        script.push_str(&format!(
            "        tcp dport {dns_standard_port} redirect to :{dns_listen_port}\n"
        ));
        if block_encrypted_dns {
            script.push_str(&format!("        tcp dport {dot_port} return\n"));
        }
        for (ip, port) in upstream_v6_endpoints {
            if !ip.is_loopback() {
                script.push_str(&format!("        ip6 daddr {ip} tcp dport {port} return\n"));
            }
        }
        script.push_str(&format!(
            "        tcp dport 1-65535 redirect to :{relay_port}\n"
        ));
        script.push_str("    }\n");

        script.push_str("    chain route_output {\n");
        script.push_str("        type route hook output priority -150; policy accept;\n");
        script.push_str(&format!("        meta mark {fwmark} return\n"));
        script.push_str("        ip6 daddr ::1 return\n");
        script.push_str(&format!("        udp dport {dns_standard_port} return\n"));
        if block_encrypted_dns {
            script.push_str(&format!("        udp dport {dot_port} return\n"));
        }
        if block_quic_udp_443 {
            script.push_str(&format!("        udp dport {quic_port} return\n"));
        }
        for (ip, port) in upstream_v6_endpoints {
            if !ip.is_loopback() {
                script.push_str(&format!("        ip6 daddr {ip} udp dport {port} return\n"));
            }
        }
        script.push_str(&format!(
            "        ip6 daddr ff00::/8 udp dport != {{ {mdns_port}, {llmnr_port} }} return\n"
        ));
        script.push_str(&format!(
            "        meta l4proto udp meta mark set {tproxy_fwmark}\n"
        ));
        script.push_str("    }\n");

        script.push_str("    chain prerouting {\n");
        script.push_str("        type filter hook prerouting priority -150; policy accept;\n");
        script.push_str(&format!(
            "        meta mark {tproxy_fwmark} meta l4proto udp tproxy ip6 to [::1]:{local_name_inspect_port} accept\n"
        ));
        script.push_str("    }\n");

        script.push_str("    chain filter_output {\n");
        script.push_str("        type filter hook output priority 0; policy accept;\n");
        script.push_str(&format!("        meta mark {fwmark} return\n"));
        script.push_str("        ip6 daddr ::1 return\n");
        script.push_str(&dns_server_block_rules(dns_standard_port));
        if block_encrypted_dns {
            script.push_str(&format!("        udp dport {dot_port} reject\n"));
            script.push_str(&format!(
                "        tcp dport {dot_port} reject with tcp reset\n"
            ));
        }
        if block_quic_udp_443 {
            script.push_str(&format!("        udp dport {quic_port} reject\n"));
        }
        script.push_str("    }\n");
        script.push_str("}\n");
        script
    }

    /// Generates the filter-only fallback IPv6 table used when full IPv6 NAT/TPROXY is unavailable
    /// on the host kernel.
    ///
    /// - kill switch disabled: blocks raw IPv6 DNS (port 53) and optionally DoT/DoQ (port 853).
    /// - kill switch enabled: rejects all IPv6 egress except loopback traffic and packets carrying
    ///   RouteWard's own `fwmark`, so no IPv6 traffic can bypass the interception.
    pub fn build_nft_ip6_fallback_guard_ruleset(
        table_name: &str,
        chain_name: &str,
        fwmark: u32,
        dns_standard_port: u16,
        dot_port: u16,
        kill_switch_enabled: bool,
        block_encrypted_dns: bool,
    ) -> String {
        let mut script = format!(
            "table ip6 {table_name} {{\n    chain {chain_name} {{\n        type filter hook output priority 0; policy accept;\n        meta mark {fwmark} return\n        ip6 daddr ::1 return\n"
        );
        if kill_switch_enabled {
            script.push_str("        oifname \"lo\" return\n");
            // Kernel neighbour discovery is unmarked: without it RouteWard's own IPv6 upstream
            // breaks once the neighbour cache expires. Echo and other ICMPv6 stay rejected.
            script.push_str(
                "        icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert } return\n",
            );
            script.push_str("        meta l4proto tcp reject with tcp reset\n");
            script.push_str("        reject\n");
        } else {
            script.push_str(&format!(
                "        udp dport {dns_standard_port} reject\n        tcp dport {dns_standard_port} reject with tcp reset\n"
            ));
            if block_encrypted_dns {
                script.push_str(&format!(
                    "        udp dport {dot_port} reject\n        tcp dport {dot_port} reject with tcp reset\n"
                ));
            }
        }
        script.push_str("    }\n}\n");
        script
    }

    /// Builds an atomic `nft -f -` batch transaction carrying both IPv4 and IPv6 upstream endpoints.
    #[allow(clippy::too_many_arguments)]
    pub fn build_atomic_replace_ruleset_dual_stack(
        table_name: &str,
        chain_name: &str,
        fwmark: u32,
        tproxy_fwmark: u32,
        relay_port: u16,
        dns_listen_port: u16,
        local_name_inspect_port: u16,
        dns_standard_port: u16,
        dot_port: u16,
        quic_port: u16,
        mdns_port: u16,
        llmnr_port: u16,
        netbios_ns_port: u16,
        kill_switch_enabled: bool,
        block_encrypted_dns: bool,
        block_quic_udp_443: bool,
        upstream_endpoints: &[(IpAddr, u16)],
        fake_ip_net: Ipv4Net,
    ) -> String {
        let up4: Vec<(Ipv4Addr, u16)> = upstream_endpoints
            .iter()
            .filter_map(|(ip, port)| match ip {
                IpAddr::V4(v4) => Some((*v4, *port)),
                IpAddr::V6(_) => None,
            })
            .collect();
        let up6: Vec<(Ipv6Addr, u16)> = upstream_endpoints
            .iter()
            .filter_map(|(ip, port)| match ip {
                IpAddr::V6(v6) => Some((*v6, *port)),
                IpAddr::V4(_) => None,
            })
            .collect();

        let mut batch = String::with_capacity(3072);
        batch.push_str(&format!("table ip {table_name}\n"));
        batch.push_str(&format!("delete table ip {table_name}\n"));
        batch.push_str(&Self::build_nft_table_ruleset_with_fake_ip(
            table_name,
            chain_name,
            fwmark,
            tproxy_fwmark,
            relay_port,
            dns_listen_port,
            local_name_inspect_port,
            dns_standard_port,
            dot_port,
            quic_port,
            mdns_port,
            llmnr_port,
            netbios_ns_port,
            block_encrypted_dns,
            block_quic_udp_443,
            &up4,
            fake_ip_net,
        ));
        batch.push_str(&format!("table ip6 {table_name}\n"));
        batch.push_str(&format!("delete table ip6 {table_name}\n"));
        batch.push_str(&Self::build_nft_ip6_table_ruleset_with_tproxy(
            table_name,
            chain_name,
            fwmark,
            tproxy_fwmark,
            relay_port,
            dns_listen_port,
            local_name_inspect_port,
            dns_standard_port,
            dot_port,
            quic_port,
            mdns_port,
            llmnr_port,
            block_encrypted_dns,
            block_quic_udp_443,
            &up6,
        ));
        let _ = kill_switch_enabled;
        batch
    }
}

/// Test-only access to the production ruleset builders with the parameters the daemon derives
/// from the embedded [`SystemConstants`] (the same fields `NftablesInterceptor::apply` reads).
#[cfg(test)]
pub(crate) struct TestRulesetParams {
    pub(crate) table_name: String,
    pub(crate) chain_name: String,
    pub(crate) fwmark: u32,
    pub(crate) tproxy_fwmark: u32,
    pub(crate) relay_port: u16,
    pub(crate) dns_listen_port: u16,
    pub(crate) local_name_inspect_port: u16,
    pub(crate) dns_standard_port: u16,
    pub(crate) dot_port: u16,
    pub(crate) quic_port: u16,
    pub(crate) mdns_port: u16,
    pub(crate) llmnr_port: u16,
    pub(crate) netbios_ns_port: u16,
}

#[cfg(test)]
impl TestRulesetParams {
    /// Reads every port and firewall mark from `SystemConstants::load_embedded()`.
    pub(crate) fn from_embedded() -> Self {
        let constants = crate::config::SystemConstants::load_embedded().expect("SystemConstants");
        let net = &constants.network;
        Self {
            table_name: net.linux_nft_table_name.clone(),
            chain_name: net.linux_nft_chain_name.clone(),
            fwmark: net.linux_fwmark,
            tproxy_fwmark: net.linux_tproxy_fwmark,
            relay_port: net.default_transparent_tcp_port,
            dns_listen_port: net.default_dns_listen_port,
            local_name_inspect_port: net.default_local_name_inspect_port,
            dns_standard_port: constants.dns.dns_standard_port,
            dot_port: constants.dns.dns_over_tls_port,
            quic_port: net.quic_default_port,
            mdns_port: net.mdns_standard_port,
            llmnr_port: net.llmnr_standard_port,
            netbios_ns_port: net.netbios_ns_standard_port,
        }
    }

    /// Production IPv4 table builder.
    pub(crate) fn ipv4_ruleset(
        &self,
        block_encrypted_dns: bool,
        block_quic_udp_443: bool,
        upstream_endpoints: &[(Ipv4Addr, u16)],
        fake_ip_net: Ipv4Net,
    ) -> String {
        NftablesInterceptor::build_nft_table_ruleset_with_fake_ip(
            &self.table_name,
            &self.chain_name,
            self.fwmark,
            self.tproxy_fwmark,
            self.relay_port,
            self.dns_listen_port,
            self.local_name_inspect_port,
            self.dns_standard_port,
            self.dot_port,
            self.quic_port,
            self.mdns_port,
            self.llmnr_port,
            self.netbios_ns_port,
            block_encrypted_dns,
            block_quic_udp_443,
            upstream_endpoints,
            fake_ip_net,
        )
    }

    /// Production IPv6 table builder.
    pub(crate) fn ipv6_ruleset(
        &self,
        block_encrypted_dns: bool,
        block_quic_udp_443: bool,
        upstream_v6_endpoints: &[(Ipv6Addr, u16)],
    ) -> String {
        NftablesInterceptor::build_nft_ip6_table_ruleset_with_tproxy(
            &self.table_name,
            &self.chain_name,
            self.fwmark,
            self.tproxy_fwmark,
            self.relay_port,
            self.dns_listen_port,
            self.local_name_inspect_port,
            self.dns_standard_port,
            self.dot_port,
            self.quic_port,
            self.mdns_port,
            self.llmnr_port,
            block_encrypted_dns,
            block_quic_udp_443,
            upstream_v6_endpoints,
        )
    }

    /// Production dual-stack atomic replace batch.
    pub(crate) fn dual_stack_batch(
        &self,
        kill_switch_enabled: bool,
        block_encrypted_dns: bool,
        block_quic_udp_443: bool,
        upstream_endpoints: &[(IpAddr, u16)],
        fake_ip_net: Ipv4Net,
    ) -> String {
        NftablesInterceptor::build_atomic_replace_ruleset_dual_stack(
            &self.table_name,
            &self.chain_name,
            self.fwmark,
            self.tproxy_fwmark,
            self.relay_port,
            self.dns_listen_port,
            self.local_name_inspect_port,
            self.dns_standard_port,
            self.dot_port,
            self.quic_port,
            self.mdns_port,
            self.llmnr_port,
            self.netbios_ns_port,
            kill_switch_enabled,
            block_encrypted_dns,
            block_quic_udp_443,
            upstream_endpoints,
            fake_ip_net,
        )
    }
}
