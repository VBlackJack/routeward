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

use crate::interceptor::dns_server_exempt::{dns_server_block_verdict, DnsProto};
use crate::interceptor::{RouteWardController, COMPONENT_ENGINE};
use crate::process::ProcessIdentity;
use std::net::{IpAddr, Ipv4Addr};

impl RouteWardController {
    /// Rebuilds the DNS server identity patterns from the built-in defaults and the profile list.
    pub(super) fn configure_dns_server_tracker(&self) {
        let user = self.profile.read().dns_config.dns_server_processes.clone();
        self.dns_server_tracker
            .configure(&self.constants.dns.default_dns_server_processes, &user);
    }

    /// `true` when an explicit Block rule that names the process drops its DNS query to `dst`.
    /// The kill switch, the remote DNS option and the default policy never block a DNS server.
    pub fn dns_server_block_verdict(
        &self,
        identity: &ProcessIdentity,
        dst: IpAddr,
        proto: DnsProto,
    ) -> bool {
        let prof = self.profile.read();
        dns_server_block_verdict(&prof.rules, &prof.default_action, identity, dst, proto)
    }

    /// Rescans the DNS server processes and, on Linux, pushes the user id sets to the firewall.
    /// Blocking: run it from a blocking context.
    pub fn refresh_dns_server_tracker(&self) {
        // One scan + apply + firewall sync at a time, and never concurrently with a firewall
        // reload: an old-matcher scan must not land after a reload, and the applied-sets marker
        // must not go stale against it.
        let _sync = self.dns_server_tracker.lock_sync();
        // The firewall cannot tell UDP from TCP per user id in one set, so a uid is dropped only
        // when both protocols are blocked for the process.
        let is_blocked = |identity: &ProcessIdentity| {
            [DnsProto::Udp, DnsProto::Tcp].into_iter().all(|proto| {
                self.dns_server_block_verdict(identity, IpAddr::V4(Ipv4Addr::UNSPECIFIED), proto)
            })
        };
        self.dns_server_tracker.refresh(&is_blocked);
        self.sync_dns_server_uid_sets();
    }

    /// Refreshes the DNS server tracker after a change the block verdict depends on (a rule added
    /// or removed). Runs on the blocking pool when called from an async runtime, and does nothing
    /// while the engine is stopped.
    pub(super) fn schedule_dns_server_refresh(&self) {
        if !self.is_running() {
            return;
        }
        match tokio::runtime::Handle::try_current() {
            Ok(handle) => {
                let ctrl = self.clone();
                handle.spawn_blocking(move || ctrl.refresh_dns_server_tracker());
            }
            Err(_) => self.refresh_dns_server_tracker(),
        }
    }

    fn sync_dns_server_uid_sets(&self) {
        let sets = self.dns_server_tracker.uid_sets();
        if sets == self.dns_server_tracker.applied_uid_sets()
            || !self.interceptor_backend.is_active()
        {
            return;
        }
        match self
            .interceptor_backend
            .sync_dns_server_uids(&sets.exempt, &sets.block)
        {
            Ok(()) => self.dns_server_tracker.mark_uid_sets_applied(sets),
            Err(err) => {
                self.push_rate_limited_warn(
                    "dns-server-uid-sync",
                    COMPONENT_ENGINE,
                    format!("Could not update the DNS server user id sets: {err}"),
                );
            }
        }
    }
}
