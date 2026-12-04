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

pub mod security;

mod profile;
mod system_constants;

pub use profile::{
    is_valid_profile_slug, slugify_profile_id, ChainStrategy, DnsConfig, InterceptionMode,
    PortRange, ProfileConfig, ProfileSummary, ProxyChain, ProxyCredentials, ProxyNode,
    ProxyProtocol, RoutingRule, RuleAction, SecurityPolicyConfig, ThemeConfig, ThemeForgeCatalog,
    TransportProtocol,
};
pub use system_constants::{
    CheckerConstants, DnsConstants, IpcConstants, NetworkConstants, ProtocolConstants,
    SystemConstants, TelemetryConstants,
};

#[cfg(test)]
mod profile_tests;
#[cfg(test)]
mod source_scan_tests;
#[cfg(test)]
mod system_constants_tests;
