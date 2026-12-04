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

use super::security;
use crate::error::{
    RouteWardError, RouteWardResult, ERR_KEY_CONFIG_JSON, ERR_KEY_CONFIG_LOAD, ERR_KEY_CONFIG_SAVE,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::Path;
use uuid::Uuid;

const EMBEDDED_DEFAULT_PROFILE: &str = include_str!("../../../../configs/default_profile.json");
const EMBEDDED_THEMEFORGE_PALETTES: &str =
    include_str!("../../../../configs/themeforge_palettes.json");
const DEFAULT_THEME_NAME: &str = "Drakul";
const DEFAULT_ACCENT_NAME: &str = "Default";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ThemeConfig {
    pub theme: String,
    pub accent: String,
}

impl Default for ThemeConfig {
    fn default() -> Self {
        Self {
            theme: DEFAULT_THEME_NAME.to_string(),
            accent: DEFAULT_ACCENT_NAME.to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThemeForgeCatalog {
    pub version: u32,
    pub default_theme: String,
    pub default_accent: String,
    pub accents: Vec<String>,
    pub design_tokens: serde_json::Value,
    pub palettes: Vec<serde_json::Value>,
}

impl ThemeForgeCatalog {
    pub fn load_embedded() -> RouteWardResult<Self> {
        serde_json::from_str(EMBEDDED_THEMEFORGE_PALETTES).map_err(|err| {
            RouteWardError::ConfigError {
                key: ERR_KEY_CONFIG_JSON,
                detail: err.to_string(),
            }
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    pub profile_id: String,
    pub name: String,
    pub proxy_count: usize,
    pub rule_count: usize,
    pub active: bool,
}

pub fn is_valid_profile_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= 48
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

pub fn slugify_profile_id(raw: &str) -> String {
    let mut slug = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
        } else if (ch == '-' || ch == '_' || ch.is_whitespace()) && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let trimmed = slug.trim_matches('-').chars().take(48).collect::<String>();
    if is_valid_profile_slug(&trimmed) {
        trimmed
    } else {
        "custom-profile".to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InterceptionMode {
    Hybrid,
    Driver,
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    Socks5,
    Socks4,
    Http,
    Https,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportProtocol {
    Tcp,
    Udp,
    Any,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyCredentials {
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default)]
    pub has_password: bool,
}

impl ProxyCredentials {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        let username = username.into();
        let password = password.into();
        let has_password = !password.is_empty();
        Self {
            username,
            password: Some(password),
            has_password,
        }
    }

    pub fn password_str(&self) -> &str {
        self.password.as_deref().unwrap_or("")
    }

    /// True only when a non-empty password is actually held, ignoring the
    /// transported `has_password` flag (which a client can set without a password).
    pub fn has_stored_password(&self) -> bool {
        self.password.as_ref().is_some_and(|p| !p.is_empty())
    }

    pub fn has_password(&self) -> bool {
        self.has_password || self.password.as_ref().is_some_and(|p| !p.is_empty())
    }

    pub fn redacted_for_ipc(&self) -> Self {
        Self {
            username: self.username.clone(),
            password: None,
            has_password: self.has_password(),
        }
    }
}

impl std::fmt::Debug for ProxyCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("has_password", &self.has_password())
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyNode {
    pub id: String,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    pub auth: Option<ProxyCredentials>,
    pub udp_enabled: bool,
    pub tls: bool,
    #[serde(default)]
    pub tls_skip_verify: bool,
    pub sni: Option<String>,
    pub enabled: bool,
    pub last_latency_ms: Option<u64>,
    pub exit_ip: Option<String>,
}

impl ProxyNode {
    pub fn redacted_for_ipc(&self) -> Self {
        let mut cloned = self.clone();
        cloned.auth = self.auth.as_ref().map(ProxyCredentials::redacted_for_ipc);
        cloned
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainStrategy {
    #[default]
    Sequence,
    Failover,
    LowestLatency,
    LoadBalance,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SecurityPolicyConfig {
    pub kill_switch_enabled: bool,
    pub block_udp_on_tcp_only_proxy: bool,
    #[serde(default = "default_block_quic_udp_443")]
    pub block_quic_udp_443: bool,
    pub strict_dns_no_local_fallback: bool,
    #[serde(default = "default_block_encrypted_dns_bypass")]
    pub block_encrypted_dns_bypass: bool,
    #[serde(default = "default_unknown_process_action")]
    pub unknown_process_action: RuleAction,
}

fn default_block_quic_udp_443() -> bool {
    true
}

fn default_block_encrypted_dns_bypass() -> bool {
    true
}

fn default_unknown_process_action() -> RuleAction {
    RuleAction::Block
}

impl Default for SecurityPolicyConfig {
    fn default() -> Self {
        Self {
            kill_switch_enabled: true,
            block_udp_on_tcp_only_proxy: true,
            block_quic_udp_443: true,
            strict_dns_no_local_fallback: true,
            block_encrypted_dns_bypass: true,
            unknown_process_action: RuleAction::Block,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProxyChain {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub strategy: ChainStrategy,
    pub proxy_ids: Vec<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub fn contains(&self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum RuleAction {
    Direct,
    Block,
    Proxy {
        #[serde(rename = "targetId")]
        target_id: String,
    },
    Chain {
        #[serde(rename = "targetId")]
        target_id: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RoutingRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub process_patterns: Vec<String>,
    pub domain_patterns: Vec<String>,
    pub ip_cidrs: Vec<String>,
    pub port_ranges: Vec<PortRange>,
    pub protocol: TransportProtocol,
    pub action: RuleAction,
    /// Instant after which the rule no longer applies (temporary exceptions). Omitted from the
    /// JSON when unset so an older daemon can still load a profile exported by this version.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DnsConfig {
    pub enable_fake_ip: bool,
    pub remote_dns_resolution: bool,
    pub fake_ip_cidr: String,
    pub upstream_dns: String,
    pub bypass_domains: Vec<String>,
    /// Extra DNS server process patterns (full path or basename) that always get real DNS
    /// answers, and `!name` entries that remove a default. Omitted from the JSON when empty so
    /// an older daemon can still load a profile exported by this version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_server_processes: Vec<String>,
}

impl DnsConfig {
    /// Checks the DNS server process list (see `interceptor::dns_server_exempt`).
    pub fn validate(&self) -> RouteWardResult<()> {
        crate::interceptor::dns_server_exempt::validate_entries(&self.dns_server_processes).map_err(
            |detail| RouteWardError::ConfigError {
                key: ERR_KEY_CONFIG_JSON,
                detail,
            },
        )
    }
}

fn default_enable_logging() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProfileConfig {
    pub profile_id: String,
    pub name: String,
    pub version: String,
    #[serde(default = "default_enable_logging")]
    pub enable_logging: bool,
    pub interception_mode: InterceptionMode,
    #[serde(default)]
    pub theme_config: ThemeConfig,
    #[serde(default)]
    pub security_policy: SecurityPolicyConfig,
    pub default_action: RuleAction,
    pub dns_config: DnsConfig,
    pub proxies: Vec<ProxyNode>,
    pub chains: Vec<ProxyChain>,
    pub rules: Vec<RoutingRule>,
}

impl ProfileConfig {
    pub fn redacted_for_ipc(&self) -> Self {
        let mut cloned = self.clone();
        cloned.proxies = self
            .proxies
            .iter()
            .map(ProxyNode::redacted_for_ipc)
            .collect();
        cloned
    }

    pub fn load_embedded_default() -> RouteWardResult<Self> {
        serde_json::from_str(EMBEDDED_DEFAULT_PROFILE).map_err(|err| RouteWardError::ConfigError {
            key: ERR_KEY_CONFIG_JSON,
            detail: err.to_string(),
        })
    }

    pub fn load_from_path(path: impl AsRef<Path>) -> RouteWardResult<Self> {
        let content = fs::read_to_string(path).map_err(|err| RouteWardError::ConfigError {
            key: ERR_KEY_CONFIG_LOAD,
            detail: err.to_string(),
        })?;
        Self::from_json_str(&content)
    }

    pub fn from_json_str(json: &str) -> RouteWardResult<Self> {
        let profile: Self =
            serde_json::from_str(json).map_err(|err| RouteWardError::ConfigError {
                key: ERR_KEY_CONFIG_JSON,
                detail: err.to_string(),
            })?;
        profile.dns_config.validate()?;
        Ok(profile)
    }

    pub fn to_json_pretty(&self) -> RouteWardResult<String> {
        serde_json::to_string_pretty(self).map_err(|err| RouteWardError::ConfigError {
            key: ERR_KEY_CONFIG_JSON,
            detail: err.to_string(),
        })
    }

    /// Atomically persists the profile configuration to `path` by writing to a temporary
    /// sibling file, syncing to disk, and renaming over the destination path.
    pub fn save_to_path(&self, path: impl AsRef<Path>) -> RouteWardResult<()> {
        let target_path = path.as_ref();
        let json = self.to_json_pretty()?;

        if let Some(parent) = target_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| RouteWardError::ConfigError {
                    key: ERR_KEY_CONFIG_SAVE,
                    detail: err.to_string(),
                })?;
            }
        }

        let file_name = target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("profile.json");
        let tmp_path = target_path.with_file_name(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

        let write_result = (|| -> std::io::Result<()> {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(json.as_bytes())?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(RouteWardError::ConfigError {
                key: ERR_KEY_CONFIG_SAVE,
                detail: err.to_string(),
            });
        }

        #[cfg(not(windows))]
        if let Err(err) = security::apply_secure_profile_file_permissions(&tmp_path, false) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        #[cfg(windows)]
        if crate::interceptor::RouteWardController::detect_elevated_privileges() {
            if let Err(err) = security::apply_secure_profile_file_permissions(&tmp_path, false) {
                let _ = fs::remove_file(&tmp_path);
                return Err(err);
            }
        }

        if let Err(err) = fs::rename(&tmp_path, target_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(RouteWardError::ConfigError {
                key: ERR_KEY_CONFIG_SAVE,
                detail: err.to_string(),
            });
        }

        security::apply_secure_profile_file_permissions(target_path, false)?;

        Ok(())
    }
}
