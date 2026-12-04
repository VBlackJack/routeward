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

use crate::error::RouteWardResult;
use serde::{Deserialize, Serialize};

/// Typed registry value, limited to the types the settings above can hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum RegValue {
    Dword(u32),
    Sz(String),
    ExpandSz(String),
}

impl RegValue {
    /// String data of a `REG_SZ` or `REG_EXPAND_SZ` value.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Sz(text) | Self::ExpandSz(text) => Some(text),
            Self::Dword(_) => None,
        }
    }
}

/// Registry key a setting lives in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegLocation {
    /// `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
    InternetSettings,
    /// `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
    Run,
}

/// Single registry change decided by a pure planning function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegAction {
    Write(&'static str, RegValue),
    Delete(&'static str),
}

/// Access to the per-user registry values RouteWard may touch.
pub trait UserSettingsStore {
    /// Reads a value; a missing value is `Ok(None)`.
    fn read(&self, location: RegLocation, name: &str) -> RouteWardResult<Option<RegValue>>;
    fn write(&self, location: RegLocation, name: &str, value: &RegValue) -> RouteWardResult<()>;
    /// Deletes a value; a missing value counts as success.
    fn delete(&self, location: RegLocation, name: &str) -> RouteWardResult<()>;
}

/// Previous system proxy settings, saved before RouteWard first enabled its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyBackup {
    pub prev_enable: Option<RegValue>,
    pub prev_server: Option<RegValue>,
    /// The `ProxyServer` string RouteWard wrote; ownership is judged against it.
    pub written_server: String,
}

/// Previous PAC URL, saved before RouteWard first set its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacBackup {
    pub prev_url: Option<RegValue>,
    /// The PAC URL RouteWard wrote; ownership is judged against it.
    pub written_url: String,
}

/// Everything RouteWard saved about the settings it changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsBackup {
    #[serde(default)]
    pub proxy: Option<ProxyBackup>,
    #[serde(default)]
    pub pac: Option<PacBackup>,
}

impl SettingsBackup {
    pub fn is_empty(&self) -> bool {
        self.proxy.is_none() && self.pac.is_none()
    }
}

/// Persistence of the [`SettingsBackup`].
pub trait BackupStore {
    /// Loads the backup; a missing file is an empty backup. A file that cannot be read or parsed
    /// is an error, so a change that could not be undone is never made on top of it.
    fn load(&self) -> RouteWardResult<SettingsBackup>;
    fn save(&self, backup: &SettingsBackup) -> RouteWardResult<()>;
}
