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

//! Per-user Windows settings that RouteWard changes (system proxy, PAC, autostart) and the logic
//! that gives them back.
//!
//! Before RouteWard first changes the proxy or the PAC URL, the previous values are saved in a
//! small JSON file under the user's `%LOCALAPPDATA%\RouteWard`. A file is used rather than a
//! registry value because the previous settings are a set of optional, typed values: JSON keeps
//! "absent" distinct from "empty" without parsing localized `reg query` text, and the file is
//! local to the user, so `routeward cleanup --user` (no elevation) can find and delete it.
//!
//! Registry values are read and written through the Win32 registry API in UTF-16, never by
//! parsing `reg.exe` output, so non-ASCII values (a proxy host in an IDN, a PAC URL with accents)
//! survive a save and a restore unchanged.
//!
//! Every decision is a pure function over plain values and every effect goes through
//! [`UserSettingsStore`] and [`BackupStore`], so the whole flow is unit-tested without touching
//! the registry of the host.

/// Registry value holding the per-user system proxy switch (`REG_DWORD`, 1 = enabled).
pub const VALUE_PROXY_ENABLE: &str = "ProxyEnable";
/// Registry value holding the per-user system proxy server string (`REG_SZ`).
pub const VALUE_PROXY_SERVER: &str = "ProxyServer";
/// Registry value holding the per-user PAC URL (`REG_SZ`).
pub const VALUE_AUTO_CONFIG_URL: &str = "AutoConfigURL";
/// Run-key value written by the desktop autostart toggle.
pub const VALUE_AUTOSTART: &str = "RouteWardDesktop";
/// Prefix of the proxy server string RouteWard writes (`socks=<host>:<port>`).
pub const PROXY_SERVER_PREFIX: &str = "socks=";
/// File name of the saved previous settings, inside the per-user RouteWard directory.
pub const BACKUP_FILE_NAME: &str = "system_settings_backup.json";
/// Largest backup file read; the real one is a few hundred bytes. The cap keeps a planted huge
/// file in an untrusted profile from exhausting memory.
const MAX_BACKUP_FILE_BYTES: u64 = 1024 * 1024;
/// Directory name used under `%LOCALAPPDATA%` and `%ProgramData%`.
pub const DATA_DIR_NAME: &str = "RouteWard";

mod all_users;
#[cfg(test)]
mod all_users_tests;
mod file_backup;
mod flows;
#[cfg(test)]
mod flows_tests;
mod model;
mod plan;
mod reg_data;
#[cfg(test)]
mod test_support;
mod trusted_read;
#[cfg(windows)]
pub(crate) mod win32;

#[cfg(windows)]
pub use all_users::cleanup_all_loaded_users;
pub use all_users::{
    backup_path_in_profile, cleanup_loaded_users, is_user_hive_sid, AllUsersCleanupReport,
};
pub use file_backup::FileBackupStore;
pub use flows::{
    cleanup_user_settings, disable_pac, disable_proxy, enable_pac, enable_proxy,
    remove_owned_autostart, restore_owned_proxy_settings, UserCleanupReport,
};
pub use model::{
    BackupStore, PacBackup, ProxyBackup, RegAction, RegLocation, RegValue, SettingsBackup,
    UserSettingsStore,
};
pub use plan::{
    autostart_points_to_routeward, plan_legacy_pac_disable, plan_legacy_proxy_disable,
    plan_pac_backup, plan_pac_restore, plan_proxy_backup, plan_proxy_restore,
};
pub use reg_data::{decode_reg_data, encode_reg_data};
pub(crate) use trusted_read::SID_LOCAL_SYSTEM;
pub use trusted_read::{
    check_backup_file_facts, run_with_deadline, BackupFileFacts, ReadOnlyBackupStore,
    BACKUP_READ_DEADLINE_MS,
};
#[cfg(windows)]
pub use win32::{RegistryRoot, Win32RegistryStore};
