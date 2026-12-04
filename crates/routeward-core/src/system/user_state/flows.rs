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

use super::{
    autostart_points_to_routeward, plan_legacy_pac_disable, plan_legacy_proxy_disable,
    plan_pac_backup, plan_pac_restore, plan_proxy_backup, plan_proxy_restore, BackupStore,
    RegAction, RegLocation, RegValue, UserSettingsStore, PROXY_SERVER_PREFIX, VALUE_AUTOSTART,
    VALUE_AUTO_CONFIG_URL, VALUE_PROXY_ENABLE, VALUE_PROXY_SERVER,
};
use crate::error::RouteWardResult;

fn apply_actions<S: UserSettingsStore>(
    settings: &S,
    location: RegLocation,
    actions: &[RegAction],
) -> RouteWardResult<()> {
    for action in actions {
        match action {
            RegAction::Write(name, value) => settings.write(location, name, value)?,
            RegAction::Delete(name) => settings.delete(location, name)?,
        }
    }
    Ok(())
}

/// Saves the previous proxy settings (once), then enables RouteWard's proxy.
///
/// The backup is written first: if it cannot be saved the registry is left untouched, since a
/// change that cannot be undone is worse than no change.
pub fn enable_proxy<S: UserSettingsStore, B: BackupStore>(
    settings: &S,
    backups: &B,
    socks_endpoint: &str,
) -> RouteWardResult<()> {
    let new_server = format!("{PROXY_SERVER_PREFIX}{socks_endpoint}");
    let mut backup = backups.load()?;
    let planned = plan_proxy_backup(
        backup.proxy.as_ref(),
        settings.read(RegLocation::InternetSettings, VALUE_PROXY_ENABLE)?,
        settings.read(RegLocation::InternetSettings, VALUE_PROXY_SERVER)?,
        &new_server,
    );
    backup.proxy = Some(planned);
    backups.save(&backup)?;
    settings.write(
        RegLocation::InternetSettings,
        VALUE_PROXY_SERVER,
        &RegValue::Sz(new_server),
    )?;
    settings.write(
        RegLocation::InternetSettings,
        VALUE_PROXY_ENABLE,
        &RegValue::Dword(1),
    )
}

/// Gives the proxy settings back. Returns true when something was restored or switched off.
///
/// Values the user changed since RouteWard enabled its proxy are left alone.
pub fn disable_proxy<S: UserSettingsStore, B: BackupStore>(
    settings: &S,
    backups: &B,
    socks_endpoint: &str,
) -> RouteWardResult<bool> {
    let mut backup = backups.load()?;
    let current_enable = settings.read(RegLocation::InternetSettings, VALUE_PROXY_ENABLE)?;
    let current_server = settings.read(RegLocation::InternetSettings, VALUE_PROXY_SERVER)?;
    let plan = match backup.proxy.take() {
        Some(saved) => plan_proxy_restore(&saved, current_enable.as_ref(), current_server.as_ref()),
        None => plan_legacy_proxy_disable(current_server.as_ref(), socks_endpoint),
    };
    let restored = match plan {
        Some(actions) => {
            apply_actions(settings, RegLocation::InternetSettings, &actions)?;
            true
        }
        None => false,
    };
    backups.save(&backup)?;
    Ok(restored)
}

/// Saves the previous PAC URL (once), then sets RouteWard's.
pub fn enable_pac<S: UserSettingsStore, B: BackupStore>(
    settings: &S,
    backups: &B,
    pac_url: &str,
) -> RouteWardResult<()> {
    let mut backup = backups.load()?;
    let planned = plan_pac_backup(
        backup.pac.as_ref(),
        settings.read(RegLocation::InternetSettings, VALUE_AUTO_CONFIG_URL)?,
        pac_url,
    );
    backup.pac = Some(planned);
    backups.save(&backup)?;
    settings.write(
        RegLocation::InternetSettings,
        VALUE_AUTO_CONFIG_URL,
        &RegValue::Sz(pac_url.to_string()),
    )
}

/// Gives the PAC URL back. Returns true when something was restored or removed.
pub fn disable_pac<S: UserSettingsStore, B: BackupStore>(
    settings: &S,
    backups: &B,
    pac_url: &str,
) -> RouteWardResult<bool> {
    let mut backup = backups.load()?;
    let current = settings.read(RegLocation::InternetSettings, VALUE_AUTO_CONFIG_URL)?;
    let plan = match backup.pac.take() {
        Some(saved) => plan_pac_restore(&saved, current.as_ref()),
        None => plan_legacy_pac_disable(current.as_ref(), pac_url),
    };
    let restored = match plan {
        Some(actions) => {
            apply_actions(settings, RegLocation::InternetSettings, &actions)?;
            true
        }
        None => false,
    };
    backups.save(&backup)?;
    Ok(restored)
}

/// What `routeward cleanup --user` and the desktop exit path gave back.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserCleanupReport {
    pub proxy_restored: bool,
    pub pac_restored: bool,
    pub autostart_removed: bool,
}

/// Restores the proxy and the PAC URL (see [`disable_proxy`], [`disable_pac`]). Idempotent.
pub fn restore_owned_proxy_settings<S: UserSettingsStore, B: BackupStore>(
    settings: &S,
    backups: &B,
    socks_endpoint: &str,
    pac_url: &str,
) -> RouteWardResult<UserCleanupReport> {
    Ok(UserCleanupReport {
        proxy_restored: disable_proxy(settings, backups, socks_endpoint)?,
        pac_restored: disable_pac(settings, backups, pac_url)?,
        autostart_removed: false,
    })
}

/// Removes the Run value only when it starts a RouteWard executable.
pub fn remove_owned_autostart<S: UserSettingsStore>(settings: &S) -> RouteWardResult<bool> {
    let current = settings.read(RegLocation::Run, VALUE_AUTOSTART)?;
    let owned = current
        .as_ref()
        .and_then(RegValue::as_text)
        .is_some_and(autostart_points_to_routeward);
    if owned {
        settings.delete(RegLocation::Run, VALUE_AUTOSTART)?;
    }
    Ok(owned)
}

/// Everything `routeward cleanup --user` does for the current user. Idempotent.
pub fn cleanup_user_settings<S: UserSettingsStore, B: BackupStore>(
    settings: &S,
    backups: &B,
    socks_endpoint: &str,
    pac_url: &str,
) -> RouteWardResult<UserCleanupReport> {
    let mut report = restore_owned_proxy_settings(settings, backups, socks_endpoint, pac_url)?;
    report.autostart_removed = remove_owned_autostart(settings)?;
    Ok(report)
}
