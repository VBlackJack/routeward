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
    cleanup_user_settings, BackupStore, UserSettingsStore, BACKUP_FILE_NAME, DATA_DIR_NAME,
};
#[cfg(windows)]
use super::{
    run_with_deadline, win32, ReadOnlyBackupStore, Win32RegistryStore, BACKUP_READ_DEADLINE_MS,
};
use crate::error::{RouteWardError, RouteWardResult};
use std::path::{Path, PathBuf};

/// Prefixes of the SIDs of local, domain and Microsoft-account users (`S-1-5-21-`) and of
/// Entra ID users (`S-1-12-1-`); the well-known service accounts such as `S-1-5-18` are not users.
const USER_SID_PREFIXES: [&str; 2] = ["S-1-5-21-", "S-1-12-1-"];
/// Suffix of the `HKEY_USERS` key that holds a user's file-type classes, not the user's hive.
const CLASSES_KEY_SUFFIX: &str = "_Classes";
/// Location of a user's local application data below the profile directory.
const PROFILE_LOCAL_APP_DATA_RELATIVE: [&str; 2] = ["AppData", "Local"];

/// True for the `HKEY_USERS` key name of a real user's hive: a `S-1-5-21-` or `S-1-12-1-` SID,
/// digits and dashes only, and not the `_Classes` companion key.
pub fn is_user_hive_sid(key_name: &str) -> bool {
    USER_SID_PREFIXES
        .iter()
        .filter_map(|prefix| key_name.strip_prefix(prefix))
        .any(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '-'))
        && !key_name.ends_with(CLASSES_KEY_SUFFIX)
}

/// Where a user's saved settings live, given the profile directory (`ProfileImagePath`).
pub fn backup_path_in_profile(profile_dir: &Path) -> PathBuf {
    let mut path = profile_dir.to_path_buf();
    path.extend(PROFILE_LOCAL_APP_DATA_RELATIVE);
    path.join(DATA_DIR_NAME).join(BACKUP_FILE_NAME)
}

/// What `routeward cleanup --all-users` did.
#[derive(Debug, Default)]
pub struct AllUsersCleanupReport {
    /// Users whose loaded hive was processed.
    pub users_processed: usize,
    /// Of those, the users for whom at least one value was restored or removed.
    pub users_changed: usize,
    /// Loaded hives skipped because the user has no known profile directory.
    pub users_skipped: usize,
    /// Users whose cleanup failed, with the failure; the others were still processed.
    pub failures: Vec<(String, RouteWardError)>,
}

/// Runs [`cleanup_user_settings`] for every loaded user hive in `hive_names` (the key names
/// under `HKEY_USERS`; anything that is not a user SID is ignored). `open_user` gives the
/// registry store and backup store of one SID, or `None` when they cannot be located.
///
/// A failure for one user never stops the others.
pub fn cleanup_loaded_users<S, B>(
    hive_names: &[String],
    mut open_user: impl FnMut(&str) -> RouteWardResult<Option<(S, B)>>,
    socks_endpoint: &str,
    pac_url: &str,
) -> AllUsersCleanupReport
where
    S: UserSettingsStore,
    B: BackupStore,
{
    let mut report = AllUsersCleanupReport::default();
    for sid in hive_names.iter().filter(|name| is_user_hive_sid(name)) {
        let outcome = open_user(sid).and_then(|stores| match stores {
            None => Ok(None),
            Some((settings, backups)) => {
                cleanup_user_settings(&settings, &backups, socks_endpoint, pac_url).map(Some)
            }
        });
        match outcome {
            Ok(None) => report.users_skipped += 1,
            Ok(Some(done)) => {
                report.users_processed += 1;
                if done.proxy_restored || done.pac_restored || done.autostart_removed {
                    report.users_changed += 1;
                }
            }
            Err(err) => report.failures.push((sid.clone(), err)),
        }
    }
    report
}

/// Runs [`cleanup_loaded_users`] on this machine: every user hive currently loaded under
/// `HKEY_USERS`, with each user's backup found through the ProfileList. Hives of users who are not
/// logged on are not loaded here, so those users are not covered.
#[cfg(windows)]
pub fn cleanup_all_loaded_users(
    socks_endpoint: &str,
    pac_url: &str,
) -> RouteWardResult<AllUsersCleanupReport> {
    let hive_names = win32::loaded_hive_names()?;
    Ok(cleanup_loaded_users(
        &hive_names,
        |sid| {
            Ok(win32::profile_dir(sid)?.map(|dir| {
                // The profile directory comes from HKLM (trusted); its resolved form is the
                // location the backup handle must end up at.
                let worker_sid = sid.to_string();
                let outcome = run_with_deadline(
                    std::time::Duration::from_millis(BACKUP_READ_DEADLINE_MS),
                    move || {
                        let trusted_dir =
                            std::fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
                        win32::read_backup_file_securely(
                            &backup_path_in_profile(&dir),
                            &backup_path_in_profile(&trusted_dir),
                            &worker_sid,
                        )
                    },
                )
                .unwrap_or_else(|| Err("reading the backup file timed out".to_string()));
                (
                    Win32RegistryStore::loaded_user(sid),
                    ReadOnlyBackupStore::from_trusted_read(outcome, sid),
                )
            }))
        },
        socks_endpoint,
        pac_url,
    ))
}
