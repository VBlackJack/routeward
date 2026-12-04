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

use super::{BackupStore, SettingsBackup, MAX_BACKUP_FILE_BYTES};
use crate::error::RouteWardResult;

/// SID of the LocalSystem account.
pub(crate) const SID_LOCAL_SYSTEM: &str = "S-1-5-18";
/// SID of the built-in Administrators group.
const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
/// Prefix of a DOS-style extended path as returned by `GetFinalPathNameByHandleW`.
const EXTENDED_PATH_PREFIX: &str = r"\\?\";
/// Prefix of an extended UNC path.
const EXTENDED_UNC_PREFIX: &str = r"\\?\UNC\";

/// Facts about a backup file that was opened by handle, gathered by the Win32 layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFileFacts {
    /// Final, normalized path of the open handle.
    pub final_path: String,
    pub is_reparse_point: bool,
    pub is_regular_file: bool,
    pub size: u64,
    /// SID (string form) of the file owner.
    pub owner_sid: String,
}

/// Normalizes a path for comparison: no extended prefix, backslashes, no trailing separator,
/// lower case.
fn normalize_path_for_compare(path: &str) -> String {
    let stripped = match path.strip_prefix(EXTENDED_UNC_PREFIX) {
        Some(rest) => format!(r"\\{rest}"),
        None => path
            .strip_prefix(EXTENDED_PATH_PREFIX)
            .unwrap_or(path)
            .to_string(),
    };
    stripped
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase()
}

/// Decides whether a backup file opened by SYSTEM inside a user profile can be trusted: not a
/// link, a regular file, at the exact expected location (a junction, mount point or
/// object-manager redirect on any parent changes the final path), small, and owned by the user
/// or by SYSTEM or the Administrators.
pub fn check_backup_file_facts(
    facts: &BackupFileFacts,
    expected_path: &str,
    user_sid: &str,
) -> Result<(), String> {
    if facts.is_reparse_point {
        return Err("the file is a reparse point".to_string());
    }
    if !facts.is_regular_file {
        return Err("the path is not a regular file".to_string());
    }
    if normalize_path_for_compare(&facts.final_path) != normalize_path_for_compare(expected_path) {
        return Err(format!(
            "the file resolves to {} instead of the expected location",
            facts.final_path
        ));
    }
    if facts.size > MAX_BACKUP_FILE_BYTES {
        return Err(format!(
            "the file is larger than {MAX_BACKUP_FILE_BYTES} bytes"
        ));
    }
    let owner = facts.owner_sid.as_str();
    let owner_ok = owner.eq_ignore_ascii_case(user_sid)
        || owner.eq_ignore_ascii_case(SID_LOCAL_SYSTEM)
        || owner.eq_ignore_ascii_case(SID_ADMINISTRATORS);
    if !owner_ok {
        return Err(format!("the file is owned by {owner}"));
    }
    Ok(())
}

/// Longest time spent reading one user's backup file in the SYSTEM pass.
pub const BACKUP_READ_DEADLINE_MS: u64 = 2000;

/// Runs `work` on a worker thread and returns its result, or `None` when it did not finish within
/// `deadline` (or the thread could not start). A worker that stays blocked (for example on a file
/// held by an oplock) is detached, never joined: it cannot keep the process from exiting.
pub fn run_with_deadline<T: Send + 'static>(
    deadline: std::time::Duration,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("routeward-bounded-read".to_string())
        .spawn(move || {
            let _ = sender.send(work());
        })
        .ok()?;
    receiver.recv_timeout(deadline).ok()
}

/// [`BackupStore`] for code that runs with more rights than the profile owner (the SYSTEM pass
/// over other users). It holds a backup read beforehand and never touches the file system:
/// `save` does nothing, so nothing is created, renamed or deleted inside a user-controlled
/// profile. Leaving the file in place is harmless because restores are idempotent and gated on
/// ownership of the current values.
pub struct ReadOnlyBackupStore {
    backup: SettingsBackup,
}

impl ReadOnlyBackupStore {
    /// Builds the store from the outcome of a trusted read (`Ok(None)`: no file). Anything
    /// unusable (refused by the trust checks, unreadable, not valid JSON) gives an empty backup:
    /// the caller then falls back to switching off only values equal to RouteWard's own.
    pub fn from_trusted_read(outcome: Result<Option<Vec<u8>>, String>, sid: &str) -> Self {
        let backup = match outcome {
            Ok(None) => SettingsBackup::default(),
            Ok(Some(bytes)) => serde_json::from_slice(&bytes).unwrap_or_else(|err| {
                tracing::warn!(sid, error = %err, "ignoring an invalid settings backup");
                SettingsBackup::default()
            }),
            Err(reason) => {
                tracing::warn!(sid, %reason, "ignoring an untrusted settings backup");
                SettingsBackup::default()
            }
        };
        Self { backup }
    }
}

impl BackupStore for ReadOnlyBackupStore {
    fn load(&self) -> RouteWardResult<SettingsBackup> {
        Ok(self.backup.clone())
    }

    fn save(&self, _backup: &SettingsBackup) -> RouteWardResult<()> {
        Ok(())
    }
}
