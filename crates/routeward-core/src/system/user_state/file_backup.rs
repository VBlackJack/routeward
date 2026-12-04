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
#[cfg(windows)]
use super::{BACKUP_FILE_NAME, DATA_DIR_NAME};
use crate::error::{RouteWardError, RouteWardResult, ERR_KEY_SYSTEM_BACKUP_FAILED};
use std::io::Write;
use std::path::{Path, PathBuf};

/// [`BackupStore`] kept in a JSON file; an empty backup deletes the file.
pub struct FileBackupStore {
    path: PathBuf,
}

impl FileBackupStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Per-user location of the backup: `%LOCALAPPDATA%\RouteWard\system_settings_backup.json`.
    #[cfg(windows)]
    pub fn for_current_user() -> RouteWardResult<Self> {
        let dir = crate::config::security::resolve_windows_local_app_data_dir()?;
        Ok(Self::new(dir.join(DATA_DIR_NAME).join(BACKUP_FILE_NAME)))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

pub(super) fn backup_error(detail: String) -> RouteWardError {
    RouteWardError::SystemError {
        key: ERR_KEY_SYSTEM_BACKUP_FAILED,
        detail,
    }
}

impl FileBackupStore {
    /// Moves an unparsable backup aside as `<name>.bad` (kept for inspection, replacing an older
    /// one) so the next load starts from an empty backup instead of failing forever.
    fn quarantine(&self) -> String {
        let bad = self.path.with_extension("json.bad");
        match std::fs::rename(&self.path, &bad) {
            Ok(()) => format!("moved to {}", bad.display()),
            Err(err) => format!("could not be moved to {}: {err}", bad.display()),
        }
    }
}

impl BackupStore for FileBackupStore {
    fn load(&self) -> RouteWardResult<SettingsBackup> {
        let meta = match std::fs::symlink_metadata(&self.path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SettingsBackup::default())
            }
            Err(err) => {
                return Err(backup_error(format!(
                    "cannot inspect {}: {err}",
                    self.path.display()
                )))
            }
        };
        // The file may sit in a profile the caller does not trust (cleanup of other users).
        if crate::system::purge::is_link_like(&meta) {
            return Err(backup_error(format!(
                "refusing to read {}: it is a link",
                self.path.display()
            )));
        }
        if meta.len() > MAX_BACKUP_FILE_BYTES {
            return Err(backup_error(format!(
                "{} is larger than {MAX_BACKUP_FILE_BYTES} bytes",
                self.path.display()
            )));
        }
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SettingsBackup::default())
            }
            Err(err) => {
                return Err(backup_error(format!(
                    "cannot read {}: {err}",
                    self.path.display()
                )))
            }
        };
        serde_json::from_slice(&bytes).map_err(|err| {
            let outcome = self.quarantine();
            tracing::warn!(path = %self.path.display(), error = %err, "unreadable settings backup set aside");
            backup_error(format!(
                "{} is not a valid backup ({err}); it was {outcome}",
                self.path.display()
            ))
        })
    }

    fn save(&self, backup: &SettingsBackup) -> RouteWardResult<()> {
        if backup.is_empty() {
            return match std::fs::remove_file(&self.path) {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) => Err(backup_error(format!(
                    "cannot delete {}: {err}",
                    self.path.display()
                ))),
            };
        }
        let json = serde_json::to_vec_pretty(backup)
            .map_err(|err| backup_error(format!("cannot serialize backup: {err}")))?;
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|err| {
                backup_error(format!("cannot create {}: {err}", parent.display()))
            })?;
        }
        let tmp = self.path.with_extension("json.tmp");
        // The data is flushed to disk before the rename makes it the backup, so a crash cannot
        // leave an empty or truncated file under the final name.
        let write_synced = || -> std::io::Result<()> {
            let mut file = std::fs::File::create(&tmp)?;
            file.write_all(&json)?;
            file.sync_all()
        };
        write_synced()
            .and_then(|()| std::fs::rename(&tmp, &self.path))
            .map_err(|err| backup_error(format!("cannot write {}: {err}", self.path.display())))
    }
}
