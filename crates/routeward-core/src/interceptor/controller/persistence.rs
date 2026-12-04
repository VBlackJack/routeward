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

use crate::config::security::{
    apply_secure_profile_file_permissions, create_secure_profile_dir, verify_profile_path_security,
};
use crate::config::{is_valid_profile_slug, ProfileConfig};
use crate::error::{
    RouteWardError, RouteWardResult, ERR_KEY_CONFIG_LOAD, ERR_KEY_DAEMON_INSECURE_PROFILE,
};
use crate::interceptor::{RouteWardController, COMPONENT_ENGINE};
use crate::telemetry::LogLevel;

impl RouteWardController {
    pub(in crate::interceptor) fn reject_if_symlink(path: &std::path::Path) -> RouteWardResult<()> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => Err(RouteWardError::DaemonError {
                key: ERR_KEY_DAEMON_INSECURE_PROFILE,
                detail: format!("Refusing symlinked profile path {}", path.display()),
            }),
            _ => Ok(()),
        }
    }

    pub(in crate::interceptor) fn apply_and_verify_secure_file_if_elevated(
        path: &std::path::Path,
    ) -> RouteWardResult<()> {
        if Self::detect_elevated_privileges() {
            apply_secure_profile_file_permissions(path, true)?;
            verify_profile_path_security(path)?;
        }
        #[cfg(all(windows, test))]
        if !Self::detect_elevated_privileges() && path.starts_with(std::env::temp_dir()) {
            let _ = crate::config::security::apply_windows_sddl_dacl(path, "D:(A;;FA;;;WD)");
        }
        Ok(())
    }

    /// Atomically saves the active profile to `path`.
    pub fn save_profile_to_path(&self, path: impl AsRef<std::path::Path>) -> RouteWardResult<()> {
        let guard = self.profile_save_lock.lock();
        let snapshot = self.profile.read().clone();
        self.save_profile_to_path_locked(&guard, &snapshot, path.as_ref())
    }

    /// Writes `snapshot` to `path`; the caller holds the profile save mutex.
    pub(in crate::interceptor) fn save_profile_to_path_locked(
        &self,
        _guard: &parking_lot::MutexGuard<'_, ()>,
        snapshot: &ProfileConfig,
        target: &std::path::Path,
    ) -> RouteWardResult<()> {
        Self::reject_if_symlink(target)?;
        snapshot.save_to_path(target)?;
        Self::apply_and_verify_secure_file_if_elevated(target)?;
        self.telemetry.push_log(
            LogLevel::Info,
            COMPONENT_ENGINE,
            format!(
                "Saved profile \"{}\" to {}",
                snapshot.name,
                target.display()
            ),
        );
        Ok(())
    }

    /// Atomically saves the active profile to the daemon's fixed system profile path.
    pub fn save_profile_default(&self) -> RouteWardResult<()> {
        let guard = self.profile_save_lock.lock();
        let snapshot = self.profile.read().clone();
        self.save_profile_default_locked(&guard, &snapshot)
    }

    /// Saves one `snapshot` to the system profile path and to its named-profile file (when it
    /// exists); the caller holds the profile save mutex. The same snapshot drives the content
    /// and the named-profile slug, so a concurrent switch cannot cross the two.
    pub(in crate::interceptor) fn save_profile_default_locked(
        &self,
        guard: &parking_lot::MutexGuard<'_, ()>,
        snapshot: &ProfileConfig,
    ) -> RouteWardResult<()> {
        let profile_path = self.constants.ipc.resolve_daemon_profile_path()?;
        self.save_profile_to_path_locked(guard, snapshot, &profile_path)?;
        if let Ok(dir) = self.constants.ipc.resolve_daemon_profiles_dir() {
            if is_valid_profile_slug(&snapshot.profile_id) {
                let named_path = dir.join(format!("{}.json", snapshot.profile_id));
                if named_path.exists() {
                    self.save_profile_to_path_locked(guard, snapshot, &named_path)?;
                }
            }
        }
        Ok(())
    }

    pub(in crate::interceptor) fn ensure_profiles_dir(
        &self,
    ) -> RouteWardResult<std::path::PathBuf> {
        let dir = self.constants.ipc.resolve_daemon_profiles_dir()?;
        Self::reject_if_symlink(&dir)?;
        if Self::detect_elevated_privileges() {
            if dir.exists() {
                verify_profile_path_security(&dir)?;
            } else {
                create_secure_profile_dir(&dir, true)?;
                verify_profile_path_security(&dir)?;
            }
        } else if !dir.exists() {
            #[cfg(windows)]
            if let Ok(program_data) = crate::config::security::resolve_windows_program_data_dir() {
                if dir.starts_with(program_data.join("RouteWard")) {
                    return Err(RouteWardError::DaemonError {
                        key: crate::error::ERR_KEY_DAEMON_NOT_ELEVATED,
                        detail: format!(
                            "Refusing unprivileged creation of system profile directory {}",
                            dir.display()
                        ),
                    });
                }
            }
            #[cfg(not(windows))]
            if dir.starts_with("/etc/routeward") {
                return Err(RouteWardError::DaemonError {
                    key: crate::error::ERR_KEY_DAEMON_NOT_ELEVATED,
                    detail: format!(
                        "Refusing unprivileged creation of system profile directory {}",
                        dir.display()
                    ),
                });
            }
            std::fs::create_dir_all(&dir).map_err(|err| RouteWardError::ConfigError {
                key: ERR_KEY_CONFIG_LOAD,
                detail: format!(
                    "Failed to create profiles directory {}: {err}",
                    dir.display()
                ),
            })?;
        }
        Ok(dir)
    }
}
