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

use super::*;
use crate::error::RouteWardError;
use std::fs;
use uuid::Uuid;

#[test]
fn loads_themeforge_catalog_and_default_profile() {
    let catalog = ThemeForgeCatalog::load_embedded().expect("ThemeForge catalog");
    assert_eq!(catalog.default_theme, "Drakul");
    assert_eq!(catalog.palettes.len(), 17);

    let profile = ProfileConfig::load_embedded_default().expect("Default profile");
    assert_eq!(profile.theme_config.theme, "Drakul");
    assert!(profile.enable_logging);
}

#[test]
fn saves_and_reloads_profile_atomically() {
    let mut profile = ProfileConfig::load_embedded_default().expect("Default profile");
    profile.name = "Atomic Persistence Test Profile".to_string();

    let temp_dir = std::env::temp_dir().join(format!("routeward_profile_test_{}", Uuid::new_v4()));
    let profile_path = temp_dir.join("active_profile.json");

    profile
        .save_to_path(&profile_path)
        .expect("atomic save #1 succeeded");
    #[cfg(windows)]
    {
        security::verify_windows_dacl_security(&profile_path)
            .expect("saved profile retains protected DACL after rename");
        // In non-elevated test runs on Windows, grant access back on the temp file so it can be read/overwritten
        let _ = security::apply_windows_sddl_dacl(&profile_path, "D:(A;;FA;;;WD)");
    }
    let loaded = ProfileConfig::load_from_path(&profile_path).expect("reload #1 succeeded");
    assert_eq!(loaded.name, "Atomic Persistence Test Profile");

    // Second overwrite verifies atomic replacement over an existing file
    profile.name = "Atomic Overwrite Profile v2".to_string();
    profile
        .save_to_path(&profile_path)
        .expect("atomic save #2 succeeded");
    #[cfg(windows)]
    {
        security::verify_windows_dacl_security(&profile_path)
            .expect("overwritten profile retains protected DACL after rename");
        let _ = security::apply_windows_sddl_dacl(&profile_path, "D:(A;;FA;;;WD)");
    }
    let loaded_v2 = ProfileConfig::load_from_path(&profile_path).expect("reload #2 succeeded");
    assert_eq!(loaded_v2.name, "Atomic Overwrite Profile v2");

    // Ensure no temporary .tmp sibling files remain
    let entries: Vec<_> = fs::read_dir(&temp_dir)
        .expect("read_dir")
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(entries.len(), 1);

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn proxy_credentials_debug_redacts_password() {
    let creds = ProxyCredentials::new("alice".to_string(), "SuperSecretPass!99".to_string());
    let dbg_str = format!("{creds:?}");
    assert!(dbg_str.contains("alice"));
    assert!(dbg_str.contains("[REDACTED]"));
    assert!(!dbg_str.contains("SuperSecretPass!99"));
}

#[cfg(windows)]
#[test]
fn windows_profile_dir_created_with_expected_dacl_and_rejects_unprivileged_owner_or_users_access() {
    use crate::error::ERR_KEY_DAEMON_INSECURE_PROFILE;

    assert!(!security::WINDOWS_PROTECTED_DIR_SDDL.contains("BU"));
    assert!(!security::WINDOWS_PROTECTED_FILE_SDDL.contains("BU"));

    // 1. Verify ProgramData is resolved via SHGetKnownFolderPath(FOLDERID_ProgramData)
    let constants = SystemConstants::load_embedded().expect("SystemConstants");
    let resolved_path = constants
        .ipc
        .resolve_daemon_profile_path()
        .expect("SHGetKnownFolderPath resolution");
    assert!(resolved_path.is_absolute());
    assert!(resolved_path
        .to_string_lossy()
        .ends_with(r"RouteWard\active_profile.json"));

    // 2. Create a temporary directory with the protected DACL (never touching C:\ProgramData\RouteWard)
    let temp_root = std::env::temp_dir().join(format!("routeward_acl_test_{}", Uuid::new_v4()));
    let secure_dir = temp_root.join("RouteWardSecure");
    security::create_secure_profile_dir(&secure_dir, false)
        .expect("create_secure_profile_dir in temp");

    // Verify the created directory has a protected DACL granting access only to SYSTEM and Administrators
    security::verify_windows_dacl_security(&secure_dir)
        .expect("Protected DACL on created directory should be valid");

    // 3. A pre-existing directory owned by a standard user must be rejected by owner check
    let standard_user_dir = temp_root.join("PreExistingUserOwned");
    fs::create_dir_all(&standard_user_dir).expect("create standard_user_dir");
    security::apply_windows_sddl_dacl(&standard_user_dir, security::WINDOWS_PROTECTED_DIR_SDDL)
        .expect("apply protected DACL");
    if !crate::interceptor::RouteWardController::detect_elevated_privileges() {
        let owner_check = security::verify_profile_path_security(&standard_user_dir);
        match owner_check {
            Err(RouteWardError::DaemonError { key, .. }) => {
                assert_eq!(key, ERR_KEY_DAEMON_INSECURE_PROFILE);
            }
            other => panic!(
                "Expected ERR_KEY_DAEMON_INSECURE_PROFILE for standard-user-owned dir, got {other:?}"
            ),
        }
    }

    // 4. A profile file readable by Users (BU) must be rejected
    let readable_users_file = temp_root.join("readable_by_users_profile.json");
    fs::write(&readable_users_file, b"{}").expect("write readable_users_file");
    security::apply_windows_sddl_dacl(
        &readable_users_file,
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)",
    )
    .expect("apply DACL with Users read access");

    let read_check = security::verify_windows_dacl_security(&readable_users_file);
    match read_check {
        Err(RouteWardError::DaemonError { key, .. }) => {
            assert_eq!(key, ERR_KEY_DAEMON_INSECURE_PROFILE);
        }
        other => panic!(
            "Expected ERR_KEY_DAEMON_INSECURE_PROFILE for Users-readable file DACL, got {other:?}"
        ),
    }

    // 5. A directory with a DACL granting write access to Users (BU) must be rejected
    let writable_users_dir = temp_root.join("UsersWritableDir");
    fs::create_dir_all(&writable_users_dir).expect("create writable_users_dir");
    security::apply_windows_sddl_dacl(
        &writable_users_dir,
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;BU)",
    )
    .expect("apply insecure DACL with Users full access");

    let dacl_check = security::verify_windows_dacl_security(&writable_users_dir);
    match dacl_check {
        Err(RouteWardError::DaemonError { key, .. }) => {
            assert_eq!(key, ERR_KEY_DAEMON_INSECURE_PROFILE);
        }
        other => panic!(
            "Expected ERR_KEY_DAEMON_INSECURE_PROFILE for Users-writable DACL, got {other:?}"
        ),
    }

    // 6. A directory with an unprotected (inheriting) DACL must be rejected
    let unprotected_dir = temp_root.join("UnprotectedInheritingDir");
    fs::create_dir_all(&unprotected_dir).expect("create unprotected_dir");
    let inherit_check = security::verify_windows_dacl_security(&unprotected_dir);
    assert!(inherit_check.is_err());

    // 7. A pre-existing active_profile.json with permissive ACLs must ALWAYS be rejected
    // by load_or_init_secure_daemon_profile (never silently trusted or upgraded).
    let preexisting_dir = temp_root.join("PreExistingWithProfile");
    fs::create_dir_all(&preexisting_dir).expect("create preexisting_dir");
    let preexisting_profile = preexisting_dir.join("active_profile.json");
    fs::write(&preexisting_profile, b"{}").expect("write pre-existing profile");
    security::apply_windows_sddl_dacl(
        &preexisting_profile,
        "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)",
    )
    .expect("apply Users-readable DACL");
    match security::load_or_init_secure_daemon_profile(&preexisting_profile) {
        Err(RouteWardError::DaemonError { key, .. }) => {
            assert_eq!(key, ERR_KEY_DAEMON_INSECURE_PROFILE);
        }
        other => panic!(
            "Expected ERR_KEY_DAEMON_INSECURE_PROFILE for pre-existing insecure active_profile.json, got {other:?}"
        ),
    }

    // 8. A directory junction (reparse point) must be detected cleanly without following it
    let junction_target = temp_root.join("JunctionTarget");
    fs::create_dir_all(&junction_target).expect("create junction target");
    let junction_link = temp_root.join("JunctionLink");
    assert!(
        !security::is_symlink_or_reparse_point(&junction_target).expect("check non-reparse dir")
    );
    let mklink = std::process::Command::new(crate::system::windows_system_tool_path("cmd.exe"))
        .args([
            "/C",
            "mklink",
            "/J",
            &junction_link.to_string_lossy(),
            &junction_target.to_string_lossy(),
        ])
        .status()
        .expect("invoke mklink /J");
    assert!(mklink.success(), "mklink /J should succeed in temp dir");
    assert!(security::is_symlink_or_reparse_point(&junction_link)
        .expect("check reparse point junction"));
    match security::load_or_init_secure_daemon_profile(&junction_link.join("active_profile.json")) {
        Err(RouteWardError::DaemonError { key, .. }) => {
            assert_eq!(key, ERR_KEY_DAEMON_INSECURE_PROFILE);
        }
        other => {
            panic!("Expected ERR_KEY_DAEMON_INSECURE_PROFILE for directory junction, got {other:?}")
        }
    }

    // Cleanup temporary directories/files by restoring full access to current user before removal
    let _ = fs::remove_dir(&junction_link);
    let _ = security::apply_windows_sddl_dacl(&preexisting_profile, "D:(A;;FA;;;WD)");
    let _ = security::apply_windows_sddl_dacl(&secure_dir, "D:(A;OICI;FA;;;WD)");
    let _ = security::apply_windows_sddl_dacl(&standard_user_dir, "D:(A;OICI;FA;;;WD)");
    let _ = security::apply_windows_sddl_dacl(&readable_users_file, "D:(A;;FA;;;WD)");
    let _ = security::apply_windows_sddl_dacl(&writable_users_dir, "D:(A;OICI;FA;;;WD)");
    let _ = fs::remove_dir_all(&temp_root);
}

#[cfg(not(windows))]
#[test]
fn unix_profile_dir_and_file_reject_group_or_other_permissions() {
    use crate::error::ERR_KEY_DAEMON_INSECURE_PROFILE;
    use std::os::unix::fs::PermissionsExt;

    let temp_root =
        std::env::temp_dir().join(format!("routeward_unix_acl_test_{}", Uuid::new_v4()));
    let etc_dir = temp_root.join("routeward");
    let profile_path = etc_dir.join("active_profile.json");

    let is_root = unsafe { libc::geteuid() == 0 };
    security::create_secure_profile_dir(&etc_dir, is_root).expect("create_secure_profile_dir");
    let prof = ProfileConfig::load_embedded_default().expect("Default profile");
    prof.save_to_path(&profile_path).expect("save_to_path");

    if is_root {
        security::verify_profile_path_security(&etc_dir).expect("0700 root-owned dir should pass");
        security::verify_profile_path_security(&profile_path)
            .expect("0600 root-owned profile should pass");
    }

    // Group-readable directory (0750) or group-writable directory (0770) must be rejected
    fs::set_permissions(&etc_dir, fs::Permissions::from_mode(0o750)).expect("chmod 0750");
    match security::verify_profile_path_security(&etc_dir) {
        Err(RouteWardError::DaemonError { key, .. }) => {
            assert_eq!(key, ERR_KEY_DAEMON_INSECURE_PROFILE);
        }
        other => panic!("Expected ERR_KEY_DAEMON_INSECURE_PROFILE for 0750 dir, got {other:?}"),
    }
    fs::set_permissions(&etc_dir, fs::Permissions::from_mode(0o770)).expect("chmod 0770");
    assert!(security::verify_profile_path_security(&etc_dir).is_err());

    // Restore directory to 0700 and verify profile files in 0640 and 0644 are rejected
    fs::set_permissions(&etc_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");

    for bad_mode in [0o640, 0o644, 0o660, 0o642] {
        fs::set_permissions(&profile_path, fs::Permissions::from_mode(bad_mode))
            .expect("chmod bad_mode");
        match security::verify_profile_path_security(&profile_path) {
            Err(RouteWardError::DaemonError { key, .. }) => {
                assert_eq!(key, ERR_KEY_DAEMON_INSECURE_PROFILE);
            }
            other => {
                panic!(
                    "Expected ERR_KEY_DAEMON_INSECURE_PROFILE for {bad_mode:04o} file, got {other:?}"
                )
            }
        }
    }

    let _ = fs::remove_dir_all(&temp_root);
}

#[test]
fn failed_rename_removes_temp_profile_without_widening_access() {
    let profile = ProfileConfig::load_embedded_default().expect("Default profile");
    let temp_dir = std::env::temp_dir().join(format!("routeward_rename_fail_{}", Uuid::new_v4()));
    // A directory at the destination makes the final rename fail on every platform.
    let blocking_target = temp_dir.join("active_profile.json");
    fs::create_dir_all(&blocking_target).expect("create blocking directory");

    let result = profile.save_to_path(&blocking_target);
    assert!(result.is_err(), "rename over a directory must fail");

    let leftovers: Vec<_> = fs::read_dir(&temp_dir)
        .expect("read temp dir")
        .filter_map(|entry| entry.ok())
        .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "temporary profile must be removed after a failed save: {leftovers:?}"
    );

    let _ = fs::remove_dir_all(&temp_dir);
}
