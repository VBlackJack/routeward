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

use super::test_support::*;
use super::*;
use crate::error::{RouteWardResult, ERR_KEY_SYSTEM_BACKUP_FAILED, ERR_KEY_SYSTEM_REGISTRY_WRITE};
use std::cell::RefCell;
use std::path::Path;

#[test]
fn only_real_user_hives_are_cleaned_for_all_users() {
    assert!(is_user_hive_sid(
        "S-1-5-21-1111111111-2222222222-3333333333-1001"
    ));
    assert!(!is_user_hive_sid(
        "S-1-5-21-1111111111-2222222222-3333333333-1001_Classes"
    ));
    assert!(is_user_hive_sid("S-1-12-1-111-222-333-444"));
    assert!(!is_user_hive_sid("S-1-12-1-111-222-333-444_Classes"));
    assert!(!is_user_hive_sid("S-1-12-1-"));
    assert!(!is_user_hive_sid("S-1-12-2-111"));
    assert!(!is_user_hive_sid(".DEFAULT"));
    assert!(!is_user_hive_sid("S-1-5-18"));
    assert!(!is_user_hive_sid("S-1-5-19"));
    assert!(!is_user_hive_sid("S-1-5-21-"));
    assert!(!is_user_hive_sid("S-1-5-21-12\\..\\34"));
    assert_eq!(
        backup_path_in_profile(Path::new(r"C:\Users\alice")),
        Path::new(r"C:\Users\alice")
            .join("AppData")
            .join("Local")
            .join(DATA_DIR_NAME)
            .join(BACKUP_FILE_NAME)
    );
}

struct SharedSettings(std::rc::Rc<FakeSettings>);
struct SharedBackups(std::rc::Rc<FakeBackups>);

impl UserSettingsStore for SharedSettings {
    fn read(&self, location: RegLocation, name: &str) -> RouteWardResult<Option<RegValue>> {
        self.0.read(location, name)
    }
    fn write(&self, location: RegLocation, name: &str, value: &RegValue) -> RouteWardResult<()> {
        self.0.write(location, name, value)
    }
    fn delete(&self, location: RegLocation, name: &str) -> RouteWardResult<()> {
        self.0.delete(location, name)
    }
}

impl BackupStore for SharedBackups {
    fn load(&self) -> RouteWardResult<SettingsBackup> {
        self.0.load()
    }
    fn save(&self, backup: &SettingsBackup) -> RouteWardResult<()> {
        self.0.save(backup)
    }
}

type UserFixture = (std::rc::Rc<FakeSettings>, std::rc::Rc<FakeBackups>);

fn user_with_routeward_proxy(fail_load: bool) -> UserFixture {
    let settings = std::rc::Rc::new(FakeSettings::default());
    corporate_proxy(&settings);
    let backups = std::rc::Rc::new(FakeBackups::default());
    enable_proxy(&*settings, &*backups, ENDPOINT).unwrap();
    // Failure is armed after the setup, through interior mutability of the shared fake.
    let backups = std::rc::Rc::new(FakeBackups {
        saved: RefCell::new(backups.load().unwrap()),
        fail_load,
        ..FakeBackups::default()
    });
    (settings, backups)
}

#[test]
fn cleanup_all_users_restores_each_loaded_user_and_isolates_failures() {
    let alice = "S-1-5-21-1-2-3-1001".to_string();
    let bob = "S-1-5-21-1-2-3-1002".to_string();
    let carol = "S-1-5-21-1-2-3-1003".to_string();
    let ghost = "S-1-5-21-1-2-3-1004".to_string();
    let users: std::collections::HashMap<String, UserFixture> = [
        (alice.clone(), user_with_routeward_proxy(false)),
        (bob.clone(), user_with_routeward_proxy(true)),
        (carol.clone(), user_with_routeward_proxy(false)),
    ]
    .into_iter()
    .collect();
    // Carol changed her proxy after RouteWard: it must be left alone.
    users[&carol].0.set(
        VALUE_PROXY_SERVER,
        RegValue::Sz("other.example:8080".into()),
    );

    let hives = vec![
        ".DEFAULT".to_string(),
        "S-1-5-18".to_string(),
        alice.clone(),
        format!("{alice}_Classes"),
        bob.clone(),
        carol.clone(),
        ghost,
    ];
    let mut opened = Vec::new();
    let report = cleanup_loaded_users(
        &hives,
        |sid| {
            opened.push(sid.to_string());
            Ok(users.get(sid).map(|(settings, backups)| {
                (
                    SharedSettings(std::rc::Rc::clone(settings)),
                    SharedBackups(std::rc::Rc::clone(backups)),
                )
            }))
        },
        ENDPOINT,
        PAC,
    );

    assert_eq!(
        opened,
        vec![
            alice.clone(),
            bob.clone(),
            carol.clone(),
            "S-1-5-21-1-2-3-1004".to_string()
        ]
    );
    assert_eq!(report.users_processed, 2, "alice and carol");
    assert_eq!(
        report.users_changed, 1,
        "only alice had something to restore"
    );
    assert_eq!(report.users_skipped, 1, "the user without a profile");
    assert_eq!(report.failures.len(), 1);
    assert_eq!(report.failures[0].0, bob);
    assert_eq!(
        report.failures[0].1.i18n_key(),
        ERR_KEY_SYSTEM_BACKUP_FAILED
    );

    assert_eq!(
        users[&alice].0.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz(CORP_SERVER.into()))
    );
    assert_eq!(
        users[&bob].0.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz(SERVER.into())),
        "a user whose backup is unreadable is left as is"
    );
    assert_eq!(
        users[&carol].0.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz("other.example:8080".into()))
    );
}

#[test]
fn write_failures_surface_as_errors() {
    let settings = FakeSettings {
        fail_writes: true,
        ..FakeSettings::default()
    };
    let backups = FakeBackups::default();
    let err = enable_proxy(&settings, &backups, ENDPOINT).unwrap_err();
    assert_eq!(err.i18n_key(), ERR_KEY_SYSTEM_REGISTRY_WRITE);
}

fn trusted_facts() -> BackupFileFacts {
    BackupFileFacts {
        final_path: r"\\?\C:\Users\Alice\AppData\Local\RouteWard\system_settings_backup.json"
            .to_string(),
        is_reparse_point: false,
        is_regular_file: true,
        size: 300,
        owner_sid: "S-1-5-21-1-2-3-1001".to_string(),
    }
}

const EXPECTED_BACKUP: &str = r"C:\users\alice\appdata\local\routeward\system_settings_backup.json";

#[test]
fn a_backup_file_at_the_expected_place_owned_by_the_user_is_trusted() {
    let user = "S-1-5-21-1-2-3-1001";
    assert!(check_backup_file_facts(&trusted_facts(), EXPECTED_BACKUP, user).is_ok());
    for owner in ["S-1-5-18", "S-1-5-32-544"] {
        let facts = BackupFileFacts {
            owner_sid: owner.to_string(),
            ..trusted_facts()
        };
        assert!(check_backup_file_facts(&facts, EXPECTED_BACKUP, user).is_ok());
    }
}

#[test]
fn a_redirected_linked_foreign_or_oversized_backup_file_is_refused() {
    let user = "S-1-5-21-1-2-3-1001";
    let refused = |facts: BackupFileFacts| {
        assert!(check_backup_file_facts(&facts, EXPECTED_BACKUP, user).is_err());
    };
    // A junction or object-manager redirect on a parent changes the final path.
    refused(BackupFileFacts {
        final_path: r"\\?\C:\Windows\System32\system_settings_backup.json".to_string(),
        ..trusted_facts()
    });
    refused(BackupFileFacts {
        final_path: r"\\?\GLOBALROOT\RPC Control\system_settings_backup.json".to_string(),
        ..trusted_facts()
    });
    refused(BackupFileFacts {
        is_reparse_point: true,
        ..trusted_facts()
    });
    refused(BackupFileFacts {
        is_regular_file: false,
        ..trusted_facts()
    });
    refused(BackupFileFacts {
        size: MAX_BACKUP_FILE_BYTES + 1,
        ..trusted_facts()
    });
    // Owned by another standard user.
    refused(BackupFileFacts {
        owner_sid: "S-1-5-21-1-2-3-1002".to_string(),
        ..trusted_facts()
    });
    refused(BackupFileFacts {
        owner_sid: String::new(),
        ..trusted_facts()
    });
}

#[test]
fn the_read_only_store_serves_the_backup_and_never_writes() {
    let backup = SettingsBackup {
        proxy: Some(ProxyBackup {
            prev_enable: None,
            prev_server: None,
            written_server: SERVER.into(),
        }),
        pac: None,
    };
    let json = serde_json::to_vec(&backup).unwrap();
    let store = ReadOnlyBackupStore::from_trusted_read(Ok(Some(json)), "S-1-5-21-1-2-3-1001");
    assert_eq!(store.load().unwrap(), backup);
    store.save(&SettingsBackup::default()).unwrap();
    assert_eq!(
        store.load().unwrap(),
        backup,
        "save must not change what is served"
    );

    // Missing, refused and garbage input all give the empty (fallback) backup.
    for outcome in [
        Ok(None),
        Err("the file is a reparse point".to_string()),
        Ok(Some(b"{ not json".to_vec())),
    ] {
        let store = ReadOnlyBackupStore::from_trusted_read(outcome, "S-1-5-21-1-2-3-1001");
        assert!(store.load().unwrap().is_empty());
    }
}

#[test]
fn an_untrusted_backup_falls_back_to_switching_off_only_routeward_values() {
    let settings = FakeSettings::default();
    settings.set(VALUE_PROXY_ENABLE, RegValue::Dword(1));
    settings.set(VALUE_PROXY_SERVER, RegValue::Sz(SERVER.into()));
    let store =
        ReadOnlyBackupStore::from_trusted_read(Err("untrusted".to_string()), "S-1-5-21-1-2-3-1001");
    cleanup_user_settings(&settings, &store, ENDPOINT, PAC).unwrap();
    assert_eq!(settings.get(VALUE_PROXY_ENABLE), Some(RegValue::Dword(0)));

    let foreign = FakeSettings::default();
    corporate_proxy(&foreign);
    cleanup_user_settings(&foreign, &store, ENDPOINT, PAC).unwrap();
    assert_eq!(foreign.get(VALUE_PROXY_ENABLE), Some(RegValue::Dword(1)));
}

#[cfg(windows)]
#[test]
fn the_handle_based_reader_refuses_a_redirected_parent_and_reports_a_missing_file() {
    let root = std::fs::canonicalize(std::env::temp_dir())
        .unwrap()
        .join(format!("routeward-secure-read-{}", uuid::Uuid::new_v4()));
    let real = root.join("real");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::write(real.join(BACKUP_FILE_NAME), "{}").unwrap();
    let user = "S-1-5-21-1-2-3-1001";

    let expected = real.join(BACKUP_FILE_NAME);
    // Missing file: not an error.
    let missing = root.join("nothing").join(BACKUP_FILE_NAME);
    assert_eq!(
        super::win32::read_backup_file_securely(&missing, &missing, user),
        Ok(None)
    );
    // Read at the expected place: allowed, unless this host's file owner is not trusted.
    match super::win32::read_backup_file_securely(&expected, &expected, user) {
        Ok(bytes) => assert_eq!(bytes, Some(b"{}".to_vec())),
        Err(reason) => assert!(reason.contains("owned by"), "unexpected refusal: {reason}"),
    }

    // A junction on the parent: the handle ends up somewhere else than expected.
    let link = root.join("link");
    let made = std::process::Command::new(super::super::windows_system_tool_path("cmd.exe"))
        .args(["/C", "mklink", "/J"])
        .arg(&link)
        .arg(&real)
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false);
    if made {
        let through_link = link.join(BACKUP_FILE_NAME);
        let err = super::win32::read_backup_file_securely(&through_link, &through_link, user)
            .unwrap_err();
        assert!(
            err.contains("resolves to") || err.contains("owned by"),
            "{err}"
        );
    }
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn a_read_that_does_not_finish_in_time_is_abandoned_without_blocking() {
    let started = std::time::Instant::now();
    let outcome = run_with_deadline(std::time::Duration::from_millis(50), || {
        std::thread::sleep(std::time::Duration::from_secs(5));
        1
    });
    assert_eq!(outcome, None);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(2),
        "the caller must not wait for the blocked worker"
    );
    assert_eq!(
        run_with_deadline(std::time::Duration::from_secs(5), || 7),
        Some(7)
    );
}

#[cfg(windows)]
#[test]
fn the_link_safe_open_reads_a_normal_key_and_reports_a_missing_one() {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, KEY_QUERY_VALUE};
    // Read-only: HKCU\Software\Microsoft\Windows\CurrentVersion exists and is not a link.
    let found = super::win32::open_key_rejecting_links_for_test(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion",
        KEY_QUERY_VALUE,
    )
    .unwrap();
    assert!(found);
    let missing = super::win32::open_key_rejecting_links_for_test(
        HKEY_CURRENT_USER,
        r"Software\RouteWard-test-absent\Nothing",
        KEY_QUERY_VALUE,
    )
    .unwrap();
    assert!(!missing);
}
