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

use super::reg_data::REG_TYPE_DWORD;
use super::test_support::*;
use super::*;
use crate::error::ERR_KEY_SYSTEM_BACKUP_FAILED;
use std::path::PathBuf;

#[test]
fn enable_then_disable_restores_the_corporate_proxy_exactly() {
    let settings = FakeSettings::default();
    let backups = FakeBackups::default();
    corporate_proxy(&settings);

    enable_proxy(&settings, &backups, ENDPOINT).unwrap();
    assert_eq!(
        settings.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz(SERVER.into()))
    );
    assert_eq!(settings.get(VALUE_PROXY_ENABLE), Some(RegValue::Dword(1)));

    assert!(disable_proxy(&settings, &backups, ENDPOINT).unwrap());
    assert_eq!(
        settings.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz(CORP_SERVER.into()))
    );
    assert_eq!(settings.get(VALUE_PROXY_ENABLE), Some(RegValue::Dword(1)));
    assert!(backups.load().unwrap().is_empty());
}

#[test]
fn enable_then_disable_on_a_clean_profile_removes_the_server_and_switch() {
    let settings = FakeSettings::default();
    let backups = FakeBackups::default();
    enable_proxy(&settings, &backups, ENDPOINT).unwrap();
    assert!(disable_proxy(&settings, &backups, ENDPOINT).unwrap());
    assert_eq!(settings.get(VALUE_PROXY_SERVER), None);
    assert_eq!(settings.get(VALUE_PROXY_ENABLE), None);
}

#[test]
fn second_enable_keeps_the_first_snapshot() {
    let settings = FakeSettings::default();
    let backups = FakeBackups::default();
    corporate_proxy(&settings);
    enable_proxy(&settings, &backups, ENDPOINT).unwrap();
    enable_proxy(&settings, &backups, ENDPOINT).unwrap();
    disable_proxy(&settings, &backups, ENDPOINT).unwrap();
    assert_eq!(
        settings.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz(CORP_SERVER.into()))
    );
}

#[test]
fn disable_leaves_a_server_the_user_changed_meanwhile() {
    let settings = FakeSettings::default();
    let backups = FakeBackups::default();
    corporate_proxy(&settings);
    enable_proxy(&settings, &backups, ENDPOINT).unwrap();
    settings.set(
        VALUE_PROXY_SERVER,
        RegValue::Sz("other.example:8080".into()),
    );

    assert!(!disable_proxy(&settings, &backups, ENDPOINT).unwrap());
    assert_eq!(
        settings.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz("other.example:8080".into()))
    );
    assert_eq!(settings.get(VALUE_PROXY_ENABLE), Some(RegValue::Dword(1)));
    assert!(
        backups.load().unwrap().proxy.is_none(),
        "a stale backup must be dropped"
    );
}

#[test]
fn disable_keeps_a_proxy_switch_the_user_turned_off() {
    let settings = FakeSettings::default();
    let backups = FakeBackups::default();
    corporate_proxy(&settings);
    enable_proxy(&settings, &backups, ENDPOINT).unwrap();
    settings.set(VALUE_PROXY_ENABLE, RegValue::Dword(0));

    assert!(disable_proxy(&settings, &backups, ENDPOINT).unwrap());
    assert_eq!(
        settings.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz(CORP_SERVER.into()))
    );
    assert_eq!(settings.get(VALUE_PROXY_ENABLE), Some(RegValue::Dword(0)));
}

#[test]
fn enable_after_the_user_changed_the_proxy_snapshots_the_new_values() {
    let settings = FakeSettings::default();
    let backups = FakeBackups::default();
    corporate_proxy(&settings);
    enable_proxy(&settings, &backups, ENDPOINT).unwrap();
    settings.set(
        VALUE_PROXY_SERVER,
        RegValue::Sz("other.example:8080".into()),
    );
    enable_proxy(&settings, &backups, ENDPOINT).unwrap();
    disable_proxy(&settings, &backups, ENDPOINT).unwrap();
    assert_eq!(
        settings.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz("other.example:8080".into()))
    );
}

#[test]
fn enable_with_a_failing_backup_leaves_the_registry_untouched() {
    let settings = FakeSettings::default();
    let backups = FakeBackups {
        fail: true,
        ..FakeBackups::default()
    };
    corporate_proxy(&settings);
    let err = enable_proxy(&settings, &backups, ENDPOINT).unwrap_err();
    assert_eq!(err.i18n_key(), ERR_KEY_SYSTEM_BACKUP_FAILED);
    assert_eq!(
        settings.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz(CORP_SERVER.into()))
    );
}

#[test]
fn legacy_disable_without_a_backup_only_switches_off_a_routeward_server() {
    let settings = FakeSettings::default();
    let backups = FakeBackups::default();
    settings.set(VALUE_PROXY_ENABLE, RegValue::Dword(1));
    settings.set(VALUE_PROXY_SERVER, RegValue::Sz(SERVER.into()));
    assert!(disable_proxy(&settings, &backups, ENDPOINT).unwrap());
    assert_eq!(settings.get(VALUE_PROXY_ENABLE), Some(RegValue::Dword(0)));

    corporate_proxy(&settings);
    assert!(!disable_proxy(&settings, &backups, ENDPOINT).unwrap());
    assert_eq!(settings.get(VALUE_PROXY_ENABLE), Some(RegValue::Dword(1)));
}

#[test]
fn enable_when_routeward_server_is_already_set_and_no_backup_restores_to_off() {
    let settings = FakeSettings::default();
    let backups = FakeBackups::default();
    settings.set(VALUE_PROXY_ENABLE, RegValue::Dword(1));
    settings.set(VALUE_PROXY_SERVER, RegValue::Sz(SERVER.into()));
    enable_proxy(&settings, &backups, ENDPOINT).unwrap();
    disable_proxy(&settings, &backups, ENDPOINT).unwrap();
    assert_eq!(settings.get(VALUE_PROXY_SERVER), None);
    assert_eq!(settings.get(VALUE_PROXY_ENABLE), Some(RegValue::Dword(0)));
}

#[test]
fn pac_round_trip_restores_the_previous_url_or_removes_it() {
    let settings = FakeSettings::default();
    let backups = FakeBackups::default();
    settings.set(VALUE_AUTO_CONFIG_URL, RegValue::Sz(CORP_PAC.into()));
    enable_pac(&settings, &backups, PAC).unwrap();
    assert_eq!(
        settings.get(VALUE_AUTO_CONFIG_URL),
        Some(RegValue::Sz(PAC.into()))
    );
    assert!(disable_pac(&settings, &backups, PAC).unwrap());
    assert_eq!(
        settings.get(VALUE_AUTO_CONFIG_URL),
        Some(RegValue::Sz(CORP_PAC.into()))
    );

    let clean = FakeSettings::default();
    enable_pac(&clean, &backups, PAC).unwrap();
    assert!(disable_pac(&clean, &backups, PAC).unwrap());
    assert_eq!(clean.get(VALUE_AUTO_CONFIG_URL), None);
}

#[test]
fn pac_disable_is_case_insensitive_and_leaves_foreign_urls() {
    let settings = FakeSettings::default();
    let backups = FakeBackups::default();
    enable_pac(&settings, &backups, PAC).unwrap();
    settings.set(VALUE_AUTO_CONFIG_URL, RegValue::Sz(CORP_PAC.into()));
    assert!(!disable_pac(&settings, &backups, PAC).unwrap());
    assert_eq!(
        settings.get(VALUE_AUTO_CONFIG_URL),
        Some(RegValue::Sz(CORP_PAC.into()))
    );

    let legacy = FakeSettings::default();
    legacy.set(
        VALUE_AUTO_CONFIG_URL,
        RegValue::Sz("HTTP://127.0.0.1:10811/PROXY.PAC".into()),
    );
    assert!(disable_pac(&legacy, &FakeBackups::default(), PAC).unwrap());
    assert_eq!(legacy.get(VALUE_AUTO_CONFIG_URL), None);
}

#[test]
fn cleanup_user_is_idempotent_and_removes_only_routeward_autostart() {
    let settings = FakeSettings::default();
    let backups = FakeBackups::default();
    corporate_proxy(&settings);
    enable_proxy(&settings, &backups, ENDPOINT).unwrap();
    enable_pac(&settings, &backups, PAC).unwrap();
    settings.values.borrow_mut().insert(
        (RegLocation::Run, VALUE_AUTOSTART.to_string()),
        RegValue::Sz(r#""C:\Program Files\RouteWard\routeward-desktop.exe""#.into()),
    );

    let first = cleanup_user_settings(&settings, &backups, ENDPOINT, PAC).unwrap();
    assert_eq!(
        first,
        UserCleanupReport {
            proxy_restored: true,
            pac_restored: true,
            autostart_removed: true
        }
    );
    assert_eq!(
        settings.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz(CORP_SERVER.into()))
    );
    assert_eq!(settings.get(VALUE_AUTO_CONFIG_URL), None);
    let second = cleanup_user_settings(&settings, &backups, ENDPOINT, PAC).unwrap();
    assert_eq!(second, UserCleanupReport::default());

    settings.values.borrow_mut().insert(
        (RegLocation::Run, VALUE_AUTOSTART.to_string()),
        RegValue::Sz(r#""C:\Tools\other.exe""#.into()),
    );
    assert!(!remove_owned_autostart(&settings).unwrap());
}

#[test]
fn autostart_matching_handles_quoting_and_foreign_binaries() {
    assert!(autostart_points_to_routeward(
        r#""C:\Program Files\RouteWard\routeward-desktop.exe""#
    ));
    assert!(autostart_points_to_routeward(
        r#""C:\Program Files\RouteWard\routeward-desktop.exe" --minimized"#
    ));
    assert!(autostart_points_to_routeward(
        r"C:\Tools\ROUTEWARD-DESKTOP.EXE /silent"
    ));
    assert!(!autostart_points_to_routeward(r#""C:\Tools\evil.exe""#));
    assert!(!autostart_points_to_routeward(
        r#""C:\Tools\evil.exe" routeward-desktop.exe"#
    ));
    assert!(!autostart_points_to_routeward(""));
}

#[test]
fn backup_file_round_trips_and_an_empty_backup_deletes_the_file() {
    let dir = std::env::temp_dir().join(format!("routeward-backup-test-{}", uuid::Uuid::new_v4()));
    let store = FileBackupStore::new(dir.join("nested").join(BACKUP_FILE_NAME));
    assert!(store.load().unwrap().is_empty());

    let backup = SettingsBackup {
        proxy: Some(ProxyBackup {
            prev_enable: Some(RegValue::Dword(1)),
            prev_server: Some(RegValue::Sz(CORP_SERVER.into())),
            written_server: SERVER.into(),
        }),
        pac: None,
    };
    store.save(&backup).unwrap();
    assert_eq!(store.load().unwrap(), backup);

    store.save(&SettingsBackup::default()).unwrap();
    assert!(!store.path().exists());
    store.save(&SettingsBackup::default()).unwrap();

    let _ = std::fs::remove_dir_all(&dir);
}

fn scratch_store(tag: &str) -> (PathBuf, FileBackupStore) {
    let dir = std::env::temp_dir().join(format!("routeward-backup-{tag}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = FileBackupStore::new(dir.join(BACKUP_FILE_NAME));
    (dir, store)
}

#[test]
fn an_unparsable_backup_is_set_aside_and_fails_the_enable_without_touching_the_registry() {
    let (dir, store) = scratch_store("corrupt");
    std::fs::write(store.path(), "{ not json").unwrap();
    let settings = FakeSettings::default();
    corporate_proxy(&settings);

    let err = enable_proxy(&settings, &store, ENDPOINT).unwrap_err();
    assert_eq!(err.i18n_key(), ERR_KEY_SYSTEM_BACKUP_FAILED);
    assert_eq!(
        settings.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz(CORP_SERVER.into())),
        "the registry must not change"
    );
    assert!(!store.path().exists(), "the bad file must be moved away");
    let quarantined = store.path().with_extension("json.bad");
    assert_eq!(std::fs::read_to_string(&quarantined).unwrap(), "{ not json");

    // The next attempt starts from an empty backup and succeeds.
    enable_proxy(&settings, &store, ENDPOINT).unwrap();
    assert!(quarantined.exists(), "the .bad file is kept");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_backup_that_cannot_be_read_fails_instead_of_counting_as_empty() {
    let (dir, store) = scratch_store("unreadable");
    // A directory under the file name: not NotFound, but not readable as a file either.
    std::fs::create_dir_all(store.path()).unwrap();
    let err = store.load().unwrap_err();
    assert_eq!(err.i18n_key(), ERR_KEY_SYSTEM_BACKUP_FAILED);

    let settings = FakeSettings::default();
    let err = enable_proxy(&settings, &store, ENDPOINT).unwrap_err();
    assert_eq!(err.i18n_key(), ERR_KEY_SYSTEM_BACKUP_FAILED);
    assert_eq!(settings.get(VALUE_PROXY_SERVER), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_failing_load_stops_every_flow_before_any_registry_change() {
    let settings = FakeSettings::default();
    corporate_proxy(&settings);
    let backups = FakeBackups {
        fail_load: true,
        ..FakeBackups::default()
    };
    assert!(enable_proxy(&settings, &backups, ENDPOINT).is_err());
    assert!(enable_pac(&settings, &backups, PAC).is_err());
    assert!(disable_proxy(&settings, &backups, ENDPOINT).is_err());
    assert!(disable_pac(&settings, &backups, PAC).is_err());
    assert_eq!(
        settings.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz(CORP_SERVER.into()))
    );
    assert_eq!(settings.get(VALUE_AUTO_CONFIG_URL), None);
}

#[test]
fn non_ascii_values_survive_the_registry_encoding_the_store_and_the_backup_file() {
    const IDN_SERVER: &str = "proxy.b\u{fc}cher.example:3128";
    const ACCENTED_PAC: &str = "http://wpad.caf\u{e9}.example/wpad.dat";
    for value in [
        RegValue::Sz(IDN_SERVER.into()),
        RegValue::ExpandSz("%USERPROFILE%\\\u{65e5}\u{672c}\u{8a9e}".into()),
        RegValue::Dword(0xDEAD_BEEF),
    ] {
        let (reg_type, bytes) = encode_reg_data(&value);
        assert_eq!(decode_reg_data(reg_type, &bytes), Some(value));
    }
    assert_eq!(
        decode_reg_data(3, &[0, 1]),
        None,
        "REG_BINARY is not supported"
    );
    assert_eq!(decode_reg_data(REG_TYPE_DWORD, &[1, 2]), None);
    // Text stops at the first NUL, whatever follows it.
    let (reg_type, mut bytes) = encode_reg_data(&RegValue::Sz("ab".into()));
    bytes.extend_from_slice(&[b'z', 0]);
    assert_eq!(
        decode_reg_data(reg_type, &bytes),
        Some(RegValue::Sz("ab".into()))
    );

    // Through the store abstraction and a file backup: enable, then restore, byte for byte.
    let (dir, store) = scratch_store("unicode");
    let settings = FakeSettings::default();
    settings.set(VALUE_PROXY_ENABLE, RegValue::Dword(1));
    settings.set(VALUE_PROXY_SERVER, RegValue::Sz(IDN_SERVER.into()));
    settings.set(VALUE_AUTO_CONFIG_URL, RegValue::Sz(ACCENTED_PAC.into()));
    enable_proxy(&settings, &store, ENDPOINT).unwrap();
    enable_pac(&settings, &store, PAC).unwrap();
    cleanup_user_settings(&settings, &store, ENDPOINT, PAC).unwrap();
    assert_eq!(
        settings.get(VALUE_PROXY_SERVER),
        Some(RegValue::Sz(IDN_SERVER.into()))
    );
    assert_eq!(
        settings.get(VALUE_AUTO_CONFIG_URL),
        Some(RegValue::Sz(ACCENTED_PAC.into()))
    );
    let _ = std::fs::remove_dir_all(&dir);
}
