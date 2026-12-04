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

use super::file_backup::backup_error;
use super::*;
use crate::error::{RouteWardError, RouteWardResult, ERR_KEY_SYSTEM_REGISTRY_WRITE};
use std::cell::RefCell;
use std::collections::HashMap;

pub(super) const ENDPOINT: &str = "127.0.0.1:10808";
pub(super) const SERVER: &str = "socks=127.0.0.1:10808";
pub(super) const PAC: &str = "http://127.0.0.1:10811/proxy.pac";
pub(super) const CORP_SERVER: &str = "proxy.corp.example:3128";
pub(super) const CORP_PAC: &str = "http://wpad.corp.example/wpad.dat";

#[derive(Default)]
pub(super) struct FakeSettings {
    pub(super) values: RefCell<HashMap<(RegLocation, String), RegValue>>,
    pub(super) fail_writes: bool,
}

impl FakeSettings {
    pub(super) fn set(&self, name: &str, value: RegValue) {
        self.values
            .borrow_mut()
            .insert((RegLocation::InternetSettings, name.to_string()), value);
    }
    pub(super) fn get(&self, name: &str) -> Option<RegValue> {
        self.values
            .borrow()
            .get(&(RegLocation::InternetSettings, name.to_string()))
            .cloned()
    }
}

impl UserSettingsStore for FakeSettings {
    fn read(&self, location: RegLocation, name: &str) -> RouteWardResult<Option<RegValue>> {
        Ok(self
            .values
            .borrow()
            .get(&(location, name.to_string()))
            .cloned())
    }
    fn write(&self, location: RegLocation, name: &str, value: &RegValue) -> RouteWardResult<()> {
        if self.fail_writes {
            return Err(RouteWardError::SystemError {
                key: ERR_KEY_SYSTEM_REGISTRY_WRITE,
                detail: "denied".into(),
            });
        }
        self.values
            .borrow_mut()
            .insert((location, name.to_string()), value.clone());
        Ok(())
    }
    fn delete(&self, location: RegLocation, name: &str) -> RouteWardResult<()> {
        self.values
            .borrow_mut()
            .remove(&(location, name.to_string()));
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct FakeBackups {
    pub(super) saved: RefCell<SettingsBackup>,
    pub(super) fail: bool,
    pub(super) fail_load: bool,
}

impl BackupStore for FakeBackups {
    fn load(&self) -> RouteWardResult<SettingsBackup> {
        if self.fail_load {
            return Err(backup_error("unreadable".into()));
        }
        Ok(self.saved.borrow().clone())
    }
    fn save(&self, backup: &SettingsBackup) -> RouteWardResult<()> {
        if self.fail {
            return Err(backup_error("disk full".into()));
        }
        *self.saved.borrow_mut() = backup.clone();
        Ok(())
    }
}

pub(super) fn corporate_proxy(settings: &FakeSettings) {
    settings.set(VALUE_PROXY_ENABLE, RegValue::Dword(1));
    settings.set(VALUE_PROXY_SERVER, RegValue::Sz(CORP_SERVER.into()));
}
