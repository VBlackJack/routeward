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
    check_backup_file_facts, decode_reg_data, encode_reg_data, BackupFileFacts, RegLocation,
    RegValue, UserSettingsStore, MAX_BACKUP_FILE_BYTES,
};
use crate::error::{RouteWardError, RouteWardResult, ERR_KEY_SYSTEM_REGISTRY_WRITE};
use std::path::{Path, PathBuf};
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS,
    KEY_ENUMERATE_SUB_KEYS, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE,
    REG_OPTION_OPEN_LINK,
};

/// Registry hive a [`Win32RegistryStore`] works in.
#[cfg(windows)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryRoot {
    /// `HKEY_CURRENT_USER` of the calling process.
    CurrentUser,
    /// The loaded hive of another user, `HKEY_USERS\<SID>`.
    LoadedUser(String),
}

/// [`UserSettingsStore`] on the Win32 registry API: values are exchanged as raw UTF-16 data.
#[cfg(windows)]
pub struct Win32RegistryStore {
    root: RegistryRoot,
}

const SUBKEY_INTERNET_SETTINGS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
const SUBKEY_RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const SUBKEY_PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const VALUE_PROFILE_IMAGE_PATH: &str = "ProfileImagePath";
/// Capacity (UTF-16 units) for a key name; SID key names are far shorter.
const KEY_NAME_CAPACITY: usize = 256;
/// Attempts to read a value that grows between the size query and the read.
const READ_ATTEMPTS: usize = 4;
/// Capacity (UTF-16 units) for an expanded profile path.
const EXPANDED_PATH_CAPACITY: usize = 4096;

pub(crate) fn registry_error(detail: String) -> RouteWardError {
    RouteWardError::SystemError {
        key: ERR_KEY_SYSTEM_REGISTRY_WRITE,
        detail,
    }
}

pub(crate) fn to_wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Closes the key on drop.
pub(crate) struct OpenKey(pub(crate) HKEY);

impl Drop for OpenKey {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by this module and is closed exactly once.
        unsafe { RegCloseKey(self.0) };
    }
}

/// Value only a registry symbolic link key has (type `REG_LINK`).
const LINK_TARGET_VALUE: &str = "SymbolicLinkValue";

/// True when this key, opened without following links, is itself a registry symbolic link.
fn is_registry_link(key: &OpenKey) -> RouteWardResult<bool> {
    let wide_name = to_wide(LINK_TARGET_VALUE);
    let mut reg_type = 0u32;
    let mut size = 0u32;
    // SAFETY: a null data pointer asks only for the type and the size.
    let status = unsafe {
        RegQueryValueExW(
            key.0,
            wide_name.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    match status {
        ERROR_FILE_NOT_FOUND => Ok(false),
        ERROR_SUCCESS | ERROR_MORE_DATA => Ok(true),
        other => Err(registry_error(format!(
            "cannot tell whether a registry key is a link: error {other}"
        ))),
    }
}

/// Opens `hive\subkey` one component at a time without following registry symbolic links and
/// fails when any component is a link: in another user's hive, a link planted by that user
/// could send a SYSTEM write to a key of the machine. `Ok(None)`: a component does not exist.
pub(crate) fn open_key_rejecting_links(
    hive: HKEY,
    subkey: &str,
    access: u32,
) -> RouteWardResult<Option<OpenKey>> {
    let parts: Vec<&str> = subkey.split('\\').filter(|part| !part.is_empty()).collect();
    let mut current: Option<OpenKey> = None;
    let mut parent = hive;
    for (index, part) in parts.iter().enumerate() {
        let wanted = if index + 1 == parts.len() {
            access | KEY_QUERY_VALUE
        } else {
            KEY_QUERY_VALUE
        };
        let wide = to_wide(part);
        let mut handle: HKEY = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated and `handle` is a valid out pointer.
        let status = unsafe {
            RegOpenKeyExW(
                parent,
                wide.as_ptr(),
                REG_OPTION_OPEN_LINK,
                wanted,
                &mut handle,
            )
        };
        match status {
            ERROR_SUCCESS => {}
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(None),
            other => {
                return Err(registry_error(format!(
                    "cannot open registry key {subkey}: error {other}"
                )))
            }
        }
        let key = OpenKey(handle);
        if is_registry_link(&key)? {
            return Err(registry_error(format!(
                "refusing registry key {subkey}: {part} is a symbolic link"
            )));
        }
        parent = key.0;
        current = Some(key);
    }
    Ok(current)
}

/// Test hook: whether the link-safe open finds the key.
#[cfg(test)]
pub(super) fn open_key_rejecting_links_for_test(
    hive: HKEY,
    subkey: &str,
    access: u32,
) -> RouteWardResult<bool> {
    Ok(open_key_rejecting_links(hive, subkey, access)?.is_some())
}

/// Opens `hive\subkey`; `Ok(None)` when it does not exist.
fn open_key(hive: HKEY, subkey: &str, access: u32) -> RouteWardResult<Option<OpenKey>> {
    let wide = to_wide(subkey);
    let mut handle: HKEY = std::ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated and `handle` is a valid out pointer.
    let status = unsafe { RegOpenKeyExW(hive, wide.as_ptr(), 0, access, &mut handle) };
    match status {
        ERROR_SUCCESS => Ok(Some(OpenKey(handle))),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
        other => Err(registry_error(format!(
            "cannot open registry key {subkey}: error {other}"
        ))),
    }
}

pub(crate) fn read_raw(key: &OpenKey, name: &str) -> RouteWardResult<Option<(u32, Vec<u8>)>> {
    let wide_name = to_wide(name);
    for _ in 0..READ_ATTEMPTS {
        let mut reg_type = 0u32;
        let mut size = 0u32;
        // SAFETY: a null data pointer asks only for the type and the size.
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        match status {
            ERROR_SUCCESS => {}
            ERROR_FILE_NOT_FOUND => return Ok(None),
            other => {
                return Err(registry_error(format!(
                    "cannot query registry value {name}: error {other}"
                )))
            }
        }
        let mut buffer = vec![0u8; size as usize];
        let mut read = size;
        // SAFETY: `buffer` holds `read` writable bytes.
        let status = unsafe {
            RegQueryValueExW(
                key.0,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                buffer.as_mut_ptr(),
                &mut read,
            )
        };
        match status {
            ERROR_SUCCESS => {
                buffer.truncate(read as usize);
                return Ok(Some((reg_type, buffer)));
            }
            // The value grew between the two calls: query the size again.
            ERROR_MORE_DATA => continue,
            ERROR_FILE_NOT_FOUND => return Ok(None),
            other => {
                return Err(registry_error(format!(
                    "cannot read registry value {name}: error {other}"
                )))
            }
        }
    }
    Err(registry_error(format!(
        "registry value {name} kept changing while it was read"
    )))
}

impl Win32RegistryStore {
    pub fn current_user() -> Self {
        Self {
            root: RegistryRoot::CurrentUser,
        }
    }

    /// Store on the loaded hive of the user with this SID (`HKEY_USERS\<SID>`).
    pub fn loaded_user(sid: &str) -> Self {
        Self {
            root: RegistryRoot::LoadedUser(sid.to_string()),
        }
    }

    /// Opens the key of `location`. Another user's hive is opened link-safe and is never
    /// created: when the key is absent there is nothing of RouteWard's to restore.
    fn open_location(
        &self,
        location: RegLocation,
        access: u32,
    ) -> RouteWardResult<Option<OpenKey>> {
        let (hive, subkey) = self.hive_and_subkey(location);
        match self.root {
            RegistryRoot::CurrentUser => open_key(hive, &subkey, access),
            RegistryRoot::LoadedUser(_) => open_key_rejecting_links(hive, &subkey, access),
        }
    }

    fn hive_and_subkey(&self, location: RegLocation) -> (HKEY, String) {
        let relative = match location {
            RegLocation::InternetSettings => SUBKEY_INTERNET_SETTINGS,
            RegLocation::Run => SUBKEY_RUN,
        };
        match &self.root {
            RegistryRoot::CurrentUser => (HKEY_CURRENT_USER, relative.to_string()),
            RegistryRoot::LoadedUser(sid) => (HKEY_USERS, format!(r"{sid}\{relative}")),
        }
    }
}

impl UserSettingsStore for Win32RegistryStore {
    fn read(&self, location: RegLocation, name: &str) -> RouteWardResult<Option<RegValue>> {
        let Some(key) = self.open_location(location, KEY_QUERY_VALUE)? else {
            return Ok(None);
        };
        Ok(read_raw(&key, name)?.and_then(|(reg_type, data)| decode_reg_data(reg_type, &data)))
    }

    fn write(&self, location: RegLocation, name: &str, value: &RegValue) -> RouteWardResult<()> {
        let key = match self.root {
            RegistryRoot::CurrentUser => {
                let (hive, subkey) = self.hive_and_subkey(location);
                let wide_subkey = to_wide(&subkey);
                let mut handle: HKEY = std::ptr::null_mut();
                // SAFETY: `wide_subkey` is NUL-terminated; the optional pointers are null.
                let status = unsafe {
                    RegCreateKeyExW(
                        hive,
                        wide_subkey.as_ptr(),
                        0,
                        std::ptr::null(),
                        REG_OPTION_NON_VOLATILE,
                        KEY_SET_VALUE,
                        std::ptr::null(),
                        &mut handle,
                        std::ptr::null_mut(),
                    )
                };
                if status != ERROR_SUCCESS {
                    return Err(registry_error(format!(
                        "cannot open registry key {subkey} for writing: error {status}"
                    )));
                }
                OpenKey(handle)
            }
            RegistryRoot::LoadedUser(_) => {
                let Some(key) = self.open_location(location, KEY_SET_VALUE)? else {
                    // No key, so none of RouteWard's values to restore: create nothing.
                    return Ok(());
                };
                key
            }
        };
        let (reg_type, data) = encode_reg_data(value);
        let wide_name = to_wide(name);
        // SAFETY: `data` is a valid buffer of `data.len()` bytes.
        let status = unsafe {
            RegSetValueExW(
                key.0,
                wide_name.as_ptr(),
                0,
                reg_type,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(registry_error(format!(
                "cannot write registry value {name}: error {status}"
            )));
        }
        Ok(())
    }

    fn delete(&self, location: RegLocation, name: &str) -> RouteWardResult<()> {
        let Some(key) = self.open_location(location, KEY_SET_VALUE)? else {
            return Ok(());
        };
        let wide_name = to_wide(name);
        // SAFETY: `wide_name` is NUL-terminated.
        let status = unsafe { RegDeleteValueW(key.0, wide_name.as_ptr()) };
        match status {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
            other => Err(registry_error(format!(
                "cannot delete registry value {name}: error {other}"
            ))),
        }
    }
}

/// Key names under `HKEY_USERS`, i.e. the hives currently loaded.
pub(super) fn loaded_hive_names() -> RouteWardResult<Vec<String>> {
    let Some(users) = open_key(HKEY_USERS, "", KEY_ENUMERATE_SUB_KEYS)? else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    for index in 0u32.. {
        let mut buffer = [0u16; KEY_NAME_CAPACITY];
        let mut length = buffer.len() as u32;
        // SAFETY: `buffer` has `length` writable UTF-16 units; the optional pointers are null.
        let status = unsafe {
            RegEnumKeyExW(
                users.0,
                index,
                buffer.as_mut_ptr(),
                &mut length,
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        match status {
            ERROR_SUCCESS => {
                names.push(String::from_utf16_lossy(&buffer[..length as usize]));
            }
            ERROR_NO_MORE_ITEMS => break,
            // A name longer than the buffer cannot be a SID: skip it.
            ERROR_MORE_DATA => {}
            other => {
                return Err(registry_error(format!(
                    "cannot list loaded user hives: error {other}"
                )))
            }
        }
    }
    Ok(names)
}

/// Reads a user's backup file through a handle opened without following a final reparse point,
/// then checks what the handle really is (see [`check_backup_file_facts`]). `Ok(None)`: the
/// file does not exist. Creates, renames and deletes nothing.
pub(super) fn read_backup_file_securely(
    path: &Path,
    expected_path: &Path,
    user_sid: &str,
) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{
        GetLastError, LocalFree, GENERIC_READ, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSID};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, GetFileType, GetFinalPathNameByHandleW,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_TYPE_DISK, OPEN_EXISTING, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT, VOLUME_NAME_DOS,
    };

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is NUL-terminated; the optional pointers are null.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: reads the calling thread's last error.
        let code = unsafe { GetLastError() };
        return if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
            Ok(None)
        } else {
            Err(format!("cannot open the file: error {code}"))
        };
    }
    // SAFETY: `handle` is a valid, owned file handle; `File` closes it on drop.
    let file = unsafe { std::fs::File::from_raw_handle(handle) };

    // An object-manager symbolic link could have led to a pipe or a device: refuse anything
    // that is not a disk file before asking it anything else.
    // SAFETY: `handle` is a valid open handle.
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
        return Err("the path does not lead to a disk file".to_string());
    }

    // SAFETY: `info` is a valid out structure for this handle.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0 {
        return Err("cannot query the file information".to_string());
    }
    let attributes = info.dwFileAttributes;

    let mut path_buffer = vec![0u16; EXPANDED_PATH_CAPACITY];
    // SAFETY: `path_buffer` holds `len` writable UTF-16 units.
    let written = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            path_buffer.as_mut_ptr(),
            path_buffer.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS,
        )
    } as usize;
    if written == 0 || written >= path_buffer.len() {
        return Err("cannot resolve the final path of the file".to_string());
    }
    let final_path = String::from_utf16_lossy(&path_buffer[..written]);

    let mut owner: PSID = std::ptr::null_mut();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: out pointers are valid; the descriptor is freed below.
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(format!("cannot read the file owner: error {status}"));
    }
    if owner.is_null() {
        // SAFETY: the call succeeded, so the descriptor was allocated by it.
        unsafe { LocalFree(descriptor) };
        return Err("the file has no owner".to_string());
    }
    // SAFETY: `owner` points into `descriptor`, which is still alive.
    let owner_sid = unsafe { crate::config::security::sid_to_string(owner) }.unwrap_or_default();
    // SAFETY: allocated by `GetSecurityInfo`.
    unsafe { LocalFree(descriptor) };

    let facts = BackupFileFacts {
        final_path,
        is_reparse_point: attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0,
        is_regular_file: attributes & FILE_ATTRIBUTE_DIRECTORY == 0,
        size: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
        owner_sid,
    };
    check_backup_file_facts(&facts, &expected_path.to_string_lossy(), user_sid)?;

    let mut bytes = Vec::new();
    (&file)
        .take(MAX_BACKUP_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("cannot read the file: {err}"))?;
    if bytes.len() as u64 > MAX_BACKUP_FILE_BYTES {
        return Err(format!(
            "the file is larger than {MAX_BACKUP_FILE_BYTES} bytes"
        ));
    }
    Ok(Some(bytes))
}

/// Profile directory of the user with this SID, from the ProfileList of the machine.
pub(super) fn profile_dir(sid: &str) -> RouteWardResult<Option<PathBuf>> {
    let subkey = format!(r"{SUBKEY_PROFILE_LIST}\{sid}");
    let Some(key) = open_key(HKEY_LOCAL_MACHINE, &subkey, KEY_QUERY_VALUE)? else {
        return Ok(None);
    };
    let Some((reg_type, data)) = read_raw(&key, VALUE_PROFILE_IMAGE_PATH)? else {
        return Ok(None);
    };
    let text = match decode_reg_data(reg_type, &data) {
        Some(RegValue::Sz(text)) => text,
        Some(RegValue::ExpandSz(text)) => expand_environment(&text)?,
        _ => return Ok(None),
    };
    let path = PathBuf::from(text);
    Ok(path.is_absolute().then_some(path))
}

fn expand_environment(text: &str) -> RouteWardResult<String> {
    let wide = to_wide(text);
    let mut buffer = vec![0u16; EXPANDED_PATH_CAPACITY];
    // SAFETY: `wide` is NUL-terminated and `buffer` holds `buffer.len()` writable units.
    let needed = unsafe {
        ExpandEnvironmentStringsW(wide.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32)
    } as usize;
    if needed == 0 || needed > buffer.len() {
        return Err(registry_error(format!("cannot expand the path {text}")));
    }
    // `needed` counts the terminating NUL.
    Ok(String::from_utf16_lossy(&buffer[..needed - 1]))
}
