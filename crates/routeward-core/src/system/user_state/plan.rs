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
    PacBackup, ProxyBackup, RegAction, RegValue, PROXY_SERVER_PREFIX, VALUE_AUTO_CONFIG_URL,
    VALUE_PROXY_ENABLE, VALUE_PROXY_SERVER,
};

/// Executable names an autostart entry may legitimately point to.
const ROUTEWARD_EXECUTABLE_NAMES: [&str; 2] = ["routeward-desktop.exe", "routeward.exe"];
/// Extension used to find the end of an unquoted executable path.
const EXE_EXTENSION: &str = ".exe";
/// True when a registry text value equals the value RouteWard wrote (ASCII case-insensitive).
fn is_owned_text(current: Option<&RegValue>, written: &str) -> bool {
    current
        .and_then(RegValue::as_text)
        .is_some_and(|text| text.trim().eq_ignore_ascii_case(written.trim()))
}

fn restore_actions(name: &'static str, previous: &Option<RegValue>) -> RegAction {
    match previous {
        Some(value) => RegAction::Write(name, value.clone()),
        None => RegAction::Delete(name),
    }
}

/// Decides what to save when RouteWard is about to enable its system proxy.
///
/// An existing backup is kept while the current server is still RouteWard's (a second enable must
/// never record RouteWard's own value as "previous"). If the current server is not RouteWard's,
/// the settings are snapshotted again so a change made in the meantime is what gets restored. If
/// the current server is already RouteWard's but no backup survives (older version, lost file),
/// the previous state is taken to be "proxy off, no server".
pub fn plan_proxy_backup(
    existing: Option<&ProxyBackup>,
    current_enable: Option<RegValue>,
    current_server: Option<RegValue>,
    new_server: &str,
) -> ProxyBackup {
    if let Some(prior) = existing {
        if is_owned_text(current_server.as_ref(), &prior.written_server) {
            return ProxyBackup {
                written_server: new_server.to_string(),
                ..prior.clone()
            };
        }
    }
    if is_owned_text(current_server.as_ref(), new_server) {
        return ProxyBackup {
            prev_enable: Some(RegValue::Dword(0)),
            prev_server: None,
            written_server: new_server.to_string(),
        };
    }
    ProxyBackup {
        prev_enable: current_enable,
        prev_server: current_server,
        written_server: new_server.to_string(),
    }
}

/// Decides how to give the proxy settings back. `None` means the current server is no longer
/// RouteWard's, so nothing must be touched.
///
/// The server string is restored whenever it is still RouteWard's. The enable switch is restored
/// only while it is still on: if the user switched the proxy off in Windows settings meanwhile,
/// that choice is kept.
pub fn plan_proxy_restore(
    backup: &ProxyBackup,
    current_enable: Option<&RegValue>,
    current_server: Option<&RegValue>,
) -> Option<Vec<RegAction>> {
    if !is_owned_text(current_server, &backup.written_server) {
        return None;
    }
    let mut actions = vec![restore_actions(VALUE_PROXY_SERVER, &backup.prev_server)];
    if current_enable == Some(&RegValue::Dword(1)) {
        actions.push(restore_actions(VALUE_PROXY_ENABLE, &backup.prev_enable));
    }
    Some(actions)
}

/// Fallback when no backup exists (older version, lost file): switch the proxy off, but only if
/// the current server is the one RouteWard would have written for `socks_endpoint`.
pub fn plan_legacy_proxy_disable(
    current_server: Option<&RegValue>,
    socks_endpoint: &str,
) -> Option<Vec<RegAction>> {
    let written = format!("{PROXY_SERVER_PREFIX}{socks_endpoint}");
    is_owned_text(current_server, &written)
        .then(|| vec![RegAction::Write(VALUE_PROXY_ENABLE, RegValue::Dword(0))])
}

/// Decides what to save when RouteWard is about to set its PAC URL (same rules as the proxy).
pub fn plan_pac_backup(
    existing: Option<&PacBackup>,
    current_url: Option<RegValue>,
    new_url: &str,
) -> PacBackup {
    if let Some(prior) = existing {
        if is_owned_text(current_url.as_ref(), &prior.written_url) {
            return PacBackup {
                written_url: new_url.to_string(),
                ..prior.clone()
            };
        }
    }
    if is_owned_text(current_url.as_ref(), new_url) {
        return PacBackup {
            prev_url: None,
            written_url: new_url.to_string(),
        };
    }
    PacBackup {
        prev_url: current_url,
        written_url: new_url.to_string(),
    }
}

/// Decides how to give the PAC URL back; `None` when the current URL is no longer RouteWard's.
pub fn plan_pac_restore(
    backup: &PacBackup,
    current_url: Option<&RegValue>,
) -> Option<Vec<RegAction>> {
    is_owned_text(current_url, &backup.written_url)
        .then(|| vec![restore_actions(VALUE_AUTO_CONFIG_URL, &backup.prev_url)])
}

/// Fallback when no backup exists: delete the PAC URL only if it is RouteWard's `pac_url`.
pub fn plan_legacy_pac_disable(
    current_url: Option<&RegValue>,
    pac_url: &str,
) -> Option<Vec<RegAction>> {
    is_owned_text(current_url, pac_url).then(|| vec![RegAction::Delete(VALUE_AUTO_CONFIG_URL)])
}

/// True when a Run-key command line starts a RouteWard executable.
///
/// Handles a quoted path (`"C:\Program Files\RouteWard\routeward-desktop.exe" --flag`) and an
/// unquoted one; only the file name is compared, so any install location matches.
pub fn autostart_points_to_routeward(command_line: &str) -> bool {
    let trimmed = command_line.trim();
    let executable = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next().unwrap_or("")
    } else {
        let lower = trimmed.to_ascii_lowercase();
        match lower.find(EXE_EXTENSION) {
            Some(idx) => &trimmed[..idx + EXE_EXTENSION.len()],
            None => trimmed,
        }
    };
    let file_name = executable.rsplit(['\\', '/']).next().unwrap_or("");
    ROUTEWARD_EXECUTABLE_NAMES
        .iter()
        .any(|name| file_name.eq_ignore_ascii_case(name))
}
