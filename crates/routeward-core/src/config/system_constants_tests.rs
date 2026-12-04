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

#[test]
fn resolves_absolute_daemon_and_user_log_directories_from_constants() {
    let constants = SystemConstants::load_embedded().expect("SystemConstants");
    let daemon_log_dir = constants.telemetry.resolve_daemon_log_dir();
    let user_log_dir = constants.telemetry.resolve_user_log_dir();
    let user_webview_dir = constants.telemetry.resolve_user_webview_dir();

    assert!(
        daemon_log_dir.is_absolute(),
        "Daemon log dir must be absolute: {}",
        daemon_log_dir.display()
    );
    assert!(
        user_log_dir.is_absolute(),
        "User log dir must be absolute: {}",
        user_log_dir.display()
    );
    assert!(
        user_webview_dir.is_absolute(),
        "User WebView dir must be absolute: {}",
        user_webview_dir.display()
    );

    #[cfg(windows)]
    {
        assert!(daemon_log_dir
            .to_string_lossy()
            .ends_with(r"RouteWard\logs"));
        assert!(user_log_dir.to_string_lossy().ends_with(r"RouteWard\logs"));
        assert!(user_webview_dir
            .to_string_lossy()
            .ends_with(r"RouteWard\WebView2"));
        assert_ne!(daemon_log_dir, user_log_dir);
        assert_ne!(daemon_log_dir, user_webview_dir);
    }
    #[cfg(not(windows))]
    {
        assert_eq!(
            daemon_log_dir,
            std::path::PathBuf::from("/var/log/routeward")
        );
        assert!(user_log_dir.to_string_lossy().ends_with("routeward/logs"));
        assert!(user_webview_dir
            .to_string_lossy()
            .ends_with("routeward/webview"));
    }
}
