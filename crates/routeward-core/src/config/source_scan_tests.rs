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

use super::system_constants::EMBEDDED_SYSTEM_CONSTANTS;
use super::*;

/// Returns the production sections (everything before the first `#[cfg(test)]`) of the config
/// module's production files, joined into one string for source scanning.
fn production_source() -> String {
    let sources = [
        ("mod.rs", include_str!("mod.rs")),
        ("profile.rs", include_str!("profile.rs")),
        ("system_constants.rs", include_str!("system_constants.rs")),
    ];
    let mut joined = String::new();
    for (name, source) in sources {
        let production = source
            .split("#[cfg(test)]")
            .next()
            .expect("production section");
        assert!(
            !production.trim().is_empty(),
            "production section of {name} must not be empty"
        );
        joined.push_str(production);
        joined.push('\n');
    }
    assert!(
        joined.contains("fn save_to_path") && joined.contains("fn resolve_unix_passwd_home"),
        "production_source must cover profile.rs and system_constants.rs"
    );
    joined
}

#[test]
fn production_code_never_applies_an_everyone_full_access_dacl() {
    let production = production_source();
    assert!(
        !production.contains("D:(A;;FA;;;WD)"),
        "production code must never apply an Everyone full-access DACL"
    );
}

/// Converts a `snake_case` field name to the `camelCase` key used in the JSON files.
fn snake_to_camel(name: &str) -> String {
    let mut out = String::new();
    let mut upper_next = false;
    for ch in name.chars() {
        if ch == '_' {
            upper_next = true;
        } else if upper_next {
            out.push(ch.to_ascii_uppercase());
            upper_next = false;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Returns `(struct name, camelCase field key)` for every field of the production sections of
/// the config module's production files carrying a serde default function.
fn defaulted_fields_in_source() -> Vec<(String, String)> {
    let production = production_source();
    let mut current_struct = String::new();
    let mut pending_default = false;
    let mut found = Vec::new();
    for line in production.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pub struct ") {
            current_struct = rest
                .split(|c: char| !c.is_alphanumeric() && c != '_')
                .next()
                .unwrap_or_default()
                .to_string();
            pending_default = false;
        } else if trimmed.starts_with("#[serde(default = \"") {
            pending_default = true;
        } else if pending_default {
            if let Some(rest) = trimmed.strip_prefix("pub ") {
                let field = rest.split(':').next().unwrap_or_default().trim();
                found.push((current_struct.clone(), snake_to_camel(field)));
                pending_default = false;
            } else if !trimmed.starts_with("///") && !trimmed.starts_with("#[") {
                pending_default = false;
            }
        }
    }
    found
}

#[test]
fn serde_defaults_match_embedded_system_constants() {
    let full: serde_json::Value =
        serde_json::from_str(EMBEDDED_SYSTEM_CONSTANTS).expect("embedded constants json");
    let expected = serde_json::to_value(SystemConstants::load_embedded().expect("constants"))
        .expect("serialize constants");

    let section_of = |struct_name: &str| -> Option<&'static str> {
        match struct_name {
            "NetworkConstants" => Some("network"),
            "DnsConstants" => Some("dns"),
            "TelemetryConstants" => Some("telemetry"),
            "ProtocolConstants" => Some("protocols"),
            _ => None,
        }
    };

    let mut stripped = full.clone();
    let mut checked = 0usize;
    for (struct_name, key) in defaulted_fields_in_source() {
        let Some(section) = section_of(&struct_name) else {
            continue;
        };
        let section_obj = stripped
            .get_mut(section)
            .and_then(|v| v.as_object_mut())
            .expect("section object");
        assert!(
            section_obj.remove(&key).is_some(),
            "{struct_name}.{key} has a serde default but is absent from system_constants.json"
        );
        checked += 1;
    }
    assert!(
        checked >= 50,
        "expected to exercise the serde defaults of the system constants, got {checked}"
    );

    let from_defaults: SystemConstants =
        serde_json::from_value(stripped).expect("constants deserialize with defaults");
    let actual = serde_json::to_value(from_defaults).expect("serialize defaulted constants");
    let mut drifted = Vec::new();
    for (section, expected_section) in expected.as_object().expect("constants object") {
        for (key, expected_value) in expected_section.as_object().expect("section object") {
            let actual_value = &actual[section][key];
            // The reverse zones are matched as a set of suffixes: the serde default lists
            // them in a different order than the JSON file, which has no behavioural effect.
            let order_free = section == "dns" && key == "defaultPrivateReverseZones";
            let equal = if order_free {
                let sorted = |value: &serde_json::Value| {
                    let mut items: Vec<String> = value
                        .as_array()
                        .expect("array")
                        .iter()
                        .map(|v| v.to_string())
                        .collect();
                    items.sort();
                    items
                };
                sorted(actual_value) == sorted(expected_value)
            } else {
                actual_value == expected_value
            };
            if !equal {
                drifted.push(format!(
                    "{section}.{key}: serde default {actual_value} vs system_constants.json {expected_value}"
                ));
            }
        }
    }
    assert!(
        drifted.is_empty(),
        "serde defaults drifted from configs/system_constants.json: {drifted:#?}"
    );
}

#[test]
fn security_policy_serde_defaults_match_default_impl() {
    let mut value =
        serde_json::to_value(SecurityPolicyConfig::default()).expect("serialize policy");
    let object = value.as_object_mut().expect("policy object");
    let mut removed = 0usize;
    for (struct_name, key) in defaulted_fields_in_source() {
        if struct_name == "SecurityPolicyConfig" {
            assert!(object.remove(&key).is_some(), "missing key {key}");
            removed += 1;
        }
    }
    assert_eq!(removed, 3, "SecurityPolicyConfig serde defaults changed");
    let parsed: SecurityPolicyConfig =
        serde_json::from_value(value).expect("policy deserializes with defaults");
    assert_eq!(parsed, SecurityPolicyConfig::default());
}
