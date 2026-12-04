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

use super::RegValue;

/// Registry value types as stored by Windows (`REG_SZ`, `REG_EXPAND_SZ`, `REG_DWORD`).
const REG_TYPE_SZ: u32 = 1;
const REG_TYPE_EXPAND_SZ: u32 = 2;
pub(super) const REG_TYPE_DWORD: u32 = 4;
/// Size in bytes of a `REG_DWORD` payload.
const DWORD_BYTES: usize = 4;

/// Decodes raw registry data of the given type; `None` for a type the settings never use or a
/// malformed payload. Text is UTF-16 little endian cut at the first NUL.
pub fn decode_reg_data(reg_type: u32, data: &[u8]) -> Option<RegValue> {
    match reg_type {
        REG_TYPE_DWORD => {
            let bytes: [u8; DWORD_BYTES] = data.get(..DWORD_BYTES)?.try_into().ok()?;
            Some(RegValue::Dword(u32::from_le_bytes(bytes)))
        }
        REG_TYPE_SZ | REG_TYPE_EXPAND_SZ => {
            let units: Vec<u16> = data
                .chunks(2)
                .filter(|pair| pair.len() == 2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .take_while(|unit| *unit != 0)
                .collect();
            let text = String::from_utf16_lossy(&units);
            Some(if reg_type == REG_TYPE_EXPAND_SZ {
                RegValue::ExpandSz(text)
            } else {
                RegValue::Sz(text)
            })
        }
        _ => None,
    }
}

/// Encodes a value as the registry type and the raw bytes to store (text gets its NUL
/// terminator).
pub fn encode_reg_data(value: &RegValue) -> (u32, Vec<u8>) {
    let text_bytes = |text: &str| -> Vec<u8> {
        text.encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    match value {
        RegValue::Dword(number) => (REG_TYPE_DWORD, number.to_le_bytes().to_vec()),
        RegValue::Sz(text) => (REG_TYPE_SZ, text_bytes(text)),
        RegValue::ExpandSz(text) => (REG_TYPE_EXPAND_SZ, text_bytes(text)),
    }
}
