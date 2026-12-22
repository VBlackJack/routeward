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

import { UI_CONFIG } from '../config/constants';
import { FriendlyAppInfo, getFriendlyAppName, Translate } from './friendly';

/** Descriptive labels of Windows components, translated; product names stay as they are. */
const DESCRIPTIVE_PROGRAM_KEYS: Record<string, string> = {
  'svchost.exe': 'programs.known.windows_system',
  'compattelrunner.exe': 'programs.known.windows_telemetry',
  diagtrack: 'programs.known.windows_diagnostics'
};

/** True when the daemon could not tell which program opened a connection. */
export function isUnidentifiedProgram(
  processName: string,
  processPath?: string
): boolean {
  const name = processName.trim().toLowerCase();
  return (
    name === '' ||
    UI_CONFIG.UNIDENTIFIED_PROCESS_NAMES.includes(name) ||
    (processPath ?? '').toLowerCase().startsWith(UI_CONFIG.PID_PATH_PREFIX)
  );
}

/** Name shown for a program: a plain label instead of `unknown`, `system` or `pid:N`. */
export function getProgramName(
  processName: string,
  processPath: string | undefined,
  t: Translate
): FriendlyAppInfo {
  if (!isUnidentifiedProgram(processName, processPath)) {
    const friendly = getFriendlyAppName(processName);
    const key = DESCRIPTIVE_PROGRAM_KEYS[processName.trim().toLowerCase()];
    return key ? { ...friendly, displayName: t(key) } : friendly;
  }
  const system =
    (processPath ?? '').toLowerCase() === UI_CONFIG.WINDOWS_SYSTEM_PROCESS_PATH;
  return {
    displayName: t(
      system ? 'programs.unidentified.system_name' : 'programs.unidentified.name'
    ),
    technicalName: null
  };
}

/** Executable label of technical screens: the raw process name, unless it identifies nothing. */
export function getExecutableLabel(
  processName: string,
  processPath: string | undefined,
  t: Translate
): string {
  return isUnidentifiedProgram(processName, processPath)
    ? getProgramName(processName, processPath, t).displayName
    : processName;
}
