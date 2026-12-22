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

import { describe, expect, it } from 'vitest';
import { getExecutableLabel, getProgramName, isUnidentifiedProgram } from './programIdentity';

const t = (key: string) => key;

describe('unidentified programs', () => {
  it('recognises the daemon placeholders and process-number paths', () => {
    expect(isUnidentifiedProgram('unknown')).toBe(true);
    expect(isUnidentifiedProgram('System', 'pid:4')).toBe(true);
    expect(isUnidentifiedProgram('  ')).toBe(true);
    expect(isUnidentifiedProgram('tool.exe', 'pid:812')).toBe(true);
    expect(isUnidentifiedProgram('curl.exe', 'C:\\curl.exe')).toBe(false);
  });

  it('gives them one plain name, with the Windows kernel apart', () => {
    expect(getProgramName('unknown', 'unknown', t).displayName).toBe('programs.unidentified.name');
    expect(getProgramName('System', 'pid:4', t).displayName).toBe(
      'programs.unidentified.system_name'
    );
    expect(getExecutableLabel('curl.exe', 'C:\\curl.exe', t)).toBe('curl.exe');
  });
});
