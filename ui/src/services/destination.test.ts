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
import { destinationCriteria, isLocalDestination } from './destination';

describe('destinationCriteria', () => {
  it('turns addresses into ranges and names into domains', () => {
    expect(destinationCriteria('203.0.113.7')).toEqual({
      domainPatterns: [],
      ipCidrs: ['203.0.113.7/32']
    });
    expect(destinationCriteria('2001:db8::1')).toEqual({
      domainPatterns: [],
      ipCidrs: ['2001:db8::1/128']
    });
    expect(destinationCriteria('[fe80::1%12]').ipCidrs).toEqual(['fe80::1/128']);
    expect(destinationCriteria('nas.example.com')).toEqual({
      domainPatterns: ['nas.example.com'],
      ipCidrs: []
    });
  });

  it('only calls local what is surely local', () => {
    for (const local of ['192.168.1.4', '10.0.0.1', '172.20.1.1', '::1', 'fd00::2', 'nas.local']) {
      expect(isLocalDestination(local)).toBe(true);
    }
    for (const other of ['8.8.8.8', '172.32.0.1', '2001:db8::1', 'example.com']) {
      expect(isLocalDestination(other)).toBe(false);
    }
  });
});
