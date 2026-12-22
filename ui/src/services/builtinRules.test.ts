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
import { DEFAULT_PROFILE_DATA, UI_CONFIG } from '../config/constants';
import type { RoutingRule } from '../types/routeward';
import {
  getBuiltinRuleText,
  getUserRules,
  hasActiveLocalNetworkRule,
  isBuiltinRule
} from './builtinRules';

const shipped = DEFAULT_PROFILE_DATA.rules as unknown as RoutingRule[];
const local = shipped.find((r) => r.id === UI_CONFIG.BUILTIN_LOCAL_RULE_ID)!;
const telemetry = shipped.find((r) => r.id === UI_CONFIG.BUILTIN_TELEMETRY_RULE_ID)!;
const previous: RoutingRule = {
  ...local,
  ipCidrs: [...UI_CONFIG.PREVIOUS_LOCAL_RULE_IP_CIDRS]
};

describe('rules supplied by RouteWard', () => {
  it('recognises the shipped and the previously shipped rules', () => {
    for (const rule of [local, telemetry, previous]) {
      expect(isBuiltinRule(rule)).toBe(true);
      expect(getBuiltinRuleText(rule)).not.toBeNull();
    }
  });

  it('keeps the previous ranges a strict subset of the shipped ones', () => {
    for (const range of UI_CONFIG.PREVIOUS_LOCAL_RULE_IP_CIDRS) {
      expect(local.ipCidrs).toContain(range);
    }
    expect(UI_CONFIG.PREVIOUS_LOCAL_RULE_IP_CIDRS.length).toBeLessThan(local.ipCidrs.length);
  });

  it('ignores the switch and the priority', () => {
    expect(isBuiltinRule({ ...local, enabled: false, priority: 999 })).toBe(true);
  });

  it('treats any edit as a user rule', () => {
    const edited: RoutingRule[] = [
      { ...local, name: 'My network' },
      { ...local, ipCidrs: [...local.ipCidrs, '100.64.0.0/10'] },
      { ...local, ipCidrs: local.ipCidrs.slice(1) },
      { ...local, action: { type: 'block' } },
      { ...telemetry, domainPatterns: ['*.telemetry.*'] },
      { ...telemetry, processPatterns: ['a.exe'] },
      { ...telemetry, ipCidrs: [...UI_CONFIG.PREVIOUS_LOCAL_RULE_IP_CIDRS] }
    ];
    for (const rule of edited) {
      expect(isBuiltinRule(rule), JSON.stringify(rule)).toBe(false);
    }
    expect(getUserRules([local, telemetry, edited[0]])).toEqual([edited[0]]);
  });

  it('reports the local network rule only while it is enabled and unedited', () => {
    expect(hasActiveLocalNetworkRule([previous])).toBe(true);
    expect(hasActiveLocalNetworkRule([{ ...local, enabled: false }])).toBe(false);
    expect(hasActiveLocalNetworkRule([{ ...local, name: 'Mine' }])).toBe(false);
    expect(hasActiveLocalNetworkRule([telemetry])).toBe(false);
  });
});
