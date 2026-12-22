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

import { DEFAULT_PROFILE_DATA, UI_CONFIG } from '../config/constants';
import type { RoutingRule } from '../types/routeward';
import { findShadowingRule, Translate } from './friendly';

export interface BuiltinRuleText {
  nameKey: string;
  descKey: string;
}

const BUILTIN_RULE_TEXTS: Record<string, BuiltinRuleText> = {
  [UI_CONFIG.BUILTIN_LOCAL_RULE_ID]: {
    nameKey: 'rules.builtin.local.name',
    descKey: 'rules.builtin.local.desc'
  },
  [UI_CONFIG.BUILTIN_TELEMETRY_RULE_ID]: {
    nameKey: 'rules.builtin.telemetry.name',
    descKey: 'rules.builtin.telemetry.desc'
  }
};

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && b.every((value) => a.includes(value));
}

/**
 * True when `rule` is one RouteWard ships and the user has not rewritten it. Being switched off
 * or moved to another priority does not make it the user's rule; any change of name, action or
 * criteria does.
 */
export function isBuiltinRule(rule: RoutingRule): boolean {
  const shipped = DEFAULT_PROFILE_DATA.rules.find((r) => r.id === rule.id);
  if (!shipped) {
    return false;
  }
  const portsMatch =
    rule.portRanges.length === (shipped.portRanges as unknown[]).length;
  const addressesMatch =
    sameSet(rule.ipCidrs, shipped.ipCidrs) ||
    (rule.id === UI_CONFIG.BUILTIN_LOCAL_RULE_ID &&
      sameSet(rule.ipCidrs, UI_CONFIG.PREVIOUS_LOCAL_RULE_IP_CIDRS));
  return (
    rule.name === shipped.name &&
    rule.action.type === shipped.action.type &&
    sameSet(rule.processPatterns, shipped.processPatterns) &&
    sameSet(rule.domainPatterns, shipped.domainPatterns) &&
    addressesMatch &&
    portsMatch &&
    rule.protocol === shipped.protocol
  );
}

/** The rules the user made or changed. */
export function getUserRules(rules: RoutingRule[]): RoutingRule[] {
  return rules.filter((rule) => !isBuiltinRule(rule));
}

/** Translation keys of a shipped rule, or null for a user rule. */
export function getBuiltinRuleText(rule: RoutingRule): BuiltinRuleText | null {
  return isBuiltinRule(rule) ? BUILTIN_RULE_TEXTS[rule.id] : null;
}

/** Name to show in plain-language screens: translated for a shipped rule, else as stored. */
export function getRuleDisplayName(rule: RoutingRule, t: Translate): string {
  const text = getBuiltinRuleText(rule);
  return text ? t(text.nameKey) : rule.name;
}

/** True when the shipped local network rule is in force: unedited and overridden by no rule. */
export function hasActiveLocalNetworkRule(rules: RoutingRule[]): boolean {
  return rules.some(
    (rule) =>
      rule.id === UI_CONFIG.BUILTIN_LOCAL_RULE_ID &&
      rule.enabled &&
      isBuiltinRule(rule) &&
      findShadowingRule(rule, rules) === null
  );
}
