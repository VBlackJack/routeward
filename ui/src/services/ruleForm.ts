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

import type { PortRange, RoutingRule } from '../types/routeward';

export function parsePortSpec(spec: string): PortRange[] {
  const ranges: PortRange[] = [];
  for (const part of spec.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    if (trimmed.includes('-')) {
      const [s, e] = trimmed.split('-').map((n) => Number(n.trim()));
      if (!Number.isNaN(s) && !Number.isNaN(e)) {
        ranges.push({ start: s, end: e });
      }
    } else {
      const p = Number(trimmed);
      if (!Number.isNaN(p) && p > 0) {
        ranges.push({ start: p, end: p });
      }
    }
  }
  return ranges;
}

export function formatPortSpec(ranges: PortRange[]): string {
  return ranges
    .map((r) => (r.start === r.end ? `${r.start}` : `${r.start}-${r.end}`))
    .join(', ');
}

export function mergeCommaPattern(current: string, item: string): string {
  const existing = current
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (existing.some((entry) => entry.toLowerCase() === item.toLowerCase())) {
    return current;
  }
  return [...existing, item].join(', ');
}

export function requiresAdvancedEditor(rule: RoutingRule): boolean {
  const hasProcesses = rule.processPatterns.length > 0;
  const hasDomains = rule.domainPatterns.length > 0;
  return (
    rule.ipCidrs.length > 0 ||
    rule.portRanges.length > 0 ||
    rule.protocol !== 'any' ||
    rule.action.type === 'chain' ||
    (!hasProcesses && !hasDomains)
  );
}

export const splitList = (raw: string) =>
  raw
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);
