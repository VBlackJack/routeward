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

import type { RoutingRule, RuleAction } from '../types/routeward';
import { findAppRules, isPartialRule, toSimpleActionChoice } from './friendly';

export type RouteChoiceValue = 'proxy' | 'direct' | 'block';

export interface RouteChoiceState {
  /** The one choice in force, or null when the programs of a group differ. */
  selected: RouteChoiceValue | null;
  /** True when no rule covers the programs: the default action applies. */
  byDefault: boolean;
  mixed: boolean;
}

/** A program name, with its full path when known. */
export type RouteProgram = string | { name: string; path?: string };

/**
 * What applies to one program, or to every program of a category. A rule limited to some ports
 * or one protocol that comes first and says otherwise leaves no single answer.
 */
export function resolveRouteChoice(
  programs: readonly RouteProgram[],
  rules: RoutingRule[],
  defaultAction: RuleAction
): RouteChoiceState {
  const applied = programs.map((program) => {
    const { name, path } =
      typeof program === 'string' ? { name: program, path: undefined } : program;
    const covering = findAppRules(name, rules, path);
    const whole = covering.findIndex((rule) => !isPartialRule(rule));
    const choice = toSimpleActionChoice(covering[whole]?.action ?? defaultAction);
    const partial = covering.slice(0, whole < 0 ? covering.length : whole);
    return {
      choice: partial.some((rule) => toSimpleActionChoice(rule.action) !== choice)
        ? null
        : choice,
      byDefault: covering.length === 0
    };
  });
  const first = applied[0];
  if (
    !first ||
    first.choice === null ||
    applied.some((entry) => entry.choice !== first.choice)
  ) {
    return { selected: null, byDefault: false, mixed: applied.length > 0 };
  }
  return {
    selected: first.choice,
    byDefault: applied.every((entry) => entry.byDefault),
    mixed: false
  };
}
