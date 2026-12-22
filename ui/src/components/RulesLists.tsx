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

import React, { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  ArrowDown,
  ArrowUp,
  ChevronDown,
  ChevronRight,
  Edit3
} from 'lucide-react';
import { UI_CONFIG } from '../config/constants';
import {
  getBuiltinRuleText,
  getRuleDisplayName,
  isBuiltinRule
} from '../services/builtinRules';
import { findShadowingRule } from '../services/friendly';
import type { RoutingRule } from '../types/routeward';
import { ConfirmDeleteButton } from './ConfirmDeleteButton';
import { TemporaryRuleBadge } from './TemporaryRuleBadge';

/** Says which rule wins over this one, and offers to move this one before it. */
const OverriddenWarning: React.FC<{
  rule: RoutingRule;
  blocker: RoutingRule;
  onAddRule: (rule: RoutingRule) => void;
}> = ({ rule, blocker, onAddRule }) => {
  const { t } = useTranslation();
  return (
    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs">
      <span className="font-semibold text-tf-orange">
        {t('rules.simple.shadowed_warning', {
          blocker: getRuleDisplayName(blocker, t)
        })}
      </span>
      <button
        type="button"
        onClick={() =>
          onAddRule({ ...rule, priority: Math.max(1, blocker.priority - 1) })
        }
        className="rounded bg-tf-orange/20 px-2 py-0.5 text-xs font-bold text-tf-primary hover:bg-tf-orange/30"
      >
        {t('rules.simple.promote_first')}
      </button>
    </div>
  );
};

interface SimpleRulesListProps {
  rules: RoutingRule[];
  /** Every saved rule, so that an overriding rule shipped by RouteWard is still reported. */
  allRules: RoutingRule[];
  armedDeleteRuleId: string | null;
  setArmedDeleteRuleId: (id: string | null) => void;
  onToggleRule: (ruleId: string) => void;
  onAddRule: (rule: RoutingRule) => void;
  onRemoveRule: (id: string) => void;
  openEditRuleModal: (rule: RoutingRule) => void;
}

/** Plain-language list of the custom rules (Simple mode). */
export const SimpleRulesList: React.FC<SimpleRulesListProps> = ({
  rules,
  allRules,
  armedDeleteRuleId,
  setArmedDeleteRuleId,
  onToggleRule,
  onAddRule,
  onRemoveRule,
  openEditRuleModal
}) => {
  const { t } = useTranslation();

  return (
    <div className="tf-card space-y-3 p-5">
      <h3 className="text-sm font-bold text-tf-primary">
        {t('rules.simple.custom_rules_title')}
      </h3>
      <div className="divide-y divide-tf-border">
          {rules.map((rule) => {
            const namedTargets = [
              ...rule.processPatterns,
              ...rule.domainPatterns
            ];
            const shownTargets = namedTargets.slice(
              0,
              UI_CONFIG.SIMPLE_RULE_TARGETS_PREVIEW
            );
            const hiddenTargetCount =
              namedTargets.length - shownTargets.length;
            const targetSummary = [
              ...shownTargets,
              ...(hiddenTargetCount > 0
                ? [t('rules.simple.targets_more', { count: hiddenTargetCount })]
                : []),
              ...(rule.ipCidrs.length > 0
                ? [
                    t('rules.simple.targets_addresses', {
                      count: rule.ipCidrs.length
                    })
                  ]
                : [])
            ];
            const blocker = findShadowingRule(rule, allRules);
            return (
              <div
                key={rule.id}
                className={`flex flex-wrap items-center justify-between gap-3 py-3 ${
                  !rule.enabled ? 'opacity-50' : ''
                }`}
              >
                <div className="flex items-center gap-3">
                  <input name={`rule-enabled-${rule.id}`}
                    type="checkbox"
                    checked={rule.enabled}
                    onChange={() => onToggleRule(rule.id)}
                    aria-label={`${t('rules.table.enabled.toggle_aria')}: ${rule.name}`}
                    className="h-4 w-4 cursor-pointer accent-tf-accent"
                  />
                  <div>
                    <div className="text-xs font-bold text-tf-primary">
                      {rule.name}
                      <TemporaryRuleBadge expiresAt={rule.expiresAt} />
                    </div>
                    <div className="font-mono text-xs text-tf-secondary">
                      {targetSummary.length > 0
                        ? targetSummary.join(', ')
                        : t('rules.table.targets.any')}
                    </div>
                    {blocker && (
                      <OverriddenWarning rule={rule} blocker={blocker} onAddRule={onAddRule} />
                    )}
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <span
                    className={`rounded px-2.5 py-0.5 text-xs font-bold ${
                      rule.action.type === 'block'
                        ? 'bg-tf-red/20 text-tf-primary'
                        : rule.action.type === 'direct'
                          ? 'bg-tf-green/20 text-tf-green'
                          : 'bg-tf-accent/20 text-tf-primary'
                    }`}
                  >
                    {rule.action.type === 'block'
                      ? t('rules.simple.action_badge_block')
                      : rule.action.type === 'direct'
                        ? t('rules.simple.action_badge_direct')
                        : rule.action.type === 'chain'
                          ? t('rules.simple.action_badge_chain')
                          : t('rules.simple.action_badge_proxy')}
                  </span>
                  <button
                    type="button"
                    onClick={() => openEditRuleModal(rule)}
                    className="rounded p-1.5 text-tf-secondary hover:bg-tf-surface-alt hover:text-tf-primary tf-icon-only"
                    title={t('rules.table.controls.edit')}
                    aria-label={`${t('rules.table.controls.edit')}: ${rule.name}`}
                  >
                    <Edit3 className="h-3.5 w-3.5" />
                  </button>
                  <ConfirmDeleteButton
                    armed={armedDeleteRuleId === rule.id}
                    title={t('rules.table.controls.delete')}
                    ariaLabel={`${t('rules.table.controls.delete')}: ${rule.name}`}
                    onArm={() => setArmedDeleteRuleId(rule.id)}
                    onConfirm={() => {
                      setArmedDeleteRuleId(null);
                      onRemoveRule(rule.id);
                    }}
                    onCancel={() => setArmedDeleteRuleId(null)}
                  />
                </div>
              </div>
            );
          })}
      </div>
    </div>
  );
};

interface BuiltinRulesGroupProps {
  rules: RoutingRule[];
  /** Every saved rule, to report one that overrides a supplied rule. */
  allRules: RoutingRule[];
  onAddRule: (rule: RoutingRule) => void;
  onToggleRule: (ruleId: string) => void;
  openEditRuleModal: (rule: RoutingRule) => void;
}

/** Rules shipped by RouteWard, folded away under the user's own content (Simple mode). */
export const BuiltinRulesGroup: React.FC<BuiltinRulesGroupProps> = ({
  rules,
  allRules,
  onAddRule,
  onToggleRule,
  openEditRuleModal
}) => {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const listId = useId();

  return (
    <div className="tf-card space-y-3 p-5">
      <h3 className="text-sm font-bold text-tf-primary">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={listId}
          onClick={() => setOpen((value) => !value)}
          className="flex w-full items-center gap-2 text-left"
        >
          {open ? (
            <ChevronDown className="h-4 w-4 shrink-0" />
          ) : (
            <ChevronRight className="h-4 w-4 shrink-0" />
          )}
          {t('rules.builtin.title', { count: rules.length })}
        </button>
      </h3>
      <div id={listId} hidden={!open} className="divide-y divide-tf-border">
        {rules.map((rule) => {
          const text = getBuiltinRuleText(rule);
          const name = getRuleDisplayName(rule, t);
          const blocker = findShadowingRule(rule, allRules);
          return (
            <div
              key={rule.id}
              className={`flex flex-wrap items-center justify-between gap-3 py-3 ${
                !rule.enabled ? 'opacity-50' : ''
              }`}
            >
              <div className="flex min-w-0 flex-1 items-center gap-3">
                <input
                  name={`rule-enabled-${rule.id}`}
                  type="checkbox"
                  checked={rule.enabled}
                  onChange={() => onToggleRule(rule.id)}
                  aria-label={`${t('rules.table.enabled.toggle_aria')}: ${name}`}
                  className="h-4 w-4 shrink-0 cursor-pointer accent-tf-accent"
                />
                <div className="min-w-0">
                  <div className="text-xs font-bold text-tf-primary">{name}</div>
                  {text && (
                    <div className="text-xs text-tf-secondary">
                      {t(rule.enabled ? text.descKey : 'rules.builtin.off')}
                    </div>
                  )}
                  {blocker && (
                    <OverriddenWarning rule={rule} blocker={blocker} onAddRule={onAddRule} />
                  )}
                </div>
              </div>
              <button
                type="button"
                onClick={() => openEditRuleModal(rule)}
                className="rounded p-1.5 text-tf-secondary hover:bg-tf-surface-alt hover:text-tf-primary tf-icon-only"
                title={t('rules.table.controls.edit')}
                aria-label={`${t('rules.table.controls.edit')}: ${name}`}
              >
                <Edit3 className="h-3.5 w-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
};

interface ExpertRulesTableProps {
  rules: RoutingRule[];
  armedDeleteRuleId: string | null;
  setArmedDeleteRuleId: (id: string | null) => void;
  onToggleRule: (ruleId: string) => void;
  onReorderRule: (ruleId: string, direction: 'up' | 'down') => void;
  onRemoveRule: (id: string) => void;
  openEditRuleModal: (rule: RoutingRule) => void;
}

/** Full priority table of the rules with reorder, edit and delete controls (Expert mode). */
export const ExpertRulesTable: React.FC<ExpertRulesTableProps> = ({
  rules,
  armedDeleteRuleId,
  setArmedDeleteRuleId,
  onToggleRule,
  onReorderRule,
  onRemoveRule,
  openEditRuleModal
}) => {
  const { t } = useTranslation();

  return (
    <div className="tf-card overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-tf-border bg-tf-surface-alt text-xs uppercase tracking-wider text-tf-secondary">
            <tr>
              <th className="whitespace-nowrap px-3 py-3">
                {t('rules.table.enabled.header')}
              </th>
              <th className="whitespace-nowrap px-3 py-3">
                {t('rules.table.priority.header')}
              </th>
              <th className="min-w-[160px] whitespace-nowrap px-3 py-3">
                {t('rules.table.name.header')}
              </th>
              <th className="px-3 py-3">
                {t('rules.table.processes.header')}
              </th>
              <th className="px-3 py-3">{t('rules.table.targets.header')}</th>
              <th className="whitespace-nowrap px-3 py-3">
                {t('rules.table.ports.header')}
              </th>
              <th className="whitespace-nowrap px-3 py-3">
                {t('rules.table.action.header')}
              </th>
              <th className="whitespace-nowrap px-3 py-3">
                {t('rules.table.controls.header')}
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-tf-border">
            {rules.map((rule, idx) => (
              <tr
                key={rule.id}
                className={`transition hover:bg-tf-surface-alt/50 ${
                  !rule.enabled ? 'opacity-50' : ''
                }`}
              >
                <td className="px-3 py-3">
                  <input name={`rule-enabled-${rule.id}`}
                    type="checkbox"
                    checked={rule.enabled}
                    onChange={() => onToggleRule(rule.id)}
                    aria-label={`${t('rules.table.enabled.toggle_aria')}: ${rule.name}`}
                    className="h-4 w-4 cursor-pointer accent-tf-accent"
                  />
                </td>
                <td className="whitespace-nowrap px-3 py-3 font-mono font-bold text-tf-accent">
                  #{rule.priority}
                </td>
                <td className="min-w-[160px] px-3 py-3 font-semibold text-tf-primary">
                  {rule.name}
                  {isBuiltinRule(rule) && (
                    <span className="ml-2 rounded bg-tf-surface-alt px-1.5 py-0.5 text-xs font-medium text-tf-secondary">
                      {t('rules.builtin.label')}
                    </span>
                  )}
                  <TemporaryRuleBadge expiresAt={rule.expiresAt} />
                </td>
                <td className="px-3 py-3 font-mono text-xs text-tf-secondary">
                  {rule.processPatterns.length > 0
                    ? rule.processPatterns.join(', ')
                    : t('rules.table.processes.any')}
                </td>
                <td className="px-3 py-3 font-mono text-xs text-tf-secondary">
                  {[...rule.domainPatterns, ...rule.ipCidrs].length > 0
                    ? [...rule.domainPatterns, ...rule.ipCidrs].join(', ')
                    : t('rules.table.targets.any')}
                </td>
                <td className="px-3 py-3 font-mono text-xs text-tf-secondary">
                  {rule.portRanges.length > 0
                    ? rule.portRanges
                        .map((r) =>
                          r.start === r.end
                            ? `${r.start}`
                            : `${r.start}-${r.end}`
                        )
                        .join(', ')
                    : t('rules.table.ports.any')}
                </td>
                <td className="whitespace-nowrap px-3 py-3">
                  <span
                    className={`inline-flex items-center whitespace-nowrap rounded px-2 py-0.5 font-mono text-xs font-bold ${
                      rule.action.type === 'block'
                        ? 'bg-tf-red/20 text-tf-primary'
                        : rule.action.type === 'direct'
                          ? 'bg-tf-green/20 text-tf-green'
                          : 'bg-tf-accent/20 text-tf-primary'
                    }`}
                  >
                    {t(`rules.table.action.${rule.action.type}`)}
                    {rule.action.targetId ? ` -> ${rule.action.targetId}` : ''}
                  </span>
                </td>
                <td className="whitespace-nowrap px-3 py-3">
                  <div className="flex items-center gap-1.5">
                    <button
                      disabled={idx === 0}
                      onClick={() => onReorderRule(rule.id, 'up')}
                      className="rounded p-1 text-tf-secondary hover:bg-tf-surface-alt hover:text-tf-primary disabled:opacity-30"
                      title={t('rules.table.controls.move_up')}
                      aria-label={`${t('rules.table.controls.move_up')}: ${rule.name}`}
                    >
                      <ArrowUp className="h-3.5 w-3.5" />
                    </button>
                    <button
                      disabled={idx === rules.length - 1}
                      onClick={() => onReorderRule(rule.id, 'down')}
                      className="rounded p-1 text-tf-secondary hover:bg-tf-surface-alt hover:text-tf-primary disabled:opacity-30"
                      title={t('rules.table.controls.move_down')}
                      aria-label={`${t('rules.table.controls.move_down')}: ${rule.name}`}
                    >
                      <ArrowDown className="h-3.5 w-3.5" />
                    </button>
                    <button
                      type="button"
                      onClick={() => openEditRuleModal(rule)}
                      className="rounded p-1.5 text-tf-secondary hover:bg-tf-surface-alt hover:text-tf-primary tf-icon-only"
                      title={t('rules.table.controls.edit')}
                      aria-label={`${t('rules.table.controls.edit')}: ${rule.name}`}
                    >
                      <Edit3 className="h-3.5 w-3.5" />
                    </button>
                    <ConfirmDeleteButton
                      armed={armedDeleteRuleId === rule.id}
                      title={t('rules.table.controls.delete')}
                      ariaLabel={`${t('rules.table.controls.delete')}: ${rule.name}`}
                      onArm={() => setArmedDeleteRuleId(rule.id)}
                      onConfirm={() => {
                        setArmedDeleteRuleId(null);
                        onRemoveRule(rule.id);
                      }}
                      onCancel={() => setArmedDeleteRuleId(null)}
                    />
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
