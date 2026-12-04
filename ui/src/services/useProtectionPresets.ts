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

import { useState } from 'react';
import type { DashboardUseCaseId } from '../components/DashboardView';
import type { ProfileConfig, RoutingRule } from '../types/routeward';
import type {
  AppTranslate,
  PushErrorToast,
  PushToast,
  RunMutation
} from './appTypes';
import { routewardClient } from './ipc';
import {
  diffSecurityChanges,
  isUseCaseApplied,
  planShieldToggle,
  planUseCase,
  ShieldMix,
  SHIELD_SETTING_LABEL_KEYS
} from './protectionPresets';

export interface PendingConfirm {
  title: string;
  intro: string;
  changes: string[];
  onConfirm: () => void;
}

interface UseProtectionPresetsParams {
  t: AppTranslate;
  profile: ProfileConfig;
  pushToast: PushToast;
  pushErrorToast: PushErrorToast;
  runMutation: RunMutation;
}

/** Use-case cards and the all-in-one shield: plan, confirm, apply and undo. */
export const useProtectionPresets = (params: UseProtectionPresetsParams) => {
  const { t, profile, pushToast, pushErrorToast, runMutation } = params;
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirm | null>(
    null
  );
  /** The user's own anti-leak mix, kept while the all-in-one shield is on. */
  const [rememberedShieldMix, setRememberedShieldMix] =
    useState<ShieldMix | null>(null);

  const policyOrDefault = profile.securityPolicy || {
    killSwitchEnabled: true,
    blockUdpOnTcpOnlyProxy: true,
    strictDnsNoLocalFallback: true
  };

  /** Applies a card and offers an undo that restores the previous switches and rules. */
  const applyUseCase = async (useCase: DashboardUseCaseId) => {
    const plan = planUseCase(useCase, {
      t,
      proxies: profile.proxies,
      chains: profile.chains
    });
    const { changed, previous } = diffSecurityChanges(
      policyOrDefault,
      plan.security
    );
    const previousRules = plan.rules
      .map((rule) => profile.rules.find((r) => r.id === rule.id))
      .filter((rule): rule is RoutingRule => Boolean(rule));
    const createdRuleIds = plan.rules
      .filter((rule) => !profile.rules.some((r) => r.id === rule.id))
      .map((rule) => rule.id);

    try {
      if (changed.length > 0) {
        await routewardClient.updateSecurityPolicy(plan.security);
      }
      for (const rule of plan.rules) {
        await routewardClient.upsertRule(rule);
      }
    } catch (err) {
      pushErrorToast(err);
      return;
    }

    pushToast(
      t(
        plan.skippedProxyRule
          ? 'app.toast.usecase.applied_direct_no_proxy'
          : 'app.toast.usecase.applied'
      ),
      plan.skippedProxyRule ? 'info' : 'success',
      {
        label: t('app.toast.undo'),
        onAction: () => {
          runMutation(
            async () => {
              if (changed.length > 0) {
                await routewardClient.updateSecurityPolicy(previous);
              }
              for (const id of createdRuleIds) {
                await routewardClient.removeRule(id);
              }
              for (const rule of previousRules) {
                await routewardClient.upsertRule(rule);
              }
            },
            () => pushToast(t('app.toast.undo_applied'), 'info')
          );
        }
      }
    );
  };

  /** Several settings change at once, so a plain-language summary is shown first. */
  const handleApplyUseCase = (useCase: DashboardUseCaseId) => {
    const plan = planUseCase(useCase, {
      t,
      proxies: profile.proxies,
      chains: profile.chains
    });
    if (
      isUseCaseApplied(
        useCase,
        policyOrDefault,
        profile.rules,
        profile.proxies,
        profile.chains
      )
    ) {
      pushToast(t('app.toast.usecase.already_applied'), 'info');
      return;
    }
    const { changed } = diffSecurityChanges(policyOrDefault, plan.security);
    const newRules = plan.rules.filter(
      (rule) => !profile.rules.some((r) => r.id === rule.id && r.enabled)
    );
    setPendingConfirm({
      title: t('dashboard.confirm.usecase_title', {
        name: t(`dashboard.simple.uc_${useCase}_title`)
      }),
      intro: t('dashboard.confirm.intro'),
      changes: [
        ...changed.map((key) => t(SHIELD_SETTING_LABEL_KEYS[key])),
        ...newRules.map((rule) =>
          t('dashboard.confirm.rule_line', { name: rule.name })
        )
      ],
      onConfirm: () => {
        void applyUseCase(useCase);
      }
    });
  };

  /** The all-in-one shield: turning it on asks first, turning it off restores the earlier mix. */
  const handleToggleAllShields = (next: boolean) => {
    const plan = planShieldToggle(policyOrDefault, next, rememberedShieldMix);
    const apply = () => {
      runMutation(
        () => routewardClient.updateSecurityPolicy(plan.apply),
        () => {
          setRememberedShieldMix(plan.remember);
          pushToast(
            t(
              next
                ? 'app.toast.shield.turned_on'
                : 'app.toast.shield.turned_off'
            ),
            next ? 'success' : 'info',
            {
              label: t('app.toast.undo'),
              onAction: () => {
                runMutation(
                  () => routewardClient.updateSecurityPolicy(plan.undo),
                  () => {
                    setRememberedShieldMix(next ? null : rememberedShieldMix);
                    pushToast(t('app.toast.undo_applied'), 'info');
                  }
                );
              }
            }
          );
        }
      );
    };
    if (!next) {
      apply();
      return;
    }
    const { changed } = diffSecurityChanges(policyOrDefault, plan.apply);
    setPendingConfirm({
      title: t('dashboard.confirm.shield_title'),
      intro: t('dashboard.confirm.intro'),
      changes: changed.map((key) => t(SHIELD_SETTING_LABEL_KEYS[key])),
      onConfirm: apply
    });
  };

  return {
    pendingConfirm,
    setPendingConfirm,
    securityPolicy: policyOrDefault,
    handleApplyUseCase,
    handleToggleAllShields
  };
};
