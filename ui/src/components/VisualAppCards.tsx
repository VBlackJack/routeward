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

import React from 'react';
import { useTranslation } from 'react-i18next';
import {
  Ban,
  Code2,
  Gamepad2,
  Globe,
  MessageSquare,
  Music,
  ShieldAlert
} from 'lucide-react';
import { SYSTEM_CONSTANTS } from '../config/constants';
import type { RoutingRule } from '../types/routeward';

const resolveVisualAppIcon = (iconName: string) => {
  switch (iconName) {
    case 'globe':
      return Globe;
    case 'message':
      return MessageSquare;
    case 'gamepad':
      return Gamepad2;
    case 'code':
      return Code2;
    case 'music':
      return Music;
    default:
      return ShieldAlert;
  }
};

interface VisualAppCardsProps {
  rules: RoutingRule[];
  hasEnabledProxy: boolean;
  handleSetVisualAppAction: (
    appCard: (typeof SYSTEM_CONSTANTS.visualAppCatalog)[number],
    chosenAction: 'proxy' | 'direct' | 'block'
  ) => void;
}

/** Always-available app routing cards with one button per routing choice. */
export const VisualAppCards: React.FC<VisualAppCardsProps> = ({
  rules,
  hasEnabledProxy,
  handleSetVisualAppAction
}) => {
  const { t } = useTranslation();

  return (
    <div className="tf-card space-y-4 p-5">
      <div>
        <h3 className="text-sm font-bold text-tf-primary">
          {t('rules.visual_apps.section_title')}
        </h3>
        <p className="text-xs text-tf-secondary">
          {t('rules.visual_apps.section_subtitle')}
        </p>
      </div>

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {SYSTEM_CONSTANTS.visualAppCatalog.map((appCard) => {
          const Icon = resolveVisualAppIcon(appCard.icon);
          const existingRule = rules.find(
            (r) => r.id === `rule-visual-${appCard.id}`
          );
          const activeAction: 'proxy' | 'direct' | 'block' | null =
            existingRule?.enabled
              ? existingRule.action.type === 'chain'
                ? hasEnabledProxy
                  ? 'proxy'
                  : 'direct'
                : existingRule.action.type === 'proxy' && !hasEnabledProxy
                  ? 'direct'
                  : existingRule.action.type
              : null;

          return (
            <div
              key={appCard.id}
              className="tf-surface-alt flex flex-col justify-between space-y-3 p-4"
            >
              <div className="flex items-start gap-3">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-tf-md bg-tf-accent/15 text-tf-accent tf-icon-only">
                  <Icon className="h-5 w-5" />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-bold text-tf-primary">
                    {t(`${appCard.i18nKey}.name`)}
                  </div>
                  <div className="mt-0.5 text-[11px] text-tf-secondary">
                    {t(`${appCard.i18nKey}.desc`)}
                  </div>
                  {activeAction === null && (
                    <div className="mt-1 inline-block rounded bg-tf-bg px-1.5 py-0.5 text-[10px] font-medium text-tf-secondary">
                      {t('rules.visual_apps.status_default')}
                    </div>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-3 gap-1.5 pt-1">
                <button
                  type="button"
                  aria-pressed={activeAction === 'proxy'}
                  onClick={() => handleSetVisualAppAction(appCard, 'proxy')}
                  className={`rounded px-2 py-2 text-[11px] font-bold transition ${
                    activeAction === 'proxy'
                      ? 'bg-tf-accent text-tf-bg'
                      : 'bg-tf-bg text-tf-secondary hover:text-tf-primary'
                  }`}
                >
                  {t('rules.visual_apps.action_proxy')}
                </button>
                <button
                  type="button"
                  aria-pressed={activeAction === 'direct'}
                  onClick={() => handleSetVisualAppAction(appCard, 'direct')}
                  className={`rounded px-2 py-2 text-[11px] font-bold transition ${
                    activeAction === 'direct'
                      ? 'bg-tf-green text-tf-bg'
                      : 'bg-tf-bg text-tf-secondary hover:text-tf-primary'
                  }`}
                >
                  {t('rules.visual_apps.action_direct')}
                </button>
                <button
                  type="button"
                  aria-pressed={activeAction === 'block'}
                  onClick={() => handleSetVisualAppAction(appCard, 'block')}
                  className={`flex items-center justify-center gap-1 rounded px-2 py-2 text-[11px] font-bold transition ${
                    activeAction === 'block'
                      ? 'bg-tf-red text-tf-bg'
                      : 'bg-tf-bg text-tf-secondary hover:text-tf-primary'
                  }`}
                >
                  <Ban className="h-3 w-3" />
                  {t('rules.visual_apps.action_block')}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
