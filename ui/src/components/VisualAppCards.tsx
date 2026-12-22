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
  Code2,
  Gamepad2,
  Globe,
  MessageSquare,
  Music,
  ShieldAlert
} from 'lucide-react';
import { SYSTEM_CONSTANTS } from '../config/constants';
import { resolveRouteChoice } from '../services/routeChoice';
import type { RoutingRule, RuleAction } from '../types/routeward';
import { RouteChoice } from './RouteChoice';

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
  defaultAction: RuleAction;
  handleSetVisualAppAction: (
    appCard: (typeof SYSTEM_CONSTANTS.visualAppCatalog)[number],
    chosenAction: 'proxy' | 'direct' | 'block'
  ) => void;
}

/** Always-available app routing cards with one button per routing choice. */
export const VisualAppCards: React.FC<VisualAppCardsProps> = ({
  rules,
  defaultAction,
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

      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {SYSTEM_CONSTANTS.visualAppCatalog.map((appCard) => {
          const Icon = resolveVisualAppIcon(appCard.icon);
          const choice = resolveRouteChoice(
            appCard.processPatterns,
            rules,
            defaultAction
          );
          const appName = t(`${appCard.i18nKey}.name`);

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
                  <div className="text-xs font-bold text-tf-primary">{appName}</div>
                  <div className="mt-0.5 text-xs text-tf-secondary">
                    {t(`${appCard.i18nKey}.desc`)}
                  </div>
                </div>
              </div>

              <RouteChoice
                appName={appName}
                state={choice}
                labels={{
                  proxy: t('rules.visual_apps.action_proxy'),
                  direct: t('rules.visual_apps.action_direct'),
                  block: t('rules.visual_apps.action_block')
                }}
                onChoose={(value) => handleSetVisualAppAction(appCard, value)}
              />
            </div>
          );
        })}
      </div>
    </div>
  );
};
