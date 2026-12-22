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
import { FolderSearch } from 'lucide-react';
import { UI_CONFIG } from '../config/constants';
import { resolveRouteChoice } from '../services/routeChoice';
import type {
  RoutingRule,
  RuleAction,
  SystemApplicationEntry
} from '../types/routeward';
import { RouteChoice } from './RouteChoice';

interface ProtectionPacksCardProps {
  formId: string;
  localRuleSupplied: boolean;
  isPackActive: (
    pack: (typeof UI_CONFIG.SIMPLE_PROTECTION_PACKS)[number]
  ) => boolean;
  handleToggleProtectionPack: (
    pack: (typeof UI_CONFIG.SIMPLE_PROTECTION_PACKS)[number]
  ) => void;
}

/** One-click protection packs of the Simple rules page. */
export const ProtectionPacksCard: React.FC<ProtectionPacksCardProps> = ({
  formId,
  localRuleSupplied,
  isPackActive,
  handleToggleProtectionPack
}) => {
  const { t } = useTranslation();

  return (
    <div className="tf-card space-y-4 p-5">
      <div>
        <h3 className="text-sm font-bold text-tf-primary">
          {t('rules.simple.packs_title')}
        </h3>
        <p className="text-xs text-tf-secondary">
          {t('rules.simple.packs_subtitle')}
        </p>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        {UI_CONFIG.SIMPLE_PROTECTION_PACKS.map((pack) => {
          const active = isPackActive(pack);
          const supplied =
            !active && localRuleSupplied && pack.id === UI_CONFIG.LOCAL_NETWORK_PACK_ID;
          return (
            <div
              key={pack.id}
              className={`tf-surface-alt flex items-start justify-between gap-3 p-4 ${
                active || supplied ? 'border-tf-green/50 bg-tf-green/5' : ''
              }`}
            >
              <div className="space-y-1">
                <div className="text-xs font-bold text-tf-primary">
                  {t(pack.titleKey)}
                </div>
                <p className="text-xs leading-relaxed text-tf-secondary">
                  {t(pack.descKey)}
                </p>
                {supplied && (
                  <p className="text-xs font-semibold text-tf-green">
                    {t('rules.simple.pack_supplied')}
                  </p>
                )}
              </div>
              {!supplied && (
                <input
                  id={`${formId}-pack-${pack.id}`}
                  type="checkbox"
                  aria-label={t(pack.titleKey)}
                  checked={active}
                  onChange={() => handleToggleProtectionPack(pack)}
                  className="mt-0.5 h-4 w-4 shrink-0 cursor-pointer accent-tf-accent"
                />
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};

interface DetectedAppsCardProps {
  rules: RoutingRule[];
  defaultAction: RuleAction;
  loadingApps: boolean;
  fetchSystemAppsList: () => Promise<void>;
  detectedAppsLoaded: boolean;
  detectedAppSearch: string;
  setDetectedAppSearch: (value: string) => void;
  systemApps: SystemApplicationEntry[];
  handleSetDetectedAppAction: (
    app: SystemApplicationEntry,
    chosenAction: 'proxy' | 'direct' | 'block'
  ) => void;
}

/** Applications detected on this PC with one routing choice each (Simple mode). */
export const DetectedAppsCard: React.FC<DetectedAppsCardProps> = ({
  rules,
  defaultAction,
  loadingApps,
  fetchSystemAppsList,
  detectedAppsLoaded,
  detectedAppSearch,
  setDetectedAppSearch,
  systemApps,
  handleSetDetectedAppAction
}) => {
  const { t } = useTranslation();

  return (
    <div className="tf-card space-y-4 p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-bold text-tf-primary">
            {t('rules.simple.detected_apps_title')}
          </h3>
          <p className="text-xs text-tf-secondary">
            {t('rules.simple.detected_apps_subtitle')}
          </p>
        </div>
        <button
          type="button"
          disabled={loadingApps}
          onClick={() => {
            void fetchSystemAppsList();
          }}
          className="tf-surface-alt flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-tf-cyan hover:border-tf-cyan disabled:opacity-60"
        >
          <FolderSearch className="h-3.5 w-3.5" />
          {loadingApps
            ? t('rules.modal.add.pick_app_loading')
            : t('rules.simple.detected_apps_load')}
        </button>
      </div>

      {detectedAppsLoaded && (
        <>
          <input
            id="simple-detected-apps-search"
            type="text"
            value={detectedAppSearch}
            onChange={(e) => setDetectedAppSearch(e.target.value)}
            placeholder={t('rules.simple.detected_apps_search')}
            aria-label={t('rules.simple.detected_apps_search')}
            className="tf-input w-full px-3 py-1.5 text-xs"
          />
          {systemApps.length === 0 ? (
            <p className="py-3 text-center text-xs text-tf-secondary">
              {t('rules.modal.add.pick_app_empty')}
            </p>
          ) : (
            <div className="grid max-h-64 grid-cols-1 gap-2 overflow-y-auto pr-1 sm:grid-cols-2">
              {systemApps
                .filter((app) =>
                  !detectedAppSearch.trim()
                    ? true
                    : app.name
                        .toLowerCase()
                        .includes(detectedAppSearch.trim().toLowerCase())
                )
                .slice(0, 24)
                .map((app) => {
                  // Highlight what really applies: the winning rule by priority,
                  // be it this app's own rule or a category rule that lists it.
                  const choice = resolveRouteChoice(
                    [{ name: app.name, path: app.executablePath }],
                    rules,
                    defaultAction
                  );
                  return (
                    <div
                      key={`${app.name}-${app.executablePath}`}
                      className="tf-surface-alt flex flex-wrap items-center justify-between gap-2 p-2.5 text-xs"
                    >
                      <div className="flex min-w-0 items-center gap-2">
                        <span className="truncate font-semibold text-tf-primary">
                          {app.name}
                        </span>
                        <span
                          className={`shrink-0 rounded px-1.5 py-0.5 text-xs font-bold ${
                            app.running
                              ? 'bg-tf-green/20 text-tf-green'
                              : 'bg-tf-surface text-tf-secondary'
                          }`}
                        >
                          {app.running
                            ? t('rules.modal.add.pick_app_running')
                            : t('rules.modal.add.pick_app_installed')}
                        </span>
                      </div>
                      <RouteChoice
                        appName={app.name}
                        state={choice}
                        labels={{
                          proxy: t('connections.simple.route_proxy'),
                          direct: t('connections.simple.route_direct'),
                          block: t('connections.simple.route_blocked')
                        }}
                        onChoose={(value) => handleSetDetectedAppAction(app, value)}
                      />
                    </div>
                  );
                })}
            </div>
          )}
        </>
      )}
    </div>
  );
};
