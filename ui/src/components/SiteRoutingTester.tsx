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
import { Globe } from 'lucide-react';
import { localizeEngineRuleName } from '../services/friendly';
import type { SiteCheckEntry } from '../services/useRuleTester';

interface SiteRoutingTesterProps {
  simpleSiteQuery: string;
  setSimpleSiteQuery: (value: string) => void;
  simpleSiteResults: SiteCheckEntry[];
  handleRunSimpleSiteCheck: (e: React.FormEvent) => Promise<void>;
}

/** Plain-language site routing tester of the Simple rules page. */
export const SiteRoutingTester: React.FC<SiteRoutingTesterProps> = ({
  simpleSiteQuery,
  setSimpleSiteQuery,
  simpleSiteResults,
  handleRunSimpleSiteCheck
}) => {
  const { t } = useTranslation();

  return (
    <form
      onSubmit={(e) => {
        void handleRunSimpleSiteCheck(e);
      }}
      className="tf-card space-y-3 p-4"
    >
      <div className="flex items-center gap-2 text-xs font-bold text-tf-primary">
        <Globe className="h-4 w-4 text-tf-cyan" />
        <span>{t('rules.simple.tester_title')}</span>
      </div>
      <div className="flex flex-wrap gap-2">
        <input
          id="simple-site-tester-input"
          type="text"
          value={simpleSiteQuery}
          onChange={(e) => setSimpleSiteQuery(e.target.value)}
          placeholder={t('rules.simple.tester_placeholder')}
          aria-label={t('rules.simple.tester_title')}
          className="tf-input min-w-[220px] flex-1 px-3 py-1.5 text-xs"
        />
        <button
          type="submit"
          className="tf-btn-accent px-4 py-1.5 text-xs font-bold"
        >
          {t('rules.simple.tester_button')}
        </button>
      </div>
      <p className="text-[11px] text-tf-secondary">
        {t('rules.simple.tester_hosts_hint')}
      </p>
      {simpleSiteResults.map(
        (entry) =>
          entry.result && (
            <div
              key={entry.host}
              className="tf-surface-alt flex flex-wrap items-center gap-2.5 px-3 py-2 text-xs"
            >
              <span className="font-mono text-[11px] font-semibold text-tf-primary">
                {entry.host}
              </span>
              <span
                className={`rounded px-2.5 py-0.5 text-[11px] font-bold ${
                  entry.result.action.type === 'block'
                    ? 'bg-tf-red/20 text-tf-primary'
                    : entry.result.action.type === 'direct'
                      ? 'bg-tf-green/20 text-tf-green'
                      : 'bg-tf-accent/20 text-tf-primary'
                }`}
              >
                {entry.result.action.type === 'block'
                  ? t('rules.simple.action_badge_block')
                  : entry.result.action.type === 'direct'
                    ? t('rules.simple.action_badge_direct')
                    : entry.result.action.type === 'chain'
                      ? t('rules.simple.action_badge_chain')
                      : t('rules.simple.action_badge_proxy')}
              </span>
              <span className="text-tf-secondary">
                {t('rules.simple.tester_rule_label', {
                  name: localizeEngineRuleName(
                    entry.result.matchedRuleName,
                    t
                  )
                })}
              </span>
            </div>
          )
      )}
    </form>
  );
};
