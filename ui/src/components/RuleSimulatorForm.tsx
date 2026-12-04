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
import { CheckCircle2, Shield } from 'lucide-react';
import { localizeEngineRuleName } from '../services/friendly';
import type { RuleEvaluationResult } from '../types/routeward';

interface RuleSimulatorFormProps {
  simProc: string;
  setSimProc: (value: string) => void;
  simHost: string;
  setSimHost: (value: string) => void;
  simPort: number;
  setSimPort: (value: number) => void;
  simResult: RuleEvaluationResult | null;
  handleRunSimulator: (e: React.FormEvent) => Promise<void>;
}

/** Live rule simulator of the Expert rules page. */
export const RuleSimulatorForm: React.FC<RuleSimulatorFormProps> = ({
  simProc,
  setSimProc,
  simHost,
  setSimHost,
  simPort,
  setSimPort,
  simResult,
  handleRunSimulator
}) => {
  const { t } = useTranslation();

  return (
    <form onSubmit={handleRunSimulator} className="tf-card space-y-3 p-4">
    <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-tf-accent">
      <Shield className="h-4 w-4" />
      <span>{t('rules.simulator.title')}</span>
    </div>
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-4">
      <input name="simulator-process"
        type="text"
        value={simProc}
        onChange={(e) => setSimProc(e.target.value)}
        placeholder={t('rules.simulator.process_placeholder')}
        aria-label={t('rules.simulator.process_placeholder')}
        className="tf-input px-3 py-1.5 text-xs"
      />
      <input name="simulator-host"
        type="text"
        value={simHost}
        onChange={(e) => setSimHost(e.target.value)}
        placeholder={t('rules.simulator.host_placeholder')}
        aria-label={t('rules.simulator.host_placeholder')}
        className="tf-input px-3 py-1.5 text-xs"
      />
      <input name="simulator-port"
        type="number"
        value={simPort}
        onChange={(e) => setSimPort(Number(e.target.value))}
        placeholder={t('rules.simulator.port_placeholder')}
        aria-label={t('rules.simulator.port_placeholder')}
        className="tf-input px-3 py-1.5 text-xs"
      />
      <button type="submit" className="tf-btn-accent py-1.5 text-xs">
        {t('rules.simulator.test_button')}
      </button>
    </div>
    {simResult && (
      <div className="tf-surface-alt flex flex-wrap items-center gap-4 px-3 py-2 text-xs">
        <span className="flex items-center gap-1.5 font-semibold text-tf-green">
          <CheckCircle2 className="h-4 w-4" />
          {t('rules.simulator.matched_rule')}:{' '}
          <span className="text-tf-primary">
            {localizeEngineRuleName(simResult.matchedRuleName, t)}
          </span>
        </span>
        <span className="font-mono text-tf-accent">
          {t('rules.simulator.resulting_action')}:{' '}
          {simResult.action.type.toUpperCase()}{' '}
          {simResult.action.targetId
            ? `(${simResult.action.targetId})`
            : ''}
        </span>
        {simResult.resolvedFromFakeIp && simResult.effectiveDomain && (
          <span className="rounded bg-tf-cyan/20 px-2 py-0.5 font-mono text-[11px] text-tf-cyan">
            {t('rules.simulator.fake_ip_resolved')}:{' '}
            {simResult.effectiveDomain}
          </span>
        )}
      </div>
    )}
  </form>
  );
};
