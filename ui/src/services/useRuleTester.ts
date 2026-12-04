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
import type { FormEvent } from 'react';
import { UI_CONFIG } from '../config/constants';
import type {
  ConnectionRequest,
  RuleEvaluationResult
} from '../types/routeward';
import { expandSiteCheckHosts, normalizeDomainPatterns } from './domain';

export interface SiteCheckEntry {
  host: string;
  result: RuleEvaluationResult | null;
}

interface UseRuleTesterParams {
  onEvaluateRule: (
    req: ConnectionRequest
  ) => Promise<RuleEvaluationResult | null>;
}

/** State and handlers of the rule simulator and the plain-language site tester. */
export const useRuleTester = (params: UseRuleTesterParams) => {
  const { onEvaluateRule } = params;

  // Simulator state
  const [simProc, setSimProc] = useState('firefox.exe');
  const [simHost, setSimHost] = useState('198.18.0.2');
  const [simPort, setSimPort] = useState<number>(UI_CONFIG.DEFAULT_TEST_PORT);
  const [simResult, setSimResult] = useState<RuleEvaluationResult | null>(null);
  const [simpleSiteQuery, setSimpleSiteQuery] = useState('');
  const [simpleSiteResults, setSimpleSiteResults] = useState<SiteCheckEntry[]>(
    []
  );

  const handleRunSimulator = async (e: FormEvent) => {
    e.preventDefault();
    const res = await onEvaluateRule({
      processName: simProc,
      targetHost: simHost,
      targetPort: simPort,
      protocol: 'tcp'
    });
    setSimResult(res);
  };

  const handleRunSimpleSiteCheck = async (e: FormEvent) => {
    e.preventDefault();
    const raw = simpleSiteQuery.trim();
    if (!raw) return;
    const normalized = normalizeDomainPatterns(raw);
    const host =
      normalized.primaryDomain ||
      (normalized.patterns[0] || raw).replace(/^\*\./, '');
    const entries: SiteCheckEntry[] = [];
    for (const checkedHost of expandSiteCheckHosts(host)) {
      const result = await onEvaluateRule({
        processName: UI_CONFIG.SITE_TESTER_PROCESS,
        targetHost: checkedHost,
        targetPort: UI_CONFIG.DEFAULT_TEST_PORT,
        protocol: 'tcp'
      });
      entries.push({ host: checkedHost, result });
    }
    setSimpleSiteResults(entries);
  };

  return {
    simProc,
    setSimProc,
    simHost,
    setSimHost,
    simPort,
    setSimPort,
    simResult,
    simpleSiteQuery,
    setSimpleSiteQuery,
    simpleSiteResults,
    handleRunSimulator,
    handleRunSimpleSiteCheck
  };
};
