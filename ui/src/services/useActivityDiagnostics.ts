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

import { useCallback, useRef, useState } from 'react';
import type { Dispatch, SetStateAction } from 'react';
import type { ActivitySubtab } from '../components/ActivitySubtabs';
import type { NavTabId } from '../components/CommandPaletteModal';
import { UI_CONFIG } from '../config/constants';
import type {
  BlockedSummaryEntry,
  Finding,
  FixAction,
  QueryLogsRequest
} from '../types/routeward';
import type { AppTranslate, PushToast } from './appTypes';
import { routewardClient } from './ipc';
import type { LogsJump } from './logQuery';
import { useBlockedSummary } from './useBlockedSummary';

interface UseActivityDiagnosticsParams {
  t: AppTranslate;
  activeTab: NavTabId;
  setActiveTab: Dispatch<SetStateAction<NavTabId>>;
  setProxyOutageDetected: Dispatch<SetStateAction<boolean>>;
  testAndRecordProxy: (
    proxyId: string
  ) => Promise<{ reachable: boolean } | null>;
  handleTemporaryPause: (minutes: number) => Promise<void>;
  pushToast: PushToast;
}

/** Activity sub-tabs, blocked summary, logs jump, diagnostics analyzer and the fixes it proposes. */
export const useActivityDiagnostics = (params: UseActivityDiagnosticsParams) => {
  const {
    t,
    activeTab,
    setActiveTab,
    setProxyOutageDetected,
    testAndRecordProxy,
    handleTemporaryPause,
    pushToast
  } = params;
  const [activitySubtab, setActivitySubtab] =
    useState<ActivitySubtab>('connections');
  const [logsJump, setLogsJump] = useState<LogsJump | null>(null);
  const [diagnosticsRequest, setDiagnosticsRequest] = useState<{
    tab: 'logs' | 'checkup';
  } | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [analyzing, setAnalyzing] = useState(false);
  const [analyzed, setAnalyzed] = useState(false);
  const [analyzerError, setAnalyzerError] = useState(false);
  const [showExportModal, setShowExportModal] = useState(false);
  const logsJumpSeq = useRef(0);

  const loadBlocked = useCallback(() => routewardClient.getBlocked(), []);
  const blocked = useBlockedSummary(
    activeTab === 'activity' && activitySubtab === 'blocked',
    loadBlocked
  );
  const queryLogs = useCallback(
    (req: QueryLogsRequest) => routewardClient.queryLogs(req),
    []
  );

  const [blockedFocus, setBlockedFocus] = useState<Partial<BlockedSummaryEntry> | null>(null);

  const openBlockedTab = () => {
    setActivitySubtab('blocked');
    setActiveTab('activity');
  };

  const openLogsFor = (target: {
    connectionId?: string;
    pid?: number;
    centerMs: number;
  }) => {
    logsJumpSeq.current += 1;
    setLogsJump({ ...target, nonce: logsJumpSeq.current });
    setDiagnosticsRequest({ tab: 'logs' });
    setActiveTab('settings');
  };

  const runAnalyzer = () => {
    setAnalyzing(true);
    setAnalyzerError(false);
    routewardClient
      .analyzeDiagnostics()
      .then((res) => {
        setFindings(res.findings ?? []);
        setAnalyzed(true);
      })
      .catch(() => setAnalyzerError(true))
      .finally(() => setAnalyzing(false));
  };

  const openCheckup = () => {
    setDiagnosticsRequest({ tab: 'checkup' });
    setActiveTab('settings');
    runAnalyzer();
  };

  const handleFix = (fix: FixAction) => {
    switch (fix.type) {
      case 'openProxy':
        setActiveTab('proxy');
        break;
      case 'testProxy':
        void testAndRecordProxy(fix.id).then((report) => {
          setProxyOutageDetected(!report?.reachable);
          pushToast(
            report?.reachable
              ? t('app.toast.proxy.tested')
              : t('app.toast.proxy.unreachable'),
            report?.reachable ? 'success' : 'error'
          );
        });
        break;
      case 'unblock':
        setBlockedFocus(fix.key);
        openBlockedTab();
        break;
      case 'editRule':
        setActiveTab('apps');
        break;
      case 'pauseProtection':
        void handleTemporaryPause(UI_CONFIG.OUTAGE_PAUSE_MINUTES);
        break;
      case 'openSetting':
        setActiveTab('settings');
        break;
      default:
        break;
    }
  };

  return {
    activitySubtab,
    setActivitySubtab,
    logsJump,
    diagnosticsRequest,
    findings,
    analyzing,
    analyzed,
    analyzerError,
    showExportModal,
    setShowExportModal,
    queryLogs,
    blocked,
    blockedFocus,
    setBlockedFocus,
    openBlockedTab,
    openLogsFor,
    runAnalyzer,
    openCheckup,
    handleFix
  };
};
