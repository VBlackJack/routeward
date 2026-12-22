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

import React, { Suspense, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { UI_CONFIG } from './config/constants';
import { routewardClient } from './services/ipc';
import { useThemeForge } from './theme/ThemeForgeContext';
import { InterceptionMode, TrackedConnection } from './types/routeward';
import { getFriendlyAppName, slugifyRuleKey } from './services/friendly';
import {
  computeProtectionHealth,
  isRecentProxyFailure,
  protectionHealthTexts,
  protectionHealthParams,
  resolveProxyEvidence,
  resolveProxyReachability
} from './services/protectionHealth';
import {
  connectionDestination,
  destinationCriteria,
  isLocalDestination
} from './services/destination';
import { mainProxy } from './services/proxyTargets';
import { useInterceptionStatus } from './services/useInterceptionStatus';
import { isUnidentifiedProgram } from './services/programIdentity';
import { useTicker } from './services/useTicker';
import {
  LiveConnectionsView,
  LiveDashboardView,
  LiveSettingsView,
  LiveTroubleshootModal
} from './components/LiveViews';
import { ProxiesView } from './components/ProxiesView';
import { RulesView } from './components/RulesView';
import {
  CommandPaletteModal,
  NavTabId
} from './components/CommandPaletteModal';
import { AppHeader } from './components/AppHeader';
import {
  AutoStartErrorBanner,
  DaemonDisconnectedBanner,
  InterceptionStoppedBanner,
  ModeRestartBanner,
  NotElevatedBanner,
  ProcessDaemonBanner,
  ProxyOutageBanner,
  ServiceNoticeBanner
} from './components/AppBanners';
import {
  DiagnosticExportModal,
  GlossaryModal,
  ProcessLauncherModal,
  QuickSetupWizardModal,
  ThemeForgeModal
} from './components/AppLazyModals';
import { AppStatusBar } from './components/AppStatusBar';
import { AppTabBar } from './components/AppTabBar';
import { DropOverlay } from './components/DropOverlay';
import { ConfirmApplyModal } from './components/ConfirmApplyModal';
import { ActivitySubtabs } from './components/ActivitySubtabs';
import { AnalyzerPanel } from './components/AnalyzerPanel';
import { BlockedView } from './components/BlockedView';
import { ToastStack } from './components/ToastStack';
import { useUnblockFlow } from './components/useUnblockFlow';

import { canStartDaemonFromUi } from './services/platform';
import { useActivityDiagnostics } from './services/useActivityDiagnostics';
import { useEngineControl } from './services/useEngineControl';
import { useExperienceMode } from './services/useExperienceMode';
import { useFileDrop } from './services/useFileDrop';
import { useGlobalShortcuts } from './services/useGlobalShortcuts';
import { useLocaleSync } from './services/useLocaleSync';
import { useNetworkAutoSwitch } from './services/useNetworkAutoSwitch';
import { useProfiles } from './services/useProfiles';
import { useProtectionPresets } from './services/useProtectionPresets';
import { useProxies } from './services/useProxies';
import { useSetupWizard } from './services/useSetupWizard';
import { useSystemIntegration } from './services/useSystemIntegration';
import { useToasts } from './services/useToasts';
import {
  useRouteWardBlockedCount,
  useRouteWardDiagnostics,
  useRouteWardFakeIpCount,
  useRouteWardProfile,
  useRouteWardRecentKillSwitchFailure
} from './services/useRouteWardState';

export const App: React.FC = () => {
  const { t, i18n } = useTranslation();
  const { activePalette, activeAccent } = useThemeForge();

  const [activeTab, setActiveTab] = useState<NavTabId>('home');
  const { experienceMode, handleSetExperienceMode } = useExperienceMode();
  const [showThemeModal, setShowThemeModal] = useState(false);
  const [showCommandPalette, setShowCommandPalette] = useState(false);
  const [showLauncherModal, setShowLauncherModal] = useState(false);
  const [showGlossaryModal, setShowGlossaryModal] = useState(false);
  const [showTroubleshootModal, setShowTroubleshootModal] = useState(false);
  const [verifyRequestId, setVerifyRequestId] = useState(0);

  const profile = useRouteWardProfile();
  const diagnostics = useRouteWardDiagnostics();
  // Only derived scalars live here; the live slices are read by the views that show them.
  const blockedCount = useRouteWardBlockedCount();
  const fakeIpCount = useRouteWardFakeIpCount();
  const traffic = {
    rules: profile.rules,
    defaultAction: profile.defaultAction,
    proxies: profile.proxies,
    chains: profile.chains
  };
  const activePrimaryProxy = mainProxy(traffic, Date.now());
  const recentKillSwitchFailure = useRouteWardRecentKillSwitchFailure(
    activePrimaryProxy?.id ?? null
  );
  // The age of the proxy evidence changes the status without any new data.
  useTicker(UI_CONFIG.HEALTH_REFRESH_TICK_MS);
  /** Connection whose address waits for a confirmation before being allowed. */
  const [pendingAllow, setPendingAllow] = useState<TrackedConnection | null>(null);
  /** Process number of the daemon whose "outside the service" notice was dismissed. */
  const [dismissedDaemonNotice, setDismissedDaemonNotice] = useState<
    number | null | undefined
  >(undefined);

  const { handleSetLanguage, handleToggleLanguage } = useLocaleSync({ i18n });
  const {
    showWizardModal,
    setShowWizardModal,
    wizardCompleted,
    markWizardCompleted
  } = useSetupWizard({ daemonConnected: diagnostics.daemonConnected });

  const { toasts, dismissToast, pushToast, pushErrorToast, runMutation } =
    useToasts({ t, i18n });

  useEffect(() => {
    const abortController = new AbortController();
    routewardClient.startRealtimeStream(abortController.signal);
    return () => {
      abortController.abort();
    };
  }, []);

  useGlobalShortcuts({ showCommandPalette, setShowCommandPalette, setActiveTab });

  const {
    startingDaemon,
    togglingEngine,
    showServiceNotice,
    setShowServiceNotice,
    handleStartDaemon,
    handleStartAndEnableProtection,
    handleStartFromHome,
    handleToggleEngine,
    handleRestartProtection,
    handleTemporaryPause
  } = useEngineControl({
    t,
    i18n,
    diagnostics,
    wizardCompleted,
    setShowWizardModal,
    pushToast,
    pushErrorToast
  });

  const {
    systemProxyEnabled,
    pacEnabled,
    pacUrl,
    autostartEnabled,
    handleToggleSystemProxy,
    handleTogglePac,
    handleToggleAutostart
  } = useSystemIntegration({ t, pushToast, pushErrorToast });
  const {
    namedProfiles,
    handleSaveNamedProfile,
    handleSwitchNamedProfile,
    handleDeleteNamedProfile,
    handleResetToDefaults,
    handleExportProfile,
    handleImportProfileFile,
    handleDroppedFile
  } = useProfiles({
    t,
    daemonConnected: diagnostics.daemonConnected,
    profileId: profile.profileId,
    profileName: profile.name,
    pushToast,
    pushErrorToast,
    runMutation
  });
  const { currentNetworkName, networkProfileRules, handleSetNetworkProfileRule } =
    useNetworkAutoSwitch({
      t,
      daemonConnected: diagnostics.daemonConnected,
      profileId: profile.profileId,
      pushToast,
      pushErrorToast
    });
  const { draggingFile, dropZoneHandlers } = useFileDrop({ handleDroppedFile });

  const {
    pendingConfirm,
    setPendingConfirm,
    securityPolicy,
    handleApplyUseCase,
    handleToggleAllShields
  } = useProtectionPresets({
    t,
    profile,
    pushToast,
    pushErrorToast,
    runMutation
  });

  const {
    proxyTests,
    outageDismissedForKey,
    setOutageDismissedForKey,
    recordProxyTestReport,
    forgetProxyTest,
    printOf,
    testAndRecordProxy,
    testAddedProxies,
    handleToggleSimpleFailover,
    handleRemoveProxyWithCleanup,
    handleSetPrimaryProxy,
    handlePasteProxyFromClipboard
  } = useProxies({
    t,
    daemonConnected: diagnostics.daemonConnected,
    profile,
    pushToast,
    pushErrorToast,
    runMutation
  });

  /** "Let through" from the troubleshooter: one direct rule per app or site, with an undo. */
  const allowDirect = (params: {
    id: string;
    name: string;
    processPatterns: string[];
    domainPatterns: string[];
    ipCidrs?: string[];
    toastKey: string;
    subject: string;
  }) => {
    const previousRule = profile.rules.find((r) => r.id === params.id) ?? null;
    runMutation(
      () =>
        routewardClient.upsertRule({
          id: params.id,
          name: params.name,
          enabled: true,
          priority: UI_CONFIG.TROUBLESHOOT_RULE_PRIORITY,
          processPatterns: params.processPatterns,
          domainPatterns: params.domainPatterns,
          ipCidrs: params.ipCidrs ?? [],
          portRanges: [],
          protocol: 'any',
          action: { type: 'direct' }
        }),
      () => {
        pushToast(t(params.toastKey, { name: params.subject }), 'success', {
          label: t('app.toast.undo'),
          onAction: () => {
            runMutation(
              () =>
                previousRule
                  ? routewardClient.upsertRule(previousRule)
                  : routewardClient.removeRule(params.id),
              () => pushToast(t('app.toast.undo_applied'), 'info')
            );
          }
        });
        setShowTroubleshootModal(false);
      }
    );
  };

  /** "Allow this site / address" from the troubleshooter and the activity list. */
  const applyAllowDestination = (conn: TrackedConnection) => {
    const destination = connectionDestination(conn, diagnostics.fakeIpCidr);
    allowDirect({
      id: `rule-unblock-site-${slugifyRuleKey(destination)}`,
      name: t('troubleshoot.rules.site_direct', { name: destination }),
      processPatterns: [],
      ...destinationCriteria(destination),
      // For an unidentified program only the saved rule, and its reach, are certain.
      toastKey: isUnidentifiedProgram(conn.processName, conn.processPath)
        ? 'programs.unidentified.toast_saved'
        : 'troubleshoot.toast.site_allowed',
      subject: destination
    });
  };

  /** Without a program the rule opens to every one: a public address is confirmed first. */
  const allowDestination = (conn: TrackedConnection) => {
    if (
      isUnidentifiedProgram(conn.processName, conn.processPath) &&
      !isLocalDestination(connectionDestination(conn, diagnostics.fakeIpCidr))
    ) {
      setPendingAllow(conn);
      return;
    }
    applyAllowDestination(conn);
  };

  const isEngineRunning = diagnostics.daemonConnected && diagnostics.running;

  const {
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
  } = useActivityDiagnostics({
    t,
    activeTab,
    setActiveTab,
    testAndRecordProxy,
    handleTemporaryPause,
    pushToast
  });

  const unblockFlow = useUnblockFlow({
    rules: profile.rules,
    proxies: profile.proxies,
    chains: profile.chains,
    t,
    previewRuleChange: (req) => routewardClient.previewRuleChange(req),
    upsertRule: (rule) => routewardClient.upsertRule(rule),
    removeRule: (ruleId) => routewardClient.removeRule(ruleId),
    onCommand: (command, target) => {
      switch (command) {
        case 'testProxy': {
          const proxyId = target.proxyId ?? activePrimaryProxy?.id;
          if (proxyId) handleFix({ type: 'testProxy', id: proxyId });
          break;
        }
        case 'openProxy':
          setActiveTab('proxy');
          break;
        case 'pause':
          void handleTemporaryPause(UI_CONFIG.OUTAGE_PAUSE_MINUTES);
          break;
        case 'flushDns':
          runMutation(
            () => routewardClient.flushOsDnsCache(),
            () => pushToast(t('app.toast.dns.os_flushed'), 'info')
          );
          break;
        default:
          break;
      }
    },
    notify: pushToast,
    onError: (err) => pushErrorToast(err)
  });
  const nowMs = Date.now();
  const interception = useInterceptionStatus(diagnostics, togglingEngine || startingDaemon);
  const primaryTest = activePrimaryProxy ? proxyTests[activePrimaryProxy.id] : undefined;
  // Only read by the health model when the daemon reports no proxy status (older daemon).
  const legacyFailure = isRecentProxyFailure(
    recentKillSwitchFailure,
    activePrimaryProxy,
    primaryTest,
    nowMs
  );
  const proxyReachability = resolveProxyReachability(
    activePrimaryProxy,
    primaryTest?.reachable === false && activePrimaryProxy ? [activePrimaryProxy.id] : [],
    primaryTest?.reachable && activePrimaryProxy ? [activePrimaryProxy.id] : [],
    legacyFailure
  );
  const health = computeProtectionHealth({
    diagnostics,
    primaryProxy: activePrimaryProxy,
    proxyReachability,
    uiEvidence: primaryTest,
    uiTests: proxyTests,
    traffic,
    reportInterceptionStopped: interception.reportInterceptionStopped,
    killSwitchEnabled: securityPolicy.killSwitchEnabled,
    nowMs
  });
  const proxyChecks = diagnostics.proxyStatus
    ? Object.fromEntries(
        profile.proxies.map((p) => [
          p.id,
          resolveProxyEvidence(p.id, diagnostics.proxyStatus ?? [], proxyTests[p.id], nowMs)
        ])
      )
    : undefined;
  const healthTexts = protectionHealthTexts(health);
  const healthParams = protectionHealthParams(health, i18n.language, nowMs);
  /** Proxies marked as not responding on the proxy screen. */
  const unreachableProxyIds = profile.proxies
    .filter((p) =>
      diagnostics.proxyStatus
        ? resolveProxyEvidence(p.id, diagnostics.proxyStatus, proxyTests[p.id], nowMs)
            .check === 'fresh_down'
        : proxyTests[p.id]?.reachable === false
    )
    .map((p) => p.id);

  // A different primary proxy, or an outage that ended, starts with a clean slate.
  const primaryProxyId = health.focusProxyId;
  const proxyDown = health.state === 'active_proxy_unreachable';
  useEffect(() => {
    setOutageDismissedForKey(null);
  }, [primaryProxyId, proxyDown]);
  const outageKey = !proxyDown
    ? null
    : health.proxyCheck === null && legacyFailure
      ? `conn:${recentKillSwitchFailure?.id}`
      : `probe:${primaryProxyId}`;
  const showProxyOutageBanner =
    Boolean(outageKey) && outageKey !== outageDismissedForKey;
  const showDaemonNotice =
    diagnostics.daemonConnected &&
    diagnostics.daemonHost === 'process' &&
    dismissedDaemonNotice !== (diagnostics.daemonPid ?? null);

  const statusPillText = t(healthTexts.pill, healthParams);

  return (
    <div
      className="relative flex min-h-screen flex-col bg-tf-bg text-tf-primary"
      {...dropZoneHandlers}
    >
      {draggingFile && <DropOverlay />}
      {/* Minimal Header (Logo + Status on Left; Mode, Quick Help, Protection CTA on Right) */}
      <AppHeader
        experienceMode={experienceMode}
        activeTab={activeTab}
        daemonConnected={diagnostics.daemonConnected}
        togglingEngine={togglingEngine}
        isEngineRunning={isEngineRunning}
        healthTone={health.tone}
        statusPillText={statusPillText}
        onSetExperienceMode={handleSetExperienceMode}
        onOpenWizard={() => setShowWizardModal(true)}
        onOpenGlossary={() => setShowGlossaryModal(true)}
        onToggleEngine={() => {
          void handleToggleEngine(!isEngineRunning);
        }}
      />

      {/* Persistent Daemon Disconnected / Non-Elevated Warning Banner */}
      {!diagnostics.daemonConnected &&
        !(experienceMode === 'simple' && activeTab === 'home') && (
        <DaemonDisconnectedBanner
          experienceMode={experienceMode}
          osName={diagnostics.osName}
          startingDaemon={startingDaemon}
          onStart={handleStartFromHome}
        />
      )}

      {diagnostics.daemonConnected && !diagnostics.elevatedPrivileges && (
        <NotElevatedBanner
          osName={diagnostics.osName}
          startingDaemon={startingDaemon}
          onStartDaemon={handleStartDaemon}
        />
      )}

      {activeTab === 'home' &&
        diagnostics.daemonConnected &&
        !diagnostics.running &&
        diagnostics.autoStartErrorKey !== null &&
        i18n.exists(diagnostics.autoStartErrorKey) && (
          <AutoStartErrorBanner
            errorKey={diagnostics.autoStartErrorKey}
            togglingEngine={togglingEngine}
            onRetry={() => handleToggleEngine(true)}
          />
        )}

      {showServiceNotice && (
        <ServiceNoticeBanner onDismiss={() => setShowServiceNotice(false)} />
      )}

      {showProxyOutageBanner && outageKey && (
        <ProxyOutageBanner
          killSwitchEnabled={securityPolicy.killSwitchEnabled}
          onPause={() => {
            void handleTemporaryPause(UI_CONFIG.OUTAGE_PAUSE_MINUTES);
            setOutageDismissedForKey(outageKey);
          }}
          onCheckProxy={() => setActiveTab('proxy')}
          onDismiss={() => setOutageDismissedForKey(outageKey)}
        />
      )}

      {health.state === 'active_interception_stopped' && activeTab !== 'home' && (
        <InterceptionStoppedBanner
          busy={togglingEngine}
          onRestart={() => void handleRestartProtection()}
        />
      )}

      {interception.restartPending && (
        <ModeRestartBanner
          busy={togglingEngine}
          onRestart={() => void handleRestartProtection()}
        />
      )}

      {showDaemonNotice && (
        <ProcessDaemonBanner
          pid={diagnostics.daemonPid ?? null}
          startedAtEpochMs={diagnostics.daemonStartedAtEpochMs ?? null}
          onDismiss={() => setDismissedDaemonNotice(diagnostics.daemonPid ?? null)}
        />
      )}

      {/* Navigation Tabs */}
      <AppTabBar activeTab={activeTab} onSelectTab={setActiveTab} />

      {/* Main Content */}
      <main className="mx-auto w-full max-w-7xl flex-1 p-6">
        <div
          id={UI_CONFIG.NAV_TABPANEL_ID}
          role="tabpanel"
          aria-labelledby={`${UI_CONFIG.NAV_TAB_ID_PREFIX}${activeTab}`}
        >
        {activeTab === 'home' && (
          <LiveDashboardView
            diagnostics={diagnostics}
            securityPolicy={securityPolicy}
            experienceMode={experienceMode}
            proxies={profile.proxies}
            chains={profile.chains}
            rules={profile.rules}
            health={health}
            verifyRequestId={verifyRequestId}
            startingProtection={startingDaemon || togglingEngine}
            onToggleEngine={() => {
              void handleToggleEngine(!isEngineRunning);
            }}
            onTemporaryPause={handleTemporaryPause}
            onRestartProtection={() => void handleRestartProtection()}
            onStartAndEnableProtection={handleStartFromHome}
            onApplyUseCase={handleApplyUseCase}
            onTestPrimaryProxy={async (proxyId) => {
              try {
                const print = printOf(proxyId);
                const report = await routewardClient.testProxy(proxyId);
                recordProxyTestReport(proxyId, report, print);
                if (report?.reachable) {
                  pushToast(t('app.toast.proxy.tested'), 'success');
                } else {
                  pushToast(t('app.toast.proxy.unreachable'), 'error');
                }
                return report;
              } catch (err) {
                pushErrorToast(err);
                return null;
              }
            }}
            onCheckDirectIp={() => routewardClient.getDirectIp()}
            onPasteFromClipboard={handlePasteProxyFromClipboard}
            onNavigateProxy={() => setActiveTab('proxy')}
            onUpdateSecurityPolicy={(partial) => {
              runMutation(() => routewardClient.updateSecurityPolicy(partial));
            }}
            onOpenWizard={() => setShowWizardModal(true)}
            onOpenTroubleshoot={() => setShowTroubleshootModal(true)}
            onOpenBlocked={() => {
              setBlockedFocus(null);
              openBlockedTab();
            }}
            onNavigateRules={() => setActiveTab('apps')}
            onSwitchToExpert={() => handleSetExperienceMode('expert')}
          />
        )}

        {activeTab === 'apps' && (
          <RulesView
            rules={profile.rules}
            proxies={profile.proxies}
            chains={profile.chains}
            osName={diagnostics.osName}
            experienceMode={experienceMode}
            onEvaluateRule={(req) => routewardClient.evaluateRule(req)}
            onAddRule={(rule) => {
              const isUpdate = profile.rules.some((r) => r.id === rule.id);
              runMutation(
                () => routewardClient.upsertRule(rule),
                () =>
                  pushToast(
                    t(
                      isUpdate
                        ? 'app.toast.rule.updated'
                        : 'app.toast.rule.created'
                    ),
                    isUpdate ? 'info' : 'success'
                  )
              );
            }}
            onToggleRule={(id) => {
              runMutation(
                () => routewardClient.toggleRuleEnabled(id),
                () => pushToast(t('app.toast.rule.updated'), 'info')
              );
            }}
            onReorderRule={(id, dir) => {
              runMutation(() => routewardClient.reorderRulePriority(id, dir));
            }}
            onRemoveRule={(id) => {
              const removedRule = profile.rules.find((r) => r.id === id) ?? null;
              runMutation(
                () => routewardClient.removeRule(id),
                () =>
                  pushToast(
                    t('app.toast.rule.deleted'),
                    'warning',
                    removedRule
                      ? {
                          label: t('app.toast.undo'),
                          onAction: () => {
                            runMutation(
                              () => routewardClient.upsertRule(removedRule),
                              () => pushToast(t('app.toast.undo_applied'), 'info')
                            );
                          }
                        }
                      : undefined
                  )
              );
            }}
            onImportFoxyProxy={async (jsonText, processPatterns) => {
              try {
                const res = await routewardClient.importFoxyProxyJson(
                  jsonText,
                  processPatterns
                );
                pushToast(
                  t('app.toast.foxyproxy.imported', { count: res.rules.length }),
                  'success'
                );
                return res;
              } catch (err) {
                pushErrorToast(err, 'app.toast.foxyproxy.import_error');
                return null;
              }
            }}
            onListSystemApps={() => routewardClient.listSystemApplications()}
            onMissingProxy={() => {
              pushToast(t('app.toast.proxy.required_for_rule'), 'warning');
              setActiveTab('proxy');
            }}
          />
        )}

        {activeTab === 'proxy' && (
          <ProxiesView
            proxies={profile.proxies}
            chains={profile.chains}
            rules={profile.rules}
            unreachableProxyIds={unreachableProxyIds}
            proxyChecks={proxyChecks}
            experienceMode={experienceMode}
            onDetectExistingProxies={() =>
              routewardClient.detectExistingProxiesStrict()
            }
            onTestProxy={async (id) => {
              try {
                const print = printOf(id);
                const report = await routewardClient.testProxy(id);
                recordProxyTestReport(id, report, print);
                if (report?.reachable) {
                  pushToast(t('app.toast.proxy.tested'), 'success');
                } else {
                  pushToast(t('app.toast.proxy.unreachable'), 'error');
                }
              } catch (err) {
                pushErrorToast(err);
              }
            }}
            onTestAllProxies={async () => {
              try {
                const reports = await routewardClient.testAllProxies();
                reports.forEach((report) =>
                  recordProxyTestReport(report.proxyId, report)
                );
                pushToast(t('app.toast.proxy.tested'));
              } catch (err) {
                pushErrorToast(err);
              }
            }}
            onAddProxy={(node) => {
              const isNewProxy = !profile.proxies.some((p) => p.id === node.id);
              if (node.auth?.password) {
                forgetProxyTest(node.id);
              }
              runMutation(
                () => routewardClient.upsertProxy(node),
                () => {
                  pushToast(t('app.toast.proxy.added'));
                  if (
                    isNewProxy &&
                    node.enabled &&
                    diagnostics.daemonConnected
                  ) {
                    void testAndRecordProxy(node.id);
                  }
                }
              );
            }}
            onImportUris={(text) => {
              const knownIds = new Set(profile.proxies.map((p) => p.id));
              runMutation(
                () => routewardClient.importProxyUris(text),
                (count) => {
                  if (count > 0) {
                    pushToast(t('app.toast.proxy.imported_uris', { count }));
                    testAddedProxies(knownIds);
                  } else {
                    pushToast(t('proxies.import.none_added'), 'warning');
                  }
                }
              );
            }}
            onCopyUri={() => {
              pushToast(t('app.toast.proxy.copied_uri'), 'info');
            }}
            onRemoveProxy={(id) => {
              void handleRemoveProxyWithCleanup(id);
            }}
            onAddChain={(chain) => {
              runMutation(() => routewardClient.upsertChain(chain));
            }}
            onRemoveChain={(id) => {
              runMutation(() => routewardClient.removeChain(id));
            }}
            onToggleSimpleFailover={handleToggleSimpleFailover}
            onSetPrimaryProxy={handleSetPrimaryProxy}
            onPasteFromClipboard={handlePasteProxyFromClipboard}
          />
        )}

        {activeTab === 'activity' && (
          <ActivitySubtabs
            value={activitySubtab}
            onChange={setActivitySubtab}
            blockedCount={blockedCount}
          />
        )}

        {activeTab === 'activity' && activitySubtab === 'blocked' && (
          <BlockedView
            entries={blocked.entries}
            counters={blocked.counters}
            rules={profile.rules}
            proxies={profile.proxies}
            chains={profile.chains}
            loading={blocked.loading}
            error={blocked.error}
            onRefresh={blocked.refresh}
            onChoose={(target, option, duration) => {
              void unblockFlow.choose(target, option, duration);
            }}
            onSeeLogs={(entry) =>
              openLogsFor({
                connectionId: entry.lastConnectionId,
                pid: entry.lastPid,
                centerMs: Date.parse(entry.lastSeen)
              })
            }
            onOpenCheckup={openCheckup}
            focus={blockedFocus}
            onClearFocus={() => setBlockedFocus(null)}
          />
        )}

        {activeTab === 'activity' && activitySubtab === 'connections' && (
          <LiveConnectionsView
            proxies={profile.proxies}
            chains={profile.chains}
            rules={profile.rules}
            experienceMode={experienceMode}
            engineRunning={isEngineRunning}
            onAllowAddress={allowDestination}
            fakeIpCidr={diagnostics.fakeIpCidr}
            onEnableProtection={() => {
              if (diagnostics.daemonConnected) {
                void handleToggleEngine(true);
              } else if (canStartDaemonFromUi(diagnostics.osName)) {
                void handleStartAndEnableProtection();
              }
            }}
            onScanOsSockets={async () => {
              try {
                await routewardClient.scanRealOsSockets();
                pushToast(t('app.toast.connection.os_scanned'), 'info');
              } catch (err) {
                pushErrorToast(err);
              }
            }}
            onClearClosed={() => {
              runMutation(() => routewardClient.clearClosedConnections());
            }}
            onTerminateConnection={(connId) => {
              runMutation(
                () => routewardClient.terminateConnection(connId),
                () => pushToast(t('app.toast.connection.terminated'), 'warning')
              );
            }}
            onQuickCreateRule={(rule) => {
              runMutation(
                () => routewardClient.upsertRule(rule),
                () => pushToast(t('app.toast.rule.created'))
              );
            }}
            onMissingProxy={() => {
              pushToast(t('app.toast.proxy.required_for_rule'), 'warning');
              setActiveTab('proxy');
            }}
            onSwitchToExpert={() => handleSetExperienceMode('expert')}
            onExportActivity={(fmt) => {
              pushToast(
                t('app.toast.connection.exported', { format: fmt.toUpperCase() }),
                'info'
              );
            }}
            onSeeLogs={(conn) =>
              openLogsFor({
                connectionId: conn.id,
                pid: conn.pid,
                centerMs: Date.parse(conn.startedAt)
              })
            }
          />
        )}

        {activeTab === 'settings' && (
          <LiveSettingsView
            diagnostics={diagnostics}
            securityPolicy={securityPolicy}
            experienceMode={experienceMode}
            systemProxyEnabled={systemProxyEnabled}
            activePaletteDisplayName={activePalette.displayName}
            activeAccent={activeAccent}
            language={i18n.language.startsWith('fr') ? 'fr' : 'en'}
            onUpdateSecurityPolicy={(partial) => {
              runMutation(() => routewardClient.updateSecurityPolicy(partial));
            }}
            onToggleAllShields={handleToggleAllShields}
            onSetInterceptionMode={(mode: InterceptionMode) => {
              runMutation(() => routewardClient.setInterceptionMode(mode));
            }}
            onToggleSystemProxy={handleToggleSystemProxy}
            onOpenThemeForge={() => setShowThemeModal(true)}
            onToggleLanguage={handleSetLanguage}
            onOpenWizard={() => setShowWizardModal(true)}
            onOpenGlossary={() => setShowGlossaryModal(true)}
            onOpenLauncher={() => setShowLauncherModal(true)}
            onImportProfile={handleImportProfileFile}
            onExportProfile={handleExportProfile}
            onAllocateDns={(dom) => {
              runMutation(() => routewardClient.allocateFakeIp(dom));
            }}
            onFlushDns={() => {
              runMutation(
                () => routewardClient.flushFakeIps(),
                () => pushToast(t('app.toast.dns.flushed'), 'info')
              );
            }}
            onClearLogs={() => {
              runMutation(() => routewardClient.clearLogs());
            }}
            onQueryLogs={queryLogs}
            logsJump={logsJump}
            diagnosticsRequest={diagnosticsRequest}
            checkupPanel={
              <AnalyzerPanel
                findings={findings}
                proxies={profile.proxies}
                rules={profile.rules}
                loading={analyzing}
                error={analyzerError}
                analyzed={analyzed}
                onRun={runAnalyzer}
                onFix={handleFix}
                onExport={() => setShowExportModal(true)}
              />
            }
            pacEnabled={pacEnabled}
            pacUrl={pacUrl}
            autostartEnabled={autostartEnabled}
            profiles={namedProfiles}
            onTogglePac={handleTogglePac}
            onCopyPacUrl={() => {
              pushToast(t('app.toast.system.pac_copied'), 'info');
            }}
            onToggleAutostart={handleToggleAutostart}
            onSaveNamedProfile={handleSaveNamedProfile}
            onSwitchNamedProfile={handleSwitchNamedProfile}
            onDeleteNamedProfile={handleDeleteNamedProfile}
            onResetToDefaults={handleResetToDefaults}
            currentNetworkName={currentNetworkName}
            networkProfileRules={networkProfileRules}
            onSetNetworkProfileRule={handleSetNetworkProfileRule}
          />
        )}
        </div>
      </main>

      {/* Persistent Technical Status Bar (Expert Mode only) */}
      {experienceMode === 'expert' && (
        <AppStatusBar
          isEngineRunning={
            isEngineRunning && health.state !== 'active_interception_stopped'
          }
          relayTcpEndpoint={diagnostics.relayTcpEndpoint}
          fakeIpCidr={diagnostics.fakeIpCidr}
          fakeIpCount={fakeIpCount}
          killSwitchEnabled={securityPolicy.killSwitchEnabled}
          paletteDisplayName={activePalette.displayName}
        />
      )}

      {/* Floating ThemeForge Toasts */}
      <ToastStack toasts={toasts} onDismiss={dismissToast} />

      <Suspense fallback={null}>
        {showThemeModal && (
          <ThemeForgeModal onClose={() => setShowThemeModal(false)} />
        )}

      {showGlossaryModal && (
        <GlossaryModal
          experienceMode={experienceMode}
          onClose={() => setShowGlossaryModal(false)}
        />
      )}

      {showTroubleshootModal && (
        <LiveTroubleshootModal
          fakeIpCidr={diagnostics.fakeIpCidr}
          health={health}
          onTestProxy={() => {
            if (activePrimaryProxy) {
              void testAndRecordProxy(activePrimaryProxy.id).then((report) => {
                pushToast(
                  report?.reachable
                    ? t('app.toast.proxy.tested')
                    : t('app.toast.proxy.unreachable'),
                  report?.reachable ? 'success' : 'error'
                );
              });
            }
          }}
          onPauseProtection={(minutes) => {
            void handleTemporaryPause(minutes);
            setShowTroubleshootModal(false);
          }}
          onChangeProxy={() => {
            setShowTroubleshootModal(false);
            setActiveTab('proxy');
          }}
          onAllowAppDirect={(conn) => {
            const name = getFriendlyAppName(conn.processName).displayName;
            allowDirect({
              id: `rule-unblock-app-${slugifyRuleKey(conn.processName)}`,
              name: t('troubleshoot.rules.app_direct', { name }),
              processPatterns: [conn.processName],
              domainPatterns: [],
              toastKey: 'troubleshoot.toast.app_allowed',
              subject: name
            });
          }}
          onAllowSiteDirect={allowDestination}
          onClose={() => setShowTroubleshootModal(false)}
        />
      )}

      {showWizardModal && (
        <QuickSetupWizardModal
          proxies={profile.proxies}
          chains={profile.chains}
          currentMode={experienceMode}
          onImportUris={async (text) => {
            await routewardClient.importProxyUris(text);
            return routewardClient.getProfile().proxies;
          }}
          onAddProxy={async (node) => {
            await routewardClient.upsertProxy(node);
            return routewardClient.getProfile().proxies;
          }}
          onRemoveProxy={(proxyId) => routewardClient.removeProxy(proxyId)}
          onSetPrimaryProxy={async (proxyId) => {
            await routewardClient.setPrimaryProxy(proxyId);
            return routewardClient.getProfile().proxies;
          }}
          onTestProxy={(proxyId) => testAndRecordProxy(proxyId)}
          onDetectExistingProxies={() =>
            routewardClient.detectExistingProxiesStrict()
          }
          onEnableProtection={async () => {
            const current = routewardClient.getDiagnostics();
            if (!current.daemonConnected) {
              return false;
            }
            if (current.running) {
              return true;
            }
            return handleToggleEngine(true);
          }}
          onAddRule={(rule) => routewardClient.upsertRule(rule)}
          onSelectMode={(mode) => handleSetExperienceMode(mode)}
          onError={(err) => pushErrorToast(err)}
          onComplete={(hasEnabledProxy) => {
            markWizardCompleted();
            pushToast(
              t(
                hasEnabledProxy === false
                  ? 'app.toast.wizard.completed_direct_no_proxy'
                  : 'app.toast.wizard.completed'
              ),
              hasEnabledProxy === false ? 'info' : 'success'
            );
          }}
          onConfigSaved={markWizardCompleted}
          onVerifyProtection={() => {
            setShowWizardModal(false);
            setActiveTab('home');
            setVerifyRequestId((prev) => prev + 1);
          }}
          onClose={() => setShowWizardModal(false)}
        />
      )}

      {unblockFlow.element}

      {showExportModal && (
        <DiagnosticExportModal
          onCollect={(req) => routewardClient.collectDiagnostics(req)}
          onClose={() => setShowExportModal(false)}
          onDownloaded={(fileName) => {
            setShowExportModal(false);
            pushToast(t('diagnostics.export.done', { name: fileName }), 'success');
          }}
        />
      )}

      {pendingConfirm && (
        <ConfirmApplyModal
          title={pendingConfirm.title}
          intro={pendingConfirm.intro}
          changes={pendingConfirm.changes}
          onConfirm={() => {
            const confirmed = pendingConfirm;
            setPendingConfirm(null);
            confirmed.onConfirm();
          }}
          onCancel={() => setPendingConfirm(null)}
        />
      )}

      {pendingAllow && (
        <ConfirmApplyModal
          title={t('programs.unidentified.confirm_title')}
          intro={t('programs.unidentified.confirm_intro', {
            name: connectionDestination(pendingAllow, diagnostics.fakeIpCidr)
          })}
          changes={[]}
          onConfirm={() => {
            const confirmed = pendingAllow;
            setPendingAllow(null);
            applyAllowDestination(confirmed);
          }}
          onCancel={() => setPendingAllow(null)}
        />
      )}

      {showLauncherModal && (
        <ProcessLauncherModal
          relayEndpoint={diagnostics.relayTcpEndpoint}
          relayHttpEndpoint={diagnostics.relayHttpEndpoint}
          onLaunch={async (exe, args) => {
            try {
              await routewardClient.launchProcessWithProxy(exe, args);
              pushToast(t('app.toast.system.process_launched', { exe }));
            } catch (err) {
              pushToast(t('app.toast.system.process_launch_error'), 'error');
              throw err;
            }
          }}
          onClose={() => setShowLauncherModal(false)}
        />
      )}
      </Suspense>

      {showCommandPalette && (
        <CommandPaletteModal
          experienceMode={experienceMode}
          onClose={() => setShowCommandPalette(false)}
          onNavigate={(tab) => setActiveTab(tab)}
          onToggleEngine={() => {
            void handleToggleEngine(!isEngineRunning);
          }}
          onTestAllProxies={async () => {
            try {
              const reports = await routewardClient.testAllProxies();
              reports?.forEach((report) =>
                recordProxyTestReport(report.proxyId, report)
              );
              pushToast(t('app.toast.proxy.tested'));
            } catch (err) {
              pushErrorToast(err);
            }
          }}
          onFlushDns={() => {
            runMutation(
              () => routewardClient.flushFakeIps(),
              () => pushToast(t('app.toast.dns.flushed'), 'info')
            );
          }}
          onToggleKillSwitch={() => {
            runMutation(() =>
              routewardClient.updateSecurityPolicy({
                killSwitchEnabled: !securityPolicy.killSwitchEnabled
              })
            );
          }}
          onOpenThemeForge={() => setShowThemeModal(true)}
          onSwitchLanguage={handleToggleLanguage}
        />
      )}
    </div>
  );
};
