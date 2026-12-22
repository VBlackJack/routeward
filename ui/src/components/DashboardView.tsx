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

import React, { useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Activity,
  ArrowDownLeft,
  ArrowUpRight,
  Cpu,
  Globe,
  Lock,
  Server,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Wand2
} from 'lucide-react';
import { formatBytes, formatSampleTime } from '../services/format';
import {
  computeProtectionHealth,
  protectionHealthTexts,
  protectionHealthParams,
  ProtectionHealth
} from '../services/protectionHealth';
import { getExecutableLabel } from '../services/programIdentity';
import { UseCaseId } from '../services/protectionPresets';
import {
  ProxyChain,
  ProxyHealthReport,
  ProxyNode,
  RoutingRule,
  SecurityPolicyConfig,
  SystemDiagnostics,
  TelemetrySnapshot
} from '../types/routeward';
import { HelpTooltip } from './HelpTooltip';
import { ExperienceMode } from './QuickSetupWizardModal';
import { SimpleDashboardView } from './SimpleDashboardView';
import { BlockedShortcut } from './BlockedShortcut';

export type DashboardUseCaseId = UseCaseId;

export interface DashboardViewProps {
  telemetry: TelemetrySnapshot;
  diagnostics: SystemDiagnostics;
  dnsCount: number;
  securityPolicy: SecurityPolicyConfig;
  experienceMode: ExperienceMode;
  proxies?: ProxyNode[];
  chains?: ProxyChain[];
  rules?: RoutingRule[];
  /** The shared protection state; computed from the diagnostics when the parent gives none. */
  health?: ProtectionHealth;
  /** Changes each time the user asks for a protection check from outside (for example the wizard). */
  verifyRequestId?: number;
  startingProtection?: boolean;
  onToggleEngine?: () => void;
  onTemporaryPause?: (minutes: number) => Promise<void> | void;
  /** Switches protection off and on again, for an engine that no longer filters. */
  onRestartProtection?: () => void;
  onStartAndEnableProtection?: () => Promise<void> | void;
  onApplyUseCase?: (
    useCase: DashboardUseCaseId
  ) => Promise<boolean | void> | boolean | void;
  onTestPrimaryProxy?: (
    proxyId: string
  ) => Promise<ProxyHealthReport | null | void> | void;
  onCheckDirectIp?: () => Promise<string | null>;
  onPasteFromClipboard?: () => Promise<void> | void;
  onNavigateProxy?: () => void;
  onUpdateSecurityPolicy: (partial: Partial<SecurityPolicyConfig>) => void;
  onOpenWizard: () => void;
  onOpenTroubleshoot?: () => void;
  /** Opens the Blocked tab of Activity; the shortcut shows only when something was blocked. */
  onOpenBlocked?: () => void;
  onNavigateRules: () => void;
  onSwitchToExpert: () => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({
  telemetry,
  diagnostics,
  dnsCount,
  securityPolicy,
  experienceMode,
  proxies = [],
  chains = [],
  rules = [],
  health: healthProp,
  verifyRequestId = 0,
  startingProtection = false,
  onToggleEngine,
  onTemporaryPause,
  onRestartProtection,
  onStartAndEnableProtection,
  onApplyUseCase,
  onTestPrimaryProxy,
  onCheckDirectIp,
  onPasteFromClipboard,
  onNavigateProxy,
  onUpdateSecurityPolicy,
  onOpenWizard,
  onOpenTroubleshoot,
  onOpenBlocked,
  onNavigateRules,
  onSwitchToExpert
}) => {
  const { t, i18n } = useTranslation();
  const health =
    healthProp ??
    computeProtectionHealth({
      diagnostics,
      primaryProxy: proxies.find((p) => p.enabled) ?? null,
      proxyReachability: 'unknown',
      killSwitchEnabled: securityPolicy.killSwitchEnabled
    });

  if (experienceMode === 'simple') {
    return (
      <SimpleDashboardView
        telemetry={telemetry}
        diagnostics={diagnostics}
        securityPolicy={securityPolicy}
        proxies={proxies}
        chains={chains}
        rules={rules}
        health={health}
        verifyRequestId={verifyRequestId}
        startingProtection={startingProtection}
        onToggleEngine={onToggleEngine}
        onTemporaryPause={onTemporaryPause}
        onRestartProtection={onRestartProtection}
        onStartAndEnableProtection={onStartAndEnableProtection}
        onApplyUseCase={onApplyUseCase}
        onTestPrimaryProxy={onTestPrimaryProxy}
        onCheckDirectIp={onCheckDirectIp}
        onPasteFromClipboard={onPasteFromClipboard}
        onNavigateProxy={onNavigateProxy}
        onUpdateSecurityPolicy={onUpdateSecurityPolicy}
        onOpenWizard={onOpenWizard}
        onOpenTroubleshoot={onOpenTroubleshoot}
        onOpenBlocked={onOpenBlocked}
        onNavigateRules={onNavigateRules}
        onSwitchToExpert={onSwitchToExpert}
      />
    );
  }

  const healthTexts = protectionHealthTexts(health);
  const healthParams = protectionHealthParams(health, i18n.language);
  const primaryProxyId =
    health.focusProxyId ?? proxies.find((p) => p.enabled)?.id;
  const [testingProxy, setTestingProxy] = useState(false);
  const needsProxyTest =
    health.state === 'active_proxy_stale' ||
    health.state === 'active_proxy_unreachable' ||
    (health.state === 'active_proxy_untested' && health.proxyCheck === 'stale_down');
  const toneBorder =
    health.tone === 'ok'
      ? 'border-l-tf-green'
      : health.tone === 'info'
        ? 'border-l-tf-cyan'
      : health.tone === 'warn'
        ? 'border-l-tf-orange'
        : 'border-l-tf-red';
  const toneIconBox =
    health.tone === 'ok'
      ? 'bg-tf-green/20 text-tf-green'
      : health.tone === 'info'
        ? 'bg-tf-cyan/10 text-tf-cyan'
      : health.tone === 'warn'
        ? 'bg-tf-orange/20 text-tf-orange'
        : 'bg-tf-red/20 text-tf-primary';

  const totalActions =
    telemetry.proxiedCount + telemetry.directCount + telemetry.blockedCount || 1;
  const proxiedPct = Math.round((telemetry.proxiedCount / totalActions) * 100);
  const directPct = Math.round((telemetry.directCount / totalActions) * 100);
  const blockedPct = Math.round((telemetry.blockedCount / totalActions) * 100);

  const maxSpeed = Math.max(
    1024,
    ...telemetry.bandwidthHistory.map((s) =>
      Math.max(s.rxBytesPerSec, s.txBytesPerSec)
    )
  );

  const maxProcessBytes = Math.max(
    1,
    ...(telemetry.topTalkers || []).map((p) => p.rxBytes + p.txBytes)
  );

  return (
    <div className="space-y-6">
      {/* Health Summary Banner (Expert mode) */}
      <BlockedShortcut blockedCount={telemetry.blockedCount} onOpen={onOpenBlocked} />

      <div
        className={`tf-card flex flex-wrap items-center justify-between gap-4 border-l-4 p-5 ${toneBorder}`}
      >
        <div className="flex items-start gap-3.5">
          <div
            className={`flex h-11 w-11 shrink-0 items-center justify-center rounded-tf-lg ${toneIconBox}`}
          >
            {health.tone === 'ok' ? (
              <ShieldCheck className="h-6 w-6" />
            ) : (
              <ShieldAlert className="h-6 w-6" />
            )}
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-bold text-tf-primary">
                <span role="status">{t(healthTexts.title, healthParams)}</span>
              </h2>
              <span
                className={`rounded-full px-2 py-0.5 text-[10px] font-bold uppercase ${toneIconBox}`}
              >
                {t(healthTexts.badge)}
              </span>
            </div>
            <p className="mt-1 max-w-2xl text-xs text-tf-secondary">
              {t(healthTexts.desc, healthParams)}
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {health.state === 'active_interception_stopped' && onRestartProtection && (
            <button
              type="button"
              disabled={startingProtection}
              onClick={onRestartProtection}
              className="tf-btn-accent px-3.5 py-2 text-xs disabled:opacity-60"
            >
              {t('dashboard.health.restart_button')}
            </button>
          )}
          {needsProxyTest && primaryProxyId && onTestPrimaryProxy && (
            <button
              type="button"
              disabled={testingProxy}
              onClick={() => {
                setTestingProxy(true);
                void Promise.resolve(onTestPrimaryProxy(primaryProxyId)).finally(() =>
                  setTestingProxy(false)
                );
              }}
              className="tf-btn-accent px-3.5 py-2 text-xs disabled:opacity-60"
            >
              {t('dashboard.health.test_button')}
            </button>
          )}
          <button
            onClick={onOpenWizard}
            className="tf-btn-accent flex items-center gap-2 px-3.5 py-2 text-xs"
          >
            <Wand2 className="h-3.5 w-3.5" />
            {t('dashboard.health_banner.quick_wizard_cta')}
          </button>
          <button
            onClick={onNavigateRules}
            className={
              health.state === 'active_proxy_unused'
                ? 'tf-btn-accent flex items-center gap-2 px-3.5 py-2 text-xs font-bold'
                : 'tf-surface-alt flex items-center gap-2 px-3.5 py-2 text-xs font-semibold text-tf-primary hover:border-tf-accent'
            }
          >
            <Sparkles
              className={`h-3.5 w-3.5 ${
                health.state === 'active_proxy_unused' ? '' : 'text-tf-accent'
              }`}
            />
            {t('dashboard.health_banner.choose_apps_cta')}
          </button>
        </div>
      </div>

      {/* KPI Cards with Educational Tooltips */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="tf-card p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-tf-secondary">
              {t('dashboard.kpi.active_connections.label')}
              <HelpTooltip text={t('dashboard.tooltips.active_connections')} />
            </span>
            <Activity className="h-4 w-4 text-tf-accent" />
          </div>
          <div className="mt-2 text-2xl font-bold text-tf-primary">
            {telemetry.activeConnections}
          </div>
          <div className="mt-1 text-xs text-tf-secondary">
            {t('dashboard.kpi.active_connections.subtext')}
          </div>
        </div>

        <div className="tf-card p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-tf-secondary">
              {t('dashboard.kpi.download_speed.label')}
              <HelpTooltip text={t('dashboard.tooltips.download_speed')} />
            </span>
            <ArrowDownLeft className="h-4 w-4 text-tf-cyan" />
          </div>
          <div className="mt-2 text-2xl font-bold text-tf-cyan">
            {formatBytes(telemetry.downloadBytesPerSec)}/s
          </div>
          <div className="mt-1 text-xs text-tf-secondary">
            {t('dashboard.kpi.download_speed.subtext')} (
            {formatBytes(telemetry.totalRxBytes)})
          </div>
        </div>

        <div className="tf-card p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-tf-secondary">
              {t('dashboard.kpi.upload_speed.label')}
              <HelpTooltip text={t('dashboard.tooltips.upload_speed')} />
            </span>
            <ArrowUpRight className="h-4 w-4 text-tf-pink" />
          </div>
          <div className="mt-2 text-2xl font-bold text-tf-pink">
            {formatBytes(telemetry.uploadBytesPerSec)}/s
          </div>
          <div className="mt-1 text-xs text-tf-secondary">
            {t('dashboard.kpi.upload_speed.subtext')} (
            {formatBytes(telemetry.totalTxBytes)})
          </div>
        </div>

        <div className="tf-card p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-tf-secondary">
              {t('dashboard.kpi.dns_mappings.label')}
              <HelpTooltip text={t('dashboard.tooltips.dns_mappings')} />
            </span>
            <Globe className="h-4 w-4 text-tf-green" />
          </div>
          <div className="mt-2 text-2xl font-bold text-tf-green">{dnsCount}</div>
          <div className="mt-1 text-xs text-tf-secondary">
            {t('dashboard.kpi.dns_mappings.subtext')} ({diagnostics.fakeIpCidr})
          </div>
        </div>
      </div>

      {/* Bandwidth Graph & Action Distribution */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="tf-card flex flex-col justify-between p-5 lg:col-span-2">
          <div className="mb-4 flex items-center justify-between">
            <h3 className="text-sm font-bold text-tf-primary">
              {t('dashboard.chart.bandwidth.title')}
            </h3>
            <div className="flex items-center gap-4 text-xs">
              <span className="flex items-center gap-1.5 text-tf-cyan">
                <span className="h-2.5 w-2.5 rounded-full bg-tf-cyan" />
                {t('dashboard.chart.bandwidth.download')}
              </span>
              <span className="flex items-center gap-1.5 text-tf-pink">
                <span className="h-2.5 w-2.5 rounded-full bg-tf-pink" />
                {t('dashboard.chart.bandwidth.upload')}
              </span>
            </div>
          </div>

          <div className="flex h-44 items-end gap-1.5 rounded-tf-md border border-tf-border bg-tf-bg p-3">
            {telemetry.bandwidthHistory.length === 0 ? (
              <div className="flex h-full w-full items-center justify-center text-xs text-tf-secondary">
                {t('dashboard.chart.bandwidth.empty')}
              </div>
            ) : (
              telemetry.bandwidthHistory.slice(-30).map((sample, idx) => {
                const rxHeight = Math.max(
                  6,
                  Math.round((sample.rxBytesPerSec / maxSpeed) * 100)
                );
                const txHeight = Math.max(
                  4,
                  Math.round((sample.txBytesPerSec / maxSpeed) * 100)
                );
                return (
                  <div
                    key={idx}
                    className="flex h-full flex-1 flex-col justify-end gap-0.5"
                    title={`${formatSampleTime(sample.timestamp)} - RX: ${formatBytes(
                      sample.rxBytesPerSec
                    )}/s | TX: ${formatBytes(sample.txBytesPerSec)}/s`}
                  >
                    <div
                      className="w-full rounded-t-tf-xs bg-tf-cyan/80 transition-all"
                      style={{ height: `${rxHeight}%` }}
                    />
                    <div
                      className="w-full rounded-b-tf-xs bg-tf-pink/80 transition-all"
                      style={{ height: `${txHeight}%` }}
                    />
                  </div>
                );
              })
            )}
          </div>
        </div>

        <div className="tf-card flex flex-col justify-between p-5">
          <h3 className="mb-4 text-sm font-bold text-tf-primary">
            {t('dashboard.chart.distribution.title')}
          </h3>

          <div className="space-y-4">
            <div>
              <div className="mb-1 flex justify-between text-xs">
                <span className="font-medium text-tf-accent">
                  {t('dashboard.chart.distribution.proxied')}
                </span>
                <span className="text-tf-secondary">
                  {telemetry.proxiedCount} ({proxiedPct}%)
                </span>
              </div>
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-tf-surface-alt">
                <div
                  className="h-full bg-tf-accent"
                  style={{ width: `${proxiedPct}%` }}
                />
              </div>
            </div>

            <div>
              <div className="mb-1 flex justify-between text-xs">
                <span className="font-medium text-tf-green">
                  {t('dashboard.chart.distribution.direct')}
                </span>
                <span className="text-tf-secondary">
                  {telemetry.directCount} ({directPct}%)
                </span>
              </div>
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-tf-surface-alt">
                <div
                  className="h-full bg-tf-green"
                  style={{ width: `${directPct}%` }}
                />
              </div>
            </div>

            <div>
              <div className="mb-1 flex justify-between text-xs">
                <span className="font-medium text-tf-red">
                  {t('dashboard.chart.distribution.blocked')}
                </span>
                <span className="text-tf-secondary">
                  {telemetry.blockedCount} ({blockedPct}%)
                </span>
              </div>
              <div className="h-2.5 w-full overflow-hidden rounded-full bg-tf-surface-alt">
                <div
                  className="h-full bg-tf-red"
                  style={{ width: `${blockedPct}%` }}
                />
              </div>
            </div>
          </div>

          <div className="tf-surface-alt mt-4 p-3 text-xs text-tf-secondary">
            <div className="flex items-center gap-2 font-semibold text-tf-primary">
              {!diagnostics.daemonConnected ? (
                <ShieldAlert className="h-4 w-4 text-tf-orange" />
              ) : (
                <ShieldCheck className="h-4 w-4 text-tf-green" />
              )}
              <span>
                {!diagnostics.daemonConnected
                  ? t('dashboard.system.status.admin_unknown')
                  : diagnostics.elevatedPrivileges
                    ? t('dashboard.system.status.admin_elevated')
                    : t('dashboard.system.status.admin_standard')}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Top-Talkers by Process & Privacy Shield Controls */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {/* Top-Talkers */}
        <div className="tf-card p-5">
          <div className="mb-4">
            <h3 className="text-sm font-bold text-tf-primary">
              {t('dashboard.top_talkers.panel.title')}
            </h3>
            <p className="text-xs text-tf-secondary">
              {t('dashboard.top_talkers.panel.subtitle')}
            </p>
          </div>

          <div className="space-y-3">
            {!telemetry.topTalkers || telemetry.topTalkers.length === 0 ? (
              <div className="py-6 text-center text-xs text-tf-secondary">
                {t('dashboard.top_talkers.panel.empty')}
              </div>
            ) : (
              telemetry.topTalkers.slice(0, 5).map((talker) => {
                const total = talker.rxBytes + talker.txBytes;
                const widthPct = Math.max(
                  6,
                  Math.round((total / maxProcessBytes) * 100)
                );
                return (
                  <div
                    key={talker.processName}
                    className="tf-surface-alt space-y-1.5 p-3"
                  >
                    <div className="flex items-center justify-between text-xs">
                      <div className="flex items-center gap-2 font-semibold text-tf-primary">
                        <Terminal className="h-3.5 w-3.5 text-tf-accent" />
                        <span>
                          {getExecutableLabel(talker.processName, undefined, t)}
                        </span>
                        <span className="rounded bg-tf-bg px-1.5 py-0.5 font-mono text-[10px] text-tf-secondary">
                          {talker.activeSockets}{' '}
                          {t('dashboard.top_talkers.panel.sockets')}
                        </span>
                      </div>
                      <div className="font-mono text-[11px]">
                        <span className="text-tf-cyan">
                          ↓ {formatBytes(talker.rxBytes)}
                        </span>{' '}
                        /{' '}
                        <span className="text-tf-pink">
                          ↑ {formatBytes(talker.txBytes)}
                        </span>
                      </div>
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-tf-bg">
                      <div
                        className="h-full bg-tf-accent transition-all"
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
              })
            )}
          </div>
        </div>

        {/* Privacy Shield & Anti-Leak Controls */}
        <div className="tf-card p-5">
          <div className="mb-4">
            <h3 className="text-sm font-bold text-tf-primary">
              {t('dashboard.security_shield.panel.title')}
            </h3>
            <p className="text-xs text-tf-secondary">
              {t('dashboard.security_shield.panel.subtitle')}
            </p>
          </div>

          <div className="space-y-3">
            <div className="tf-surface-alt flex items-center justify-between p-3">
              <div className="flex items-start gap-3">
                <ShieldAlert className="mt-0.5 h-4 w-4 text-tf-accent" />
                <div>
                  <div className="flex items-center gap-1.5 text-xs font-bold text-tf-primary">
                    {t('dashboard.security_shield.panel.killswitch_title')}
                    <HelpTooltip text={t('dashboard.tooltips.killswitch')} />
                  </div>
                  <div className="text-[11px] text-tf-secondary">
                    {t('dashboard.security_shield.panel.killswitch_desc')}
                  </div>
                </div>
              </div>
              <input name="dashboard-killswitch"
                type="checkbox"
                aria-label={t('dashboard.security_shield.panel.killswitch_aria')}
                checked={securityPolicy.killSwitchEnabled}
                onChange={(e) =>
                  onUpdateSecurityPolicy({
                    killSwitchEnabled: e.target.checked
                  })
                }
                className="h-4 w-4 cursor-pointer accent-tf-accent"
              />
            </div>

            <div className="tf-surface-alt flex items-center justify-between p-3">
              <div className="flex items-start gap-3">
                <Lock className="mt-0.5 h-4 w-4 text-tf-cyan" />
                <div>
                  <div className="flex items-center gap-1.5 text-xs font-bold text-tf-primary">
                    {t('dashboard.security_shield.panel.udp_guard_title')}
                    <HelpTooltip text={t('dashboard.tooltips.udp_guard')} />
                  </div>
                  <div className="text-[11px] text-tf-secondary">
                    {t('dashboard.security_shield.panel.udp_guard_desc')}
                  </div>
                </div>
              </div>
              <input name="dashboard-udp-guard"
                type="checkbox"
                aria-label={t('dashboard.security_shield.panel.udp_guard_aria')}
                checked={securityPolicy.blockUdpOnTcpOnlyProxy}
                onChange={(e) =>
                  onUpdateSecurityPolicy({
                    blockUdpOnTcpOnlyProxy: e.target.checked
                  })
                }
                className="h-4 w-4 cursor-pointer accent-tf-accent"
              />
            </div>

            <div className="tf-surface-alt flex items-center justify-between p-3">
              <div className="flex items-start gap-3">
                <Globe className="mt-0.5 h-4 w-4 text-tf-green" />
                <div>
                  <div className="flex items-center gap-1.5 text-xs font-bold text-tf-primary">
                    {t('dashboard.security_shield.panel.dns_guard_title')}
                    <HelpTooltip text={t('dashboard.tooltips.dns_guard')} />
                  </div>
                  <div className="text-[11px] text-tf-secondary">
                    {t('dashboard.security_shield.panel.dns_guard_desc')}
                  </div>
                </div>
              </div>
              <input name="dashboard-dns-guard"
                type="checkbox"
                aria-label={t('dashboard.security_shield.panel.dns_guard_aria')}
                checked={securityPolicy.strictDnsNoLocalFallback}
                onChange={(e) =>
                  onUpdateSecurityPolicy({
                    strictDnsNoLocalFallback: e.target.checked
                  })
                }
                className="h-4 w-4 cursor-pointer accent-tf-accent"
              />
            </div>
          </div>
        </div>
      </div>

      {/* Subsystem Diagnostics (Expert Mode) */}
      <div className="tf-card p-5">
        <div className="mb-3 flex items-center gap-2">
          <Cpu className="h-4 w-4 text-tf-accent" />
          <h3 className="text-sm font-bold text-tf-primary">
            {t('dashboard.system.status.title')}
          </h3>
        </div>
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="tf-surface-alt p-3">
            <div className="text-[11px] uppercase text-tf-secondary">
              {t('dashboard.system.status.os_label')}
            </div>
            <div className="mt-1 font-mono text-sm font-bold text-tf-primary">
              {diagnostics.osName}
            </div>
          </div>
          <div className="tf-surface-alt p-3">
            <div className="text-[11px] uppercase text-tf-secondary">
              {t('dashboard.system.status.relay_tcp_label')}
            </div>
            <div className="mt-1 flex items-center gap-1.5 font-mono text-sm font-bold text-tf-cyan">
              <Server className="h-3.5 w-3.5" />
              {diagnostics.relayTcpEndpoint}
            </div>
          </div>
          <div className="tf-surface-alt p-3">
            <div className="text-[11px] uppercase text-tf-secondary">
              {t('dashboard.system.status.relay_http_label')}
            </div>
            <div className="mt-1 font-mono text-sm font-bold text-tf-orange">
              {diagnostics.relayHttpEndpoint}
            </div>
          </div>
          <div className="tf-surface-alt p-3">
            <div className="text-[11px] uppercase text-tf-secondary">
              {t('dashboard.system.status.dns_server_label')}
            </div>
            <div className="mt-1 font-mono text-sm font-bold text-tf-green">
              {diagnostics.dnsEndpoint}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
