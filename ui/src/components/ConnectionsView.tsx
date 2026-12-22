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

import React, { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  Ban,
  CheckCircle,
  Download,
  FileText,
  Globe,
  PowerOff,
  Radar,
  Search,
  Server,
  Shield,
  Terminal,
  Trash2,
  X
} from 'lucide-react';
import { formatBytes } from '../services/ipc';
import { UI_CONFIG } from '../config/constants';
import {
  buildSimpleAppRule,
  buildSimpleSiteRuleId,
  localizeEngineRuleName,
  resolveSimpleProxyAction,
  resolveSimpleRuleId
} from '../services/friendly';
import {
  ConnectionStatus,
  ProxyChain,
  ProxyNode,
  RoutingRule,
  RuleAction,
  TrackedConnection
} from '../types/routeward';
import {
  connectionNeedsExplanation,
  findConnectionToExplain
} from '../services/activityWhy';
import {
  connectionDestination,
  destinationCriteria,
  isIpAddress,
  isLocalDestination
} from '../services/destination';
import {
  getExecutableLabel,
  getProgramName,
  isUnidentifiedProgram
} from '../services/programIdentity';
import { resolveRouteChoice } from '../services/routeChoice';
import { ActivityWhy } from './ActivityWhy';
import { RouteChoice } from './RouteChoice';
import { ExperienceMode } from './QuickSetupWizardModal';

export interface ConnectionsViewProps {
  connections: TrackedConnection[];
  proxies: ProxyNode[];
  chains?: ProxyChain[];
  /** Saved rules, used so that a repeated quick action replaces the rule it created before. */
  rules?: RoutingRule[];
  /** What applies to a program that no rule covers. */
  defaultAction?: RuleAction;
  experienceMode?: ExperienceMode;
  engineRunning?: boolean;
  onEnableProtection?: () => void;
  onScanOsSockets: () => void;
  onClearClosed: () => void;
  onTerminateConnection: (connectionId: string) => void;
  onQuickCreateRule: (rule: RoutingRule) => void;
  /** Lets the destination of a connection through, for a program that cannot be identified. */
  onAllowAddress?: (connection: TrackedConnection) => void;
  /** Range of the stand-in addresses, to tell them from real ones. */
  fakeIpCidr?: string;
  onMissingProxy?: () => void;
  onExportActivity?: (format: 'csv' | 'json') => void;
  /** Opens the logs filtered on one connection and the moment it happened. */
  onSeeLogs?: (connection: TrackedConnection) => void;
}

type SimpleActivityFilter = 'all' | 'proxied' | 'blocked';

/** Destination of a connection: its domain when known, else the address. */
/** Unidentified programs are listed per destination: there is no application to group by. */
function activityGroupKey(conn: TrackedConnection, fakeIpCidr: string): string {
  return isUnidentifiedProgram(conn.processName, conn.processPath)
    ? `unidentified:${conn.processPath.toLowerCase()}:${connectionDestination(conn, fakeIpCidr).toLowerCase()}`
    : conn.processName.toLowerCase();
}

interface AppActivityGroup {
  key: string;
  processName: string;
  count: number;
  totalBytes: number;
  domains: string[];
  routeKind: 'proxied' | 'blocked' | 'direct';
  routeLabel: string;
  sampleConn: TrackedConnection;
  /** What really happened, as opposed to the choice made for the app. */
  outcome: GroupOutcome | null;
  /** True when the latest real connection of any destination was blocked. */
  hasBlocked: boolean;
}

type GroupOutcome = 'direct' | 'blocked' | 'partly_blocked';

const OUTCOME_LABEL_KEYS: Record<GroupOutcome, string> = {
  direct: 'connections.simple.outcome_direct',
  blocked: 'connections.simple.outcome_blocked',
  partly_blocked: 'connections.simple.outcome_partly_blocked'
};

const OUTCOME_STYLES: Record<GroupOutcome, string> = {
  direct: 'bg-tf-orange/20 text-tf-orange',
  blocked: 'bg-tf-red/20 text-tf-primary',
  partly_blocked: 'bg-tf-red/20 text-tf-primary'
};

/** The latest real connection of each destination; socket scan and simulation records are not. */
function latestPerDestination(members: TrackedConnection[]): TrackedConnection[] {
  const latest = new Map<string, TrackedConnection>();
  for (const conn of members) {
    if (conn.simulated) {
      continue;
    }
    const destination = (conn.resolvedDomain || conn.targetHost).toLowerCase();
    const known = latest.get(destination);
    if (!known || Date.parse(conn.startedAt) > Date.parse(known.startedAt)) {
      latest.set(destination, conn);
    }
  }
  return Array.from(latest.values());
}

/**
 * What the row must not hide. Going out directly although the app should use the proxy (site
 * rule, or proxy failure without kill switch) exposes the real address, so it wins over blocks.
 */
function groupOutcome(
  members: TrackedConnection[],
  expectsProxy: boolean
): GroupOutcome | null {
  const latest = latestPerDestination(members);
  const exposed = latest.some(
    (c) =>
      c.status !== 'blocked' &&
      c.routeLabel === UI_CONFIG.ROUTE_DIRECT_LABEL &&
      !isLocalDestination(c.targetHost) &&
      !isLocalDestination(c.resolvedDomain || c.targetHost)
  );
  if (expectsProxy && exposed) {
    return 'direct';
  }
  const blocked = latest.filter((c) => c.status === 'blocked').length;
  if (blocked === 0) {
    return null;
  }
  return blocked === latest.length ? 'blocked' : 'partly_blocked';
}

export const ConnectionsView: React.FC<ConnectionsViewProps> = ({
  connections,
  proxies,
  chains = [],
  rules = [],
  defaultAction = { type: 'direct' },
  experienceMode = 'expert',
  engineRunning = true,
  onEnableProtection,
  onScanOsSockets,
  onClearClosed,
  onTerminateConnection,
  onQuickCreateRule,
  onAllowAddress,
  fakeIpCidr = '',
  onMissingProxy,
  onExportActivity,
  onSeeLogs
}) => {
  const destinationOf = (conn: TrackedConnection): string =>
    connectionDestination(conn, fakeIpCidr);
  const { t } = useTranslation();
  const [filterText, setFilterText] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | ConnectionStatus>(
    'all'
  );
  const [simpleFilter, setSimpleFilter] = useState<SimpleActivityFilter>('all');
  const [selectedConnId, setSelectedConnId] = useState<string | null>(null);

  const groupedApps = useMemo<AppActivityGroup[]>(() => {
    const q = filterText.trim().toLowerCase();
    const map = new Map<string, AppActivityGroup>();
    const members = new Map<string, TrackedConnection[]>();

    for (const conn of connections) {
      const domainOrHost = conn.resolvedDomain || conn.targetHost;
      const key = activityGroupKey(conn, fakeIpCidr);
      const existing = map.get(key);
      const groupMembers = members.get(key);
      if (groupMembers) {
        groupMembers.push(conn);
      } else {
        members.set(key, [conn]);
      }
      const isBlocked = conn.status === 'blocked';
      const isDirect = conn.routeLabel.toLowerCase().includes('direct');
      const connKind: AppActivityGroup['routeKind'] = isBlocked
        ? 'blocked'
        : isDirect
          ? 'direct'
          : 'proxied';

      if (!existing) {
        map.set(key, {
          key,
          processName: conn.processName,
          count: 1,
          totalBytes: conn.rxBytes + conn.txBytes,
          domains: domainOrHost ? [domainOrHost] : [],
          routeKind: connKind,
          routeLabel: conn.routeLabel,
          sampleConn: conn,
          outcome: null,
          hasBlocked: false
        });
      } else {
        existing.count += 1;
        existing.totalBytes += conn.rxBytes + conn.txBytes;
        if (
          domainOrHost &&
          existing.domains.length < 3 &&
          !existing.domains.includes(domainOrHost)
        ) {
          existing.domains.push(domainOrHost);
        }
        if (connKind === 'blocked' && existing.routeKind !== 'blocked') {
          existing.routeKind = 'blocked';
        } else if (connKind === 'proxied' && existing.routeKind === 'direct') {
          existing.routeKind = 'proxied';
        }
      }
    }

    for (const group of map.values()) {
      const { processName, sampleConn } = group;
      group.hasBlocked = latestPerDestination(members.get(group.key)!).some(
        (c) => c.status === 'blocked'
      );
      group.outcome = groupOutcome(
        members.get(group.key)!,
        !isUnidentifiedProgram(processName, sampleConn.processPath) &&
          resolveRouteChoice(
            [{ name: processName, path: sampleConn.processPath }],
            rules,
            defaultAction
          ).selected === 'proxy'
      );
    }

    return Array.from(map.values()).filter((group) => {
      if (
        simpleFilter === 'proxied' &&
        (group.routeKind !== 'proxied' || group.outcome === 'direct')
      ) {
        return false;
      }
      // A block stays listed even when the badge reports the direct exposure instead.
      if (simpleFilter === 'blocked' && !group.hasBlocked) {
        return false;
      }
      if (!q) return true;
      return (
        getProgramName(group.processName, group.sampleConn.processPath, t)
          .displayName.toLowerCase()
          .includes(q) ||
        group.processName.toLowerCase().includes(q) ||
        group.domains.some((d) => d.toLowerCase().includes(q))
      );
    });
  }, [connections, filterText, simpleFilter, t, fakeIpCidr, rules, defaultAction]);

  const selectedConnection = useMemo(
    () => connections.find((c) => c.id === selectedConnId) || null,
    [connections, selectedConnId]
  );

  const failingByProcess = useMemo(() => {
    const map = new Map<string, TrackedConnection>();
    for (const group of groupedApps) {
      const failing = isUnidentifiedProgram(
        group.processName,
        group.sampleConn.processPath
      )
        ? (connections.find(
            (c) => activityGroupKey(c, fakeIpCidr) === group.key && connectionNeedsExplanation(c)
          ) ?? null)
        : findConnectionToExplain(connections, group.processName);
      if (failing) {
        map.set(group.key, failing);
      }
    }
    return map;
  }, [connections, groupedApps]);

  const filtered = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    return connections.filter((c) => {
      if (statusFilter !== 'all' && c.status !== statusFilter) {
        return false;
      }
      if (!q) return true;
      return (
        c.processName.toLowerCase().includes(q) ||
        getProgramName(c.processName, c.processPath, t)
          .displayName.toLowerCase()
          .includes(q) ||
        c.targetHost.toLowerCase().includes(q) ||
        (c.resolvedDomain && c.resolvedDomain.toLowerCase().includes(q)) ||
        c.matchedRule.toLowerCase().includes(q) ||
        c.routeLabel.toLowerCase().includes(q)
      );
    });
  }, [connections, filterText, statusFilter, t]);

  const buildQuickProcessRule = (
    conn: TrackedConnection,
    actionType: 'proxy' | 'direct' | 'block'
  ) => {
    const simpleProxyAction = resolveSimpleProxyAction(proxies, chains);
    if (actionType === 'proxy' && !simpleProxyAction) {
      onMissingProxy?.();
      return;
    }
    onQuickCreateRule(
      buildSimpleAppRule({
        processName: conn.processName,
        existingRules: rules,
        action:
          actionType === 'proxy' && simpleProxyAction
            ? simpleProxyAction
            : { type: actionType === 'proxy' ? 'direct' : actionType }
      })
    );
  };

  const buildQuickDomainBlockRule = (conn: TrackedConnection) => {
    const domain = destinationOf(conn);
    onQuickCreateRule({
      id: isIpAddress(domain)
        ? buildSimpleSiteRuleId([domain])
        : resolveSimpleRuleId(rules, [], [domain]),
      name: t('connections.quick.block_site', { domain }),
      enabled: true,
      priority: UI_CONFIG.DEFAULT_SITE_RULE_PRIORITY,
      processPatterns: [],
      ...destinationCriteria(domain),
      portRanges: [],
      protocol: 'any',
      action: { type: 'block' }
    });
  };

  const escapeCsvCell = (raw: string | number | null | undefined): string => {
    const str = String(raw ?? '');
    const neutralized = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
    return `"${neutralized.replace(/"/g, '""')}"`;
  };

  const handleExportActivity = (format: 'csv' | 'json') => {
    const content =
      format === 'json'
        ? JSON.stringify(filtered, null, 2)
        : [
            [
              'startedAt',
              'pid',
              'processName',
              'processPath',
              'targetHost',
              'resolvedDomain',
              'targetPort',
              'protocol',
              'matchedRule',
              'routeLabel',
              'status',
              'latencyMs',
              'rxBytes',
              'txBytes',
              'errorDetail'
            ].join(','),
            ...filtered.map((c) =>
              [
                c.startedAt,
                c.pid,
                c.processName,
                c.processPath,
                c.targetHost,
                c.resolvedDomain || '',
                c.targetPort,
                c.protocol,
                c.matchedRule,
                c.routeLabel,
                c.status,
                c.latencyMs,
                c.rxBytes,
                c.txBytes,
                c.errorDetail || ''
              ]
                .map(escapeCsvCell)
                .join(',')
            )
          ].join('\n');

    const mime =
      format === 'json' ? 'application/json' : 'text/csv;charset=utf-8';
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `routeward-activity.${format}`;
    a.click();
    URL.revokeObjectURL(url);
    onExportActivity?.(format);
  };

  if (experienceMode === 'simple') {
    return (
      <div className="space-y-4">
        <div className="tf-card p-5">
          <h2 className="text-base font-bold text-tf-primary">
            {t('connections.simple.title')}
          </h2>
          <p className="mt-1 text-xs text-tf-secondary">
            {t('connections.simple.subtitle')}
          </p>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="relative min-w-[240px] flex-1">
            <Search className="absolute left-3 top-2.5 h-4 w-4 text-tf-secondary" />
            <input name="connections-simple-filter"
              type="text"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder={t('connections.simple.search_placeholder')}
              aria-label={t('connections.simple.search_placeholder')}
              className="tf-input w-full py-2 pl-9 pr-4 text-sm"
            />
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                { id: 'all' as const, label: t('connections.simple.filter_all') },
                {
                  id: 'proxied' as const,
                  label: t('connections.simple.filter_proxied')
                },
                {
                  id: 'blocked' as const,
                  label: t('connections.simple.filter_blocked')
                }
              ]
            ).map((chip) => (
              <button
                key={chip.id}
                type="button"
                aria-pressed={simpleFilter === chip.id}
                onClick={() => setSimpleFilter(chip.id)}
                className={`rounded-tf-md px-3 py-1.5 text-xs font-semibold transition ${
                  simpleFilter === chip.id
                    ? 'bg-tf-accent text-tf-bg'
                    : 'tf-surface-alt text-tf-secondary hover:text-tf-primary'
                }`}
              >
                {chip.label}
              </button>
            ))}
          </div>
        </div>

        {groupedApps.length === 0 ? (
          <div className="tf-card flex flex-col items-center gap-3 p-6 text-center text-xs text-tf-secondary">
            <span>{t('connections.simple.no_apps')}</span>
            {!engineRunning && onEnableProtection ? (
              <button
                type="button"
                onClick={onEnableProtection}
                className="tf-btn-accent px-4 py-2 text-xs font-bold"
              >
                {t('connections.simple.empty_paused_cta')}
              </button>
            ) : (
              <button
                type="button"
                onClick={onScanOsSockets}
                className="tf-surface-alt flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-tf-cyan hover:border-tf-cyan"
              >
                <Radar className="h-3.5 w-3.5" />
                {t('connections.simple.empty_refresh_cta')}
              </button>
            )}
          </div>
        ) : (
          <div className="space-y-2.5">
            {groupedApps.map((group) => {
              const friendly = getProgramName(
                group.processName,
                group.sampleConn.processPath,
                t
              );
              const unidentified = isUnidentifiedProgram(
                group.processName,
                group.sampleConn.processPath
              );
              return (
                <div
                  key={group.key}
                  className="tf-card flex flex-wrap items-center justify-between gap-4 p-4"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-bold text-tf-primary">
                        {friendly.displayName}
                      </span>
                      {group.outcome && (
                        <span
                          className={`rounded px-2 py-0.5 text-xs font-bold ${OUTCOME_STYLES[group.outcome]}`}
                        >
                          {t(OUTCOME_LABEL_KEYS[group.outcome])}
                        </span>
                      )}
                      {friendly.technicalName && (
                        <span className="rounded bg-tf-surface-alt px-1.5 py-0.5 font-mono text-xs text-tf-secondary">
                          {friendly.technicalName}
                        </span>
                      )}
                      <span className="rounded bg-tf-surface-alt px-2 py-0.5 text-xs font-medium text-tf-secondary">
                        {t('connections.simple.count_connections', {
                          count: group.count
                        })}
                      </span>
                      <span className="font-mono text-xs text-tf-cyan">
                        {formatBytes(group.totalBytes)}
                      </span>
                    </div>
                    <div className="text-xs text-tf-secondary">
                      {group.domains.join(', ')}
                    </div>
                    {failingByProcess.has(group.key) ? (
                      <ActivityWhy connection={failingByProcess.get(group.key)!} />
                    ) : null}
                    {unidentified && (
                      <p className="text-xs text-tf-secondary">
                        {t('programs.unidentified.explain')}{' '}
                        {!isLocalDestination(destinationOf(group.sampleConn)) &&
                          t('programs.unidentified.public_warning')}
                      </p>
                    )}
                  </div>

                {unidentified ? (
                  onAllowAddress &&
                  destinationOf(group.sampleConn) && (
                    <button
                      type="button"
                      onClick={() => onAllowAddress(group.sampleConn)}
                      className="tf-surface-alt flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-tf-primary hover:border-tf-green"
                    >
                      <Globe className="h-3.5 w-3.5" />
                      {t('programs.unidentified.allow_address')}
                    </button>
                  )
                ) : (
                <RouteChoice
                  appName={friendly.displayName}
                  state={resolveRouteChoice(
                    [{ name: group.processName, path: group.sampleConn.processPath }],
                    rules,
                    defaultAction
                  )}
                  labels={{
                    proxy: t('connections.simple.route_proxy'),
                    direct: t('connections.simple.route_direct'),
                    block: t('connections.simple.route_blocked')
                  }}
                  onChoose={(value) => buildQuickProcessRule(group.sampleConn, value)}
                />
                )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <h2 className="sr-only">{t('app.nav.activity.tab')}</h2>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative min-w-[260px] flex-1">
          <Search className="absolute left-3 top-2.5 h-4 w-4 text-tf-secondary" />
          <input name="connections-filter"
            type="text"
            value={filterText}
            onChange={(e) => setFilterText(e.target.value)}
            placeholder={t('connections.toolbar.search.placeholder')}
            aria-label={t('connections.toolbar.search.placeholder')}
            className="tf-input w-full py-2 pl-9 pr-4 text-sm"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {(['all', 'active', 'blocked', 'closed'] as const).map((st) => (
            <button
              key={st}
              type="button"
              aria-pressed={statusFilter === st}
              onClick={() => setStatusFilter(st)}
              className={`rounded-tf-md px-2.5 py-1.5 text-xs font-semibold transition ${
                statusFilter === st
                  ? 'bg-tf-accent text-tf-bg'
                  : 'tf-surface-alt text-tf-secondary hover:text-tf-primary'
              }`}
            >
              {t(`connections.toolbar.status_filter.${st}`)}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => handleExportActivity('csv')}
            className="tf-surface-alt flex items-center gap-1.5 px-3 py-2 text-xs text-tf-primary hover:border-tf-accent"
          >
            <Download className="h-3.5 w-3.5" />
            {t('connections.toolbar.export_csv')}
          </button>
          <button
            type="button"
            onClick={() => handleExportActivity('json')}
            className="tf-surface-alt flex items-center gap-1.5 px-3 py-2 text-xs text-tf-primary hover:border-tf-accent"
          >
            <Download className="h-3.5 w-3.5" />
            {t('connections.toolbar.export_json')}
          </button>
          <button
            onClick={onScanOsSockets}
            className="tf-surface-alt flex items-center gap-2 border-tf-cyan/60 px-3 py-2 text-xs font-semibold text-tf-cyan hover:border-tf-cyan"
          >
            <Radar className="h-3.5 w-3.5" />
            {t('connections.toolbar.scan_os.button')}
          </button>
          <button
            onClick={onClearClosed}
            className="tf-surface-alt flex items-center gap-1.5 px-3 py-2 text-xs text-tf-secondary hover:text-tf-primary"
          >
            <Trash2 className="h-3.5 w-3.5" />
            {t('connections.toolbar.clear.button')}
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <div
          className={`tf-card overflow-hidden ${
            selectedConnection ? 'lg:col-span-2' : 'lg:col-span-3'
          }`}
        >
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-tf-border bg-tf-surface-alt text-xs uppercase tracking-wider text-tf-secondary">
                <tr>
                  <th className="px-4 py-3">
                    {t('connections.table.process.header')}
                  </th>
                  <th className="px-4 py-3">
                    {t('connections.table.target.header')}
                  </th>
                  <th className="px-4 py-3">
                    {t('connections.table.protocol.header')}
                  </th>
                  <th className="px-4 py-3">
                    {t('connections.table.rule.header')}
                  </th>
                  <th className="px-4 py-3">
                    {t('connections.table.route.header')}
                  </th>
                  <th className="px-4 py-3">
                    {t('connections.table.latency.header')}
                  </th>
                  <th className="px-4 py-3">
                    {t('connections.table.traffic.header')}
                  </th>
                  <th className="px-4 py-3">
                    {t('connections.table.status.header')}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-tf-border">
                {filtered.length === 0 ? (
                  <tr>
                    <td
                      colSpan={8}
                      className="px-4 py-8 text-center text-tf-secondary"
                    >
                      {t('connections.table.empty.message')}
                    </td>
                  </tr>
                ) : (
                  filtered
                    .slice(0, UI_CONFIG.MAX_RENDERED_TABLE_ROWS)
                    .map((conn) => {
                    const isSelected = conn.id === selectedConnId;
                    return (
                      <tr
                        key={conn.id}
                        onClick={() => setSelectedConnId(conn.id)}
                        onKeyDown={(e) => {
                          if (
                            e.target === e.currentTarget &&
                            (e.key === 'Enter' || e.key === ' ')
                          ) {
                            e.preventDefault();
                            setSelectedConnId(conn.id);
                          }
                        }}
                        tabIndex={0}
                        aria-current={isSelected ? 'true' : undefined}
                        className={`cursor-pointer transition ${
                          isSelected
                            ? 'bg-tf-surface-alt'
                            : 'hover:bg-tf-surface-alt/50'
                        }`}
                      >
                        <td className="px-4 py-3">
                          <div className="flex items-center gap-2">
                            <Terminal className="h-4 w-4 text-tf-accent" />
                            <div>
                              <div className="font-semibold text-tf-primary">
                                {getExecutableLabel(conn.processName, conn.processPath, t)}{' '}
                                <span className="font-mono text-xs text-tf-secondary">
                                  ({conn.pid})
                                </span>
                              </div>
                              <div className="max-w-[180px] truncate text-xs text-tf-secondary">
                                {!conn.processPath.startsWith(UI_CONFIG.PID_PATH_PREFIX) &&
                                  conn.processPath}
                              </div>
                            </div>
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono">
                          <div className="text-tf-primary">
                            {conn.targetHost}:{conn.targetPort}
                          </div>
                          {conn.resolvedDomain &&
                            conn.resolvedDomain !== conn.targetHost && (
                              <div className="text-xs text-tf-cyan">
                                Fake-IP → {conn.resolvedDomain}
                              </div>
                            )}
                        </td>
                        <td className="px-4 py-3 uppercase text-tf-secondary">
                          {conn.protocol}
                        </td>
                        <td className="px-4 py-3 font-medium text-tf-primary">
                          {localizeEngineRuleName(conn.matchedRule, t)}
                        </td>
                        <td className="px-4 py-3">
                          <span
                            className={`rounded-tf-sm px-2 py-0.5 font-mono text-xs font-semibold ${
                              conn.status === 'blocked'
                                ? 'bg-tf-red/20 text-tf-primary'
                                : conn.routeLabel === 'DIRECT'
                                  ? 'bg-tf-green/20 text-tf-green'
                                  : 'bg-tf-accent/20 text-tf-primary'
                            }`}
                          >
                            {conn.routeLabel}
                          </span>
                        </td>
                        <td className="px-4 py-3 font-mono text-tf-secondary">
                          {conn.latencyMs > 0 ? `${conn.latencyMs} ms` : '-'}
                        </td>
                        <td className="px-4 py-3 font-mono text-xs">
                          <span className="text-tf-cyan">
                            ↓ {formatBytes(conn.rxBytes)}
                          </span>{' '}
                          /{' '}
                          <span className="text-tf-pink">
                            ↑ {formatBytes(conn.txBytes)}
                          </span>
                        </td>
                        <td className="px-4 py-3">
                          <span
                            className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-bold ${
                              conn.status === 'active'
                                ? 'bg-tf-green/20 text-tf-green'
                                : conn.status === 'blocked'
                                  ? 'bg-tf-red/20 text-tf-primary'
                                  : 'bg-tf-surface-alt text-tf-secondary'
                            }`}
                          >
                            {t(`connections.table.status.${conn.status}`)}
                          </span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Interactive Connection Inspector Drawer */}
        {selectedConnection && (
          <div className="tf-card flex flex-col justify-between p-5">
            <div className="space-y-4">
              <div className="flex items-start justify-between border-b border-tf-border pb-3">
                <div>
                  <h3 className="text-sm font-bold text-tf-primary">
                    {t('connections.inspector.drawer.title')}
                  </h3>
                  <p className="text-xs text-tf-secondary">
                    {t('connections.inspector.drawer.subtitle')}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setSelectedConnId(null)}
                  aria-label={t('connections.inspector.drawer.close')}
                  className="rounded p-1 text-tf-secondary hover:bg-tf-surface-alt hover:text-tf-primary"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              <div className="space-y-2 text-xs">
                <div className="text-xs font-bold uppercase tracking-wider text-tf-accent">
                  {t('connections.inspector.drawer.process_section')}
                </div>
                <div className="tf-surface-alt space-y-1 p-3 font-mono text-xs">
                  <div>
                    <span className="text-tf-secondary">
                      {t('connections.inspector.drawer.executable_label')}:{' '}
                    </span>
                    <span className="font-bold text-tf-primary">
                      {
                        getExecutableLabel(
                          selectedConnection.processName,
                          selectedConnection.processPath,
                          t
                        )
                      }
                    </span>
                  </div>
                  <div>
                    <span className="text-tf-secondary">
                      {t('connections.inspector.drawer.pid_label')}:{' '}
                    </span>
                    <span className="text-tf-cyan">
                      {selectedConnection.pid}
                    </span>
                  </div>
                  <div className="break-all">
                    <span className="text-tf-secondary">
                      {t('connections.inspector.drawer.path_label')}:{' '}
                    </span>
                    <span className="text-tf-primary">
                      {selectedConnection.processPath.startsWith(
                        UI_CONFIG.PID_PATH_PREFIX
                      )
                        ? '-'
                        : selectedConnection.processPath}
                    </span>
                  </div>
                </div>
              </div>

              <div className="space-y-2 text-xs">
                <div className="text-xs font-bold uppercase tracking-wider text-tf-accent">
                  {t('connections.inspector.drawer.destination_section')}
                </div>
                <div className="tf-surface-alt space-y-1 p-3 font-mono text-xs">
                  <div>
                    <span className="text-tf-secondary">
                      {t('connections.inspector.drawer.remote_endpoint')}:{' '}
                    </span>
                    <span className="font-bold text-tf-primary">
                      {selectedConnection.targetHost}:
                      {selectedConnection.targetPort}
                    </span>
                  </div>
                  {selectedConnection.resolvedDomain && (
                    <div>
                      <span className="text-tf-secondary">
                        {t('connections.inspector.drawer.resolved_domain')}:{' '}
                      </span>
                      <span className="text-tf-cyan">
                        {selectedConnection.resolvedDomain}
                      </span>
                    </div>
                  )}
                  <div>
                    <span className="text-tf-secondary">
                      {t('connections.inspector.drawer.matched_rule')}:{' '}
                    </span>
                    <span className="text-tf-green">
                      {localizeEngineRuleName(selectedConnection.matchedRule, t)}
                      {selectedConnection.matchedRule.startsWith(
                        UI_CONFIG.ENGINE_POLICY_RULE_PREFIX
                      ) && ` (${selectedConnection.matchedRule})`}
                    </span>
                  </div>
                  {selectedConnection.errorDetail && (
                    <div className="mt-2 rounded border border-tf-red/40 bg-tf-red/10 p-2 text-tf-primary break-words">
                      <div className="text-xs font-bold uppercase">
                        {t('connections.inspector.drawer.error_detail')}
                      </div>
                      <div className="mt-0.5 text-xs">
                        {selectedConnection.errorDetail}
                      </div>
                    </div>
                  )}
                </div>
              </div>

              {/* 1-Click Quick Rule Creation */}
              <div className="space-y-2 pt-1">
                <div className="flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-tf-accent">
                  <Shield className="h-3.5 w-3.5" />
                  <span>
                    {t('connections.inspector.drawer.quick_actions_title')}
                  </span>
                </div>
                <div className="grid grid-cols-1 gap-2">
                  {isUnidentifiedProgram(
                    selectedConnection.processName,
                    selectedConnection.processPath
                  ) ? (
                    <>
                      <p className="text-xs text-tf-secondary">
                        {t('programs.unidentified.explain')}{' '}
                        {!isLocalDestination(destinationOf(selectedConnection)) &&
                          t('programs.unidentified.public_warning')}
                      </p>
                      {onAllowAddress && destinationOf(selectedConnection) && (
                        <button
                          type="button"
                          onClick={() => onAllowAddress(selectedConnection)}
                          className="tf-surface-alt flex items-center justify-center gap-2 py-2 text-xs font-semibold text-tf-primary hover:border-tf-green"
                        >
                          <CheckCircle className="h-3.5 w-3.5" />
                          {t('programs.unidentified.allow_address')}
                        </button>
                      )}
                    </>
                  ) : (
                    <>
                  <button
                    onClick={() =>
                      buildQuickProcessRule(selectedConnection, 'proxy')
                    }
                    className="tf-btn-accent flex items-center justify-center gap-2 py-2 text-xs"
                  >
                    <Server className="h-3.5 w-3.5" />
                    {t('connections.inspector.drawer.route_process_proxy')}
                  </button>
                  <button
                    onClick={() =>
                      buildQuickProcessRule(selectedConnection, 'direct')
                    }
                    className="tf-surface-alt flex items-center justify-center gap-2 py-2 text-xs font-semibold text-tf-green hover:border-tf-green"
                  >
                    <CheckCircle className="h-3.5 w-3.5" />
                    {t('connections.inspector.drawer.route_process_direct')}
                  </button>
                  <button
                    onClick={() =>
                      buildQuickProcessRule(selectedConnection, 'block')
                    }
                    className="tf-surface-alt flex items-center justify-center gap-2 py-2 text-xs font-semibold text-tf-primary hover:border-tf-red"
                  >
                    <Ban className="h-3.5 w-3.5" />
                    {t('connections.inspector.drawer.block_process')}
                  </button>
                    </>
                  )}
                  <button
                    onClick={() => buildQuickDomainBlockRule(selectedConnection)}
                    className="tf-surface-alt flex items-center justify-center gap-2 py-2 text-xs font-semibold text-tf-orange hover:border-tf-orange"
                  >
                    <Globe className="h-3.5 w-3.5" />
                    {isIpAddress(destinationOf(selectedConnection))
                      ? t('connections.inspector.drawer.block_address')
                      : t('connections.inspector.drawer.block_domain')}
                  </button>
                </div>
              </div>
            </div>

            {onSeeLogs && (
              <div className="mt-4 border-t border-tf-border pt-3">
                <button
                  type="button"
                  onClick={() => onSeeLogs(selectedConnection)}
                  className="tf-surface-alt flex w-full items-center justify-center gap-2 py-2 text-xs font-semibold text-tf-primary hover:border-tf-accent"
                >
                  <FileText className="h-3.5 w-3.5" />
                  {t('connections.inspector.drawer.see_logs')}
                </button>
              </div>
            )}
            {selectedConnection.status === 'active' && (
              <div className="mt-4 border-t border-tf-border pt-3">
                <button
                  onClick={() => onTerminateConnection(selectedConnection.id)}
                  className="flex w-full items-center justify-center gap-2 rounded-tf-md border border-tf-red bg-tf-red/15 py-2 text-xs font-bold text-tf-primary hover:bg-tf-red/25"
                >
                  <PowerOff className="h-3.5 w-3.5" />
                  {t('connections.inspector.drawer.terminate_socket')}
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
