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

import { useEffect, useMemo, useState } from 'react';
import { UI_CONFIG } from '../config/constants';
import type { ProfileConfig, ProxyChain, ProxyNode } from '../types/routeward';
import type {
  AppTranslate,
  PushErrorToast,
  PushToast,
  RunMutation
} from './appTypes';
import {
  applyProxyRemovalToRule,
  isSimpleCreatedRuleId,
  normalizeProxyImportText,
  planProxyRemoval
} from './friendly';
import { routewardClient } from './ipc';
import type { ProxyEvidence } from './protectionHealth';

/** Everything a test result depends on: a change to any of it makes the result worthless. */
export function proxyTestPrint(profileId: string, node: ProxyNode | undefined): string {
  return JSON.stringify(
    node
      ? [
          profileId,
          node.host,
          node.port,
          node.protocol,
          node.tls,
          node.tlsSkipVerify ?? false,
          node.sni,
          node.auth?.username ?? null,
          node.auth?.hasPassword ?? false
        ]
      : [profileId]
  );
}

type ProxyTest = ProxyEvidence & { print: string };

interface UseProxiesParams {
  t: AppTranslate;
  daemonConnected: boolean;
  profile: ProfileConfig;
  pushToast: PushToast;
  pushErrorToast: PushErrorToast;
  runMutation: RunMutation;
}

/** Dated proxy test results and the outage banner dismissal, plus the proxy and failover actions built on them. */
export const useProxies = (params: UseProxiesParams) => {
  const { t, daemonConnected, profile, pushToast, pushErrorToast, runMutation } =
    params;
  const [outageDismissedForKey, setOutageDismissedForKey] = useState<string | null>(
    null
  );
  /** Last test of each proxy made from this window, dated so that it can age. */
  const [storedTests, setProxyTests] = useState<Record<string, ProxyTest>>({});

  const printOf = (proxyId: string) => {
    const current = routewardClient.getProfile();
    return proxyTestPrint(
      current.profileId,
      current.proxies.find((p) => p.id === proxyId)
    );
  };

  const isCurrent = (proxyId: string, test: ProxyTest) =>
    test.print ===
    proxyTestPrint(
      profile.profileId,
      profile.proxies.find((p) => p.id === proxyId)
    );
  const proxyTests = useMemo<Record<string, ProxyEvidence>>(
    () =>
      Object.fromEntries(
        Object.entries(storedTests).filter(([id, test]) => isCurrent(id, test))
      ),
    [storedTests, profile]
  );
  // Forgotten for good: going back to earlier settings does not bring a result back.
  useEffect(() => {
    setProxyTests((prev) => {
      const kept = Object.entries(prev).filter(([id, test]) => isCurrent(id, test));
      return kept.length === Object.keys(prev).length ? prev : Object.fromEntries(kept);
    });
  }, [profile]);

  /** Drops the result of a proxy whose change cannot be seen here, such as a new password. */
  const forgetProxyTest = (proxyId: string) => {
    setProxyTests((prev) => {
      const next = { ...prev };
      delete next[proxyId];
      return next;
    });
  };

  /** `print` is the one taken when the test started. */
  const recordProxyTestReport = (
    proxyId: string,
    report: { reachable: boolean } | null,
    print: string = printOf(proxyId)
  ) => {
    if (!report) return;
    setProxyTests((prev) => ({
      ...prev,
      [proxyId]: { reachable: report.reachable, checkedAtEpochMs: Date.now(), print }
    }));
  };

  const testAndRecordProxy = async (proxyId: string) => {
    const print = printOf(proxyId);
    const report = await routewardClient.testProxy(proxyId).catch(() => null);
    recordProxyTestReport(proxyId, report, print);
    return report;
  };

  /** Tests every enabled proxy that appeared since `knownIds`, like a proxy added by hand. */
  const testAddedProxies = (knownIds: Set<string>) => {
    if (!daemonConnected) return;
    routewardClient
      .getProfile()
      .proxies.filter((p) => p.enabled && !knownIds.has(p.id))
      .forEach((p) => {
        void testAndRecordProxy(p.id);
      });
  };

  const handleToggleSimpleFailover = async (
    enabled: boolean,
    chain: ProxyChain | null
  ) => {
    // Only the chain managed by the Simple screen is touched: Expert chains are never adopted.
    if (!chain || chain.id !== UI_CONFIG.SIMPLE_FAILOVER_CHAIN_ID) return;
    try {
      if (enabled) {
        await routewardClient.upsertChain(chain);
        const rulesToMigrate = profile.rules.filter(
          (r) => isSimpleCreatedRuleId(r.id) && r.action.type === 'proxy'
        );
        for (const rule of rulesToMigrate) {
          await routewardClient.upsertRule({
            ...rule,
            action: { type: 'chain', targetId: chain.id }
          });
        }
        pushToast(t('proxies.simple.failover_applied_toast'), 'success');
      } else {
        const primaryProxyId = profile.proxies.find((p) => p.enabled)?.id;
        // Every rule that still points at the chain must move before the chain disappears.
        const rulesToRestore = profile.rules.filter(
          (r) => r.action.type === 'chain' && r.action.targetId === chain.id
        );
        for (const rule of rulesToRestore) {
          await routewardClient.upsertRule(
            primaryProxyId
              ? { ...rule, action: { type: 'proxy', targetId: primaryProxyId } }
              : { ...rule, enabled: false }
          );
        }
        await routewardClient.removeChain(chain.id);
        const disabledCount = primaryProxyId
          ? 0
          : rulesToRestore.filter((r) => r.enabled).length;
        pushToast(
          disabledCount > 0
            ? t('proxies.simple.failover_disabled_rules_toast', {
                count: disabledCount
              })
            : t('proxies.simple.failover_disabled_toast'),
          'info'
        );
      }
    } catch (err) {
      pushErrorToast(err);
    }
  };

  const handleRemoveProxyWithCleanup = async (proxyId: string) => {
    const removedProxy = profile.proxies.find((p) => p.id === proxyId) ?? null;
    const plan = planProxyRemoval(
      proxyId,
      profile.proxies,
      profile.chains,
      profile.rules
    );
    const removedFailoverChain = plan.removeFailoverChain
      ? (profile.chains.find((c) => c.id === UI_CONFIG.SIMPLE_FAILOVER_CHAIN_ID) ??
        null)
      : null;
    try {
      // Rules first: they move to the new primary proxy, or are turned off when none is left.
      // They are never switched to a direct connection (that would expose the real IP address).
      for (const rule of plan.affectedRules) {
        await routewardClient.upsertRule(applyProxyRemovalToRule(rule, plan));
      }
      if (removedFailoverChain) {
        await routewardClient.removeChain(removedFailoverChain.id);
      }
      await routewardClient.removeProxy(proxyId);
      forgetProxyTest(proxyId);

      let message = t('app.toast.proxy.deleted');
      if (plan.newPrimary && plan.affectedRules.length > 0) {
        message = t('proxies.delete.toast_retargeted', {
          count: plan.affectedRules.length,
          name: plan.newPrimary.name
        });
      } else if (!plan.newPrimary && plan.affectedEnabledCount > 0) {
        message = t('proxies.delete.toast_disabled', {
          count: plan.affectedEnabledCount
        });
      }

      // The UI never holds a proxy password: a restored proxy needs it typed again.
      const hadPassword = Boolean(removedProxy?.auth?.hasPassword);
      const restoredProxy = removedProxy
        ? {
            ...removedProxy,
            auth: removedProxy.auth
              ? {
                  username: removedProxy.auth.username,
                  hasPassword: false
                }
              : null
          }
        : null;
      pushToast(
        message,
        'warning',
        restoredProxy
          ? {
              label: t('app.toast.undo'),
              onAction: () => {
                runMutation(
                  async () => {
                    await routewardClient.upsertProxy(restoredProxy);
                    if (removedFailoverChain) {
                      await routewardClient.upsertChain(removedFailoverChain);
                    }
                    for (const rule of plan.affectedRules) {
                      await routewardClient.upsertRule(rule);
                    }
                  },
                  () =>
                    pushToast(
                      hadPassword
                        ? t('proxies.delete.undo_password_needed')
                        : t('app.toast.undo_applied'),
                      hadPassword ? 'warning' : 'info'
                    )
                );
              }
            }
          : undefined
      );
    } catch (err) {
      pushErrorToast(err);
    }
  };

  const handleSetPrimaryProxy = async (proxyId: string) => {
    const oldPrimaryId = profile.proxies.find((p) => p.enabled)?.id;
    try {
      await routewardClient.setPrimaryProxy(proxyId);
      const newPrimaryId = routewardClient
        .getProfile()
        .proxies.find((p) => p.enabled)?.id;
      // Only rules created from Simple screens follow the primary proxy: Expert rules stay put.
      let movedCount = 0;
      if (oldPrimaryId && newPrimaryId === proxyId && oldPrimaryId !== proxyId) {
        const rulesToMove = profile.rules.filter(
          (r) =>
            isSimpleCreatedRuleId(r.id) &&
            r.action.type === 'proxy' &&
            r.action.targetId === oldPrimaryId
        );
        for (const rule of rulesToMove) {
          await routewardClient.upsertRule({
            ...rule,
            action: { type: 'proxy', targetId: proxyId }
          });
          movedCount += 1;
        }
      }
      pushToast(
        movedCount > 0
          ? t('proxies.primary.toast_rules_moved', { count: movedCount })
          : t('app.toast.proxy.primary_changed'),
        'success'
      );
    } catch (err) {
      pushErrorToast(err);
    }
  };

  const handlePasteProxyFromClipboard = async () => {
    if (!navigator.clipboard || typeof navigator.clipboard.readText !== 'function') {
      pushToast(t('app.toast.proxy.clipboard_empty'), 'warning');
      return;
    }
    try {
      const raw = normalizeProxyImportText(
        (await navigator.clipboard.readText()).trim(),
        UI_CONFIG.DEFAULT_LINK_PROXY_PROTOCOL
      );
      if (!raw || !raw.includes('://')) {
        pushToast(t('app.toast.proxy.clipboard_empty'), 'warning');
        return;
      }
      const beforeIds = new Set(profile.proxies.map((p) => p.id));
      const count = await routewardClient.importProxyUris(raw);
      if (count > 0) {
        pushToast(t('app.toast.proxy.imported_uris', { count }), 'success');
        testAddedProxies(beforeIds);
      } else {
        pushToast(t('app.toast.proxy.clipboard_empty'), 'warning');
      }
    } catch (err) {
      pushErrorToast(err);
    }
  };

  return {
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
  };
};
