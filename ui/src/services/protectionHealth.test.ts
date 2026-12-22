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

import { describe, expect, it } from 'vitest';
import en from '../../../locales/en.json';
import fr from '../../../locales/fr.json';
import { UI_CONFIG } from '../config/constants';
import { ProxyNode, TrackedConnection } from '../types/routeward';
import {
  computeProtectionHealth,
  formatPauseEnd,
  PROTECTION_HEALTH_TEXTS,
  PROTECTION_HEALTH_VARIANT_KEYS,
  isModeRestartPending,
  isRecentProxyFailure,
  protectionHealthParams,
  protectionHealthTexts,
  ProtectionHealthInput,
  resolveProxyReachability,
  secondsUntil
} from './protectionHealth';

const proxy: ProxyNode = {
  id: 'p1',
  name: 'Proxy',
  protocol: 'socks5',
  host: 'proxy.example.com',
  port: 1080,
  auth: null,
  udpEnabled: true,
  tls: false,
  sni: null,
  enabled: true,
  lastLatencyMs: null,
  exitIp: null
};

function input(
  overrides: Partial<ProtectionHealthInput['diagnostics']>,
  primaryProxy: ProxyNode | null,
  proxyReachability: ProtectionHealthInput['proxyReachability'] = 'unknown'
): ProtectionHealthInput {
  return {
    diagnostics: {
      daemonConnected: true,
      running: true,
      pausedUntilEpochMs: null,
      autoStartErrorKey: null,
      ...overrides
    },
    primaryProxy,
    proxyReachability
  };
}

function lookup(root: unknown, key: string): unknown {
  return key
    .split('.')
    .reduce<unknown>((node, part) => (node as Record<string, unknown>)?.[part], root);
}

describe('computeProtectionHealth', () => {
  it('reports a stopped service when the daemon is not reachable', () => {
    const health = computeProtectionHealth(
      input({ daemonConnected: false, running: false }, proxy)
    );
    expect(health.state).toBe('service_stopped');
    expect(health.engineActive).toBe(false);
    expect(health.ipHidden).toBe(false);
  });

  it('reports protection off when the service runs but the engine is stopped', () => {
    expect(
      computeProtectionHealth(input({ running: false }, proxy)).state
    ).toBe('stopped');
  });

  it('reports a pause with its end time, and never counts it as active', () => {
    const health = computeProtectionHealth(
      input({ running: false, pausedUntilEpochMs: 1_800_000_000_000 }, proxy)
    );
    expect(health.state).toBe('paused');
    expect(health.pausedUntilEpochMs).toBe(1_800_000_000_000);
    expect(health.engineActive).toBe(false);
    expect(health.ipHidden).toBe(false);
  });

  it('reports the automatic start error with its key', () => {
    const health = computeProtectionHealth(
      input({ running: false, autoStartErrorKey: 'errors.interceptor.driver_missing' }, null)
    );
    expect(health.state).toBe('error');
    expect(health.errorKey).toBe('errors.interceptor.driver_missing');
  });

  it('only claims a hidden IP address when the proxy answered its test', () => {
    const ok = computeProtectionHealth(input({}, proxy, 'reachable'));
    expect(ok.state).toBe('active_proxy_ok');
    expect(ok.ipHidden).toBe(true);

    const untested = computeProtectionHealth(input({}, proxy, 'unknown'));
    expect(untested.state).toBe('active_proxy_untested');
    expect(untested.ipHidden).toBe(false);

    const down = computeProtectionHealth(input({}, proxy, 'unreachable'));
    expect(down.state).toBe('active_proxy_unreachable');
    expect(down.ipHidden).toBe(false);
  });

  it('never claims a hidden IP address when there is no proxy', () => {
    const health = computeProtectionHealth(input({}, null, 'reachable'));
    expect(health.state).toBe('active_no_proxy');
    expect(health.engineActive).toBe(true);
    expect(health.ipHidden).toBe(false);
  });

  it('has EN and FR texts for every state', () => {
    for (const texts of Object.values(PROTECTION_HEALTH_TEXTS)) {
      for (const key of Object.values(texts)) {
        expect(typeof lookup(en, key)).toBe('string');
        expect(typeof lookup(fr, key)).toBe('string');
      }
    }
  });
});

describe('resolveProxyReachability', () => {
  it('prefers a recorded failure, then a recorded success, then the stored latency', () => {
    expect(resolveProxyReachability(null, [], [], false)).toBe('unknown');
    expect(resolveProxyReachability(proxy, ['p1'], ['p1'], false)).toBe('unreachable');
    expect(resolveProxyReachability(proxy, [], ['p1'], false)).toBe('reachable');
    expect(resolveProxyReachability(proxy, [], [], true)).toBe('unreachable');
    expect(
      resolveProxyReachability({ ...proxy, lastLatencyMs: 40 }, [], [], false)
    ).toBe('reachable');
    expect(resolveProxyReachability(proxy, [], [], false)).toBe('unknown');
  });
});

describe('pause helpers', () => {
  it('formats the end of a pause as a 24-hour wall-clock time', () => {
    const noon = new Date(2026, 10, 22, 14, 5, 0).getTime();
    expect(formatPauseEnd(noon, 'en')).toMatch(/^14:05$/);
  });

  it('counts the seconds left and never goes below zero', () => {
    expect(secondsUntil(10_500, 10_000)).toBe(1);
    expect(secondsUntil(10_000, 10_000)).toBe(0);
    expect(secondsUntil(9_000, 10_000)).toBe(0);
  });
});

const NOW = 1_800_000_000_000;
const FRESH = NOW - 60_000;
const OLD = NOW - UI_CONFIG.PROXY_EVIDENCE_FRESH_MS - 1;

function withStatus(
  reachable: boolean,
  checkedAtEpochMs: number,
  extra: Partial<ProtectionHealthInput> = {}
) {
  return computeProtectionHealth({
    ...input(
      { proxyStatus: [{ proxyId: 'p1', reachable, checkedAtEpochMs }] },
      { ...proxy, lastLatencyMs: 12 },
      reachable ? 'unreachable' : 'reachable'
    ),
    nowMs: NOW,
    ...extra
  });
}

describe('health from the daemon proxy status', () => {
  it('claims a hidden address only for a recent success', () => {
    const health = withStatus(true, FRESH);
    expect(health.state).toBe('active_proxy_ok');
    expect(health.ipHidden).toBe(true);
  });

  it('turns an old success into a dated statement, toned by the kill switch', () => {
    const on = withStatus(true, OLD, { killSwitchEnabled: true });
    expect([on.state, on.tone, on.ipHidden]).toEqual(['active_proxy_stale', 'info', false]);
    expect(on.proxyCheckedAtEpochMs).toBe(OLD);
    expect(withStatus(true, OLD, { killSwitchEnabled: false }).tone).toBe('warn');
  });

  it('words the age of an old success in minutes, hours, then days', () => {
    const age = (ms: number) =>
      protectionHealthParams(withStatus(true, NOW - ms), 'fr', NOW).age;
    expect(age(25 * 60_000)).toBe('il y a 25 min');
    expect(age(3 * 3_600_000)).toBe('il y a 3 h');
    expect(age(50 * 3_600_000)).toBe('il y a 2 j');
  });

  it('separates a recent failure from an old one', () => {
    expect(withStatus(false, FRESH).state).toBe('active_proxy_unreachable');
    const old = withStatus(false, OLD);
    expect(old.state).toBe('active_proxy_untested');
    expect(protectionHealthTexts(old).desc).toBe(PROTECTION_HEALTH_VARIANT_KEYS.checkedTooLongAgo);
  });

  it('ignores the stored latency and the id lists when the daemon reports no evidence', () => {
    const health = computeProtectionHealth({
      ...input({ proxyStatus: [] }, { ...proxy, lastLatencyMs: 12 }, 'reachable'),
      nowMs: NOW
    });
    expect(health.state).toBe('active_proxy_untested');
  });

  it('uses the newest of the daemon evidence and the test made here', () => {
    expect(
      withStatus(true, OLD, { uiEvidence: { reachable: false, checkedAtEpochMs: FRESH } }).state
    ).toBe('active_proxy_unreachable');
    expect(
      withStatus(true, FRESH, { uiEvidence: { reachable: false, checkedAtEpochMs: OLD } }).state
    ).toBe('active_proxy_ok');
  });

  it('says apps connect directly when the kill switch is off', () => {
    expect(protectionHealthTexts(withStatus(false, FRESH, { killSwitchEnabled: false })).desc).toBe(
      PROTECTION_HEALTH_VARIANT_KEYS.unreachableWithoutKillSwitch
    );
    expect(protectionHealthTexts(withStatus(false, FRESH)).desc).toBe(
      'dashboard.health.active_proxy_unreachable.desc'
    );
  });

  it('has EN and FR variant texts', () => {
    for (const key of Object.values(PROTECTION_HEALTH_VARIANT_KEYS)) {
      expect(typeof lookup(en, key)).toBe('string');
      expect(typeof lookup(fr, key)).toBe('string');
    }
  });
});

describe('interception state', () => {
  it('wins over every other active state when the engine no longer filters', () => {
    for (const primary of [proxy, null]) {
      const health = computeProtectionHealth(
        input({ interceptionMode: 'hybrid', interceptionActive: false }, primary, 'reachable')
      );
      expect([health.state, health.tone, health.ipHidden]).toEqual([
        'active_interception_stopped',
        'bad',
        false
      ]);
    }
  });

  it('claims nothing for an older daemon or for the relay mode', () => {
    for (const diag of [
      {},
      { interceptionActive: null, interceptionMode: 'hybrid' as const },
      { interceptionActive: false, interceptionMode: 'relay' as const }
    ]) {
      expect(computeProtectionHealth(input(diag, proxy, 'reachable')).state).toBe(
        'active_proxy_ok'
      );
    }
  });

  it('flags a relay mode that still waits for a restart', () => {
    const diag = input({ interceptionMode: 'relay', interceptionActive: true }, null).diagnostics;
    expect(isModeRestartPending(diag)).toBe(true);
    expect(isModeRestartPending({ ...diag, interceptionActive: undefined })).toBe(false);
    expect(isModeRestartPending({ ...diag, running: false })).toBe(false);
  });
});

describe('isRecentProxyFailure (older daemon)', () => {
  const failure = (at: number, proxyId?: string) =>
    ({ startedAt: new Date(at).toISOString(), proxyId }) as TrackedConnection;

  it('counts a recent failure of this proxy or of an unnamed one', () => {
    expect(isRecentProxyFailure(failure(FRESH, 'p1'), proxy, undefined, NOW)).toBe(true);
    expect(isRecentProxyFailure(failure(FRESH), proxy, undefined, NOW)).toBe(true);
  });

  it('ignores an old failure, another proxy and a failure followed by a success', () => {
    expect(isRecentProxyFailure(failure(OLD, 'p1'), proxy, undefined, NOW)).toBe(false);
    expect(isRecentProxyFailure(failure(FRESH, 'p2'), proxy, undefined, NOW)).toBe(false);
    expect(
      isRecentProxyFailure(failure(FRESH, 'p1'), proxy, { reachable: true, checkedAtEpochMs: NOW }, NOW)
    ).toBe(false);
  });
});
