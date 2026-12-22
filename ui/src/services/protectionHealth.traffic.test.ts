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
import { ProxyChain, ProxyNode, RoutingRule, RuleAction } from '../types/routeward';
import {
  computeProtectionHealth,
  isModeRestartPending,
  protectionHealthParams,
  protectionHealthTexts,
  ProtectionHealthInput,
  resolveProxyEvidence
} from './protectionHealth';
import { connectionDestination } from './destination';
import { localizeEngineRuleName } from './friendly';

const NOW = 1_800_000_000_000;
const OLD = NOW - 60 * 60_000;

const node = (id: string, enabled = true): ProxyNode => ({
  id,
  name: `Name ${id}`,
  protocol: 'socks5',
  host: `${id}.example.com`,
  port: 1080,
  auth: null,
  udpEnabled: true,
  tls: false,
  sni: null,
  enabled,
  lastLatencyMs: null,
  exitIp: null
});

const rule = (id: string, action: RuleAction, extra: Partial<RoutingRule> = {}): RoutingRule => ({
  id,
  name: id,
  enabled: true,
  priority: 10,
  processPatterns: [],
  domainPatterns: [],
  ipCidrs: [],
  portRanges: [],
  protocol: 'any',
  action,
  ...extra
});

const via = (targetId: string): RuleAction => ({ type: 'proxy', targetId });
const chain = (strategy: ProxyChain['strategy']): ProxyChain => ({
  id: 'ch',
  name: 'Chain',
  strategy,
  proxyIds: ['a', 'b'],
  enabled: true
});

function health(
  options: {
    proxies?: ProxyNode[];
    chains?: ProxyChain[];
    rules?: RoutingRule[];
    defaultAction?: RuleAction;
    status?: Array<[string, boolean, number]>;
    extra?: Partial<ProtectionHealthInput>;
  } = {}
) {
  const proxies = options.proxies ?? [node('a'), node('b')];
  return computeProtectionHealth({
    diagnostics: {
      daemonConnected: true,
      running: true,
      pausedUntilEpochMs: null,
      autoStartErrorKey: null,
      proxyStatus: (options.status ?? []).map(([proxyId, reachable, checkedAtEpochMs]) => ({
        proxyId,
        reachable,
        checkedAtEpochMs
      }))
    },
    primaryProxy: proxies[0],
    proxyReachability: 'unknown',
    nowMs: NOW,
    traffic: {
      proxies,
      chains: options.chains ?? [],
      rules: options.rules ?? [],
      defaultAction: options.defaultAction ?? { type: 'direct' }
    },
    ...options.extra
  });
}

describe('health follows what the traffic really uses', () => {
  it('says the proxy is unused when no live rule nor the default action reaches it', () => {
    for (const rules of [
      [],
      [rule('r', via('a'), { enabled: false })],
      [rule('r', via('a'), { expiresAt: new Date(NOW - 1000).toISOString() })]
    ]) {
      const result = health({ rules, status: [['a', true, NOW]] });
      expect([result.state, result.tone, result.ipHidden]).toEqual([
        'active_proxy_unused',
        'warn',
        false
      ]);
    }
    expect(health({ defaultAction: via('a'), status: [['a', true, NOW]] }).state).toBe(
      'active_proxy_ok'
    );
  });

  it('reports a dead proxy that is not the first one, by name', () => {
    const result = health({
      rules: [rule('r1', via('a')), rule('r2', via('b'))],
      status: [['a', true, NOW], ['b', false, NOW]]
    });
    expect(result.state).toBe('active_proxy_unreachable');
    expect(result.focusProxyId).toBe('b');
    expect(protectionHealthParams(result, 'en', NOW).name).toBe('Name b');
    expect(protectionHealthTexts(result).desc).toBe(
      'dashboard.health.active_proxy_unreachable.desc_named'
    );
  });

  it('takes the worst hop of a strict chain and the best one of the other strategies', () => {
    const status: Array<[string, boolean, number]> = [['a', true, NOW], ['b', false, NOW]];
    const rules = [rule('r', { type: 'chain', targetId: 'ch' })];
    expect(health({ rules, status, chains: [chain('sequence')] }).state).toBe(
      'active_proxy_unreachable'
    );
    expect(health({ rules, status, chains: [chain(undefined)] }).state).toBe(
      'active_proxy_unreachable'
    );
    for (const strategy of ['failover', 'load_balance', 'lowest_latency'] as const) {
      expect(health({ rules, status, chains: [chain(strategy)] }).state).toBe('active_proxy_ok');
    }
  });

  it('dates the state from the main target, or the first used one', () => {
    const status: Array<[string, boolean, number]> = [['a', true, NOW], ['b', true, OLD]];
    expect(health({ rules: [rule('r', via('b'))], status }).state).toBe('active_proxy_stale');
    expect(
      health({ rules: [rule('r', via('b')), rule('s', via('a'))], status }).state
    ).toBe('active_proxy_ok');
  });

  it('can be told to leave a passing interception loss aside', () => {
    const diagnostics = {
      daemonConnected: true,
      running: true,
      pausedUntilEpochMs: null,
      autoStartErrorKey: null,
      interceptionActive: false
    };
    const result = health({ extra: { diagnostics, reportInterceptionStopped: false } });
    expect([result.state, result.tone, result.engineActive, result.ipHidden]).toEqual([
      'active_checking',
      'info',
      true,
      false
    ]);
  });

  it('asks for a restart when a relay-only engine is switched to interception', () => {
    const diagnostics = {
      daemonConnected: true,
      running: true,
      pausedUntilEpochMs: null,
      autoStartErrorKey: null,
      interceptionMode: 'hybrid' as const,
      interceptionActive: false
    };
    expect(isModeRestartPending(diagnostics, true)).toBe(true);
    expect(isModeRestartPending(diagnostics, false)).toBe(false);
  });
});

describe('evidence comparison', () => {
  const status = [{ proxyId: 'a', reachable: false, checkedAtEpochMs: NOW }];

  it('lets a failure win over a success of the same minute', () => {
    const ui = { reachable: true, checkedAtEpochMs: NOW + 30_000 };
    expect(resolveProxyEvidence('a', status, ui, NOW + 40_000).check).toBe('fresh_down');
  });

  it('ignores a test made here for a proxy the daemon has no entry for', () => {
    const ui = { reachable: true, checkedAtEpochMs: NOW };
    expect(resolveProxyEvidence('b', status, ui, NOW).check).toBe('none');
  });
});

describe('destination and names', () => {
  const conn = {
    processName: 'System',
    processPath: 'pid:4',
    targetHost: '203.0.113.9',
    resolvedDomain: 'files.example.com'
  };

  it('names the real address of an unidentified program', () => {
    expect(connectionDestination(conn, '198.18.0.0/15')).toBe('203.0.113.9');
    expect(
      connectionDestination({ ...conn, targetHost: '198.19.0.4' }, '198.18.0.0/15')
    ).toBe('files.example.com');
    expect(
      connectionDestination({ ...conn, processName: 'a.exe', processPath: 'C:/a.exe' }, '198.18.0.0/15')
    ).toBe('files.example.com');
  });

  it('gives the expired Fake-IP rule a plain name', () => {
    expect(localizeEngineRuleName('FakeIP:UnmappedOrExpired', (key) => key)).toBe(
      'rules.generated.policy_fake_ip'
    );
  });
});
