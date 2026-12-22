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

import type {
  ProxyChain,
  ProxyNode,
  RoutingRule,
  RuleAction
} from '../types/routeward';
import { resolveSimpleProxyAction } from './friendly';

/** Everything that decides which proxies the traffic really goes through. */
export interface TrafficConfig {
  rules: RoutingRule[];
  defaultAction: RuleAction;
  proxies: ProxyNode[];
  chains: ProxyChain[];
}

/** A proxy or a chain some traffic is sent to. */
export interface ProxyTarget {
  id: string;
  type: 'proxy' | 'chain';
  /** True when every hop is needed; false when one answering hop is enough. */
  strict: boolean;
  hops: ProxyNode[];
}

function isLive(rule: RoutingRule, nowMs: number): boolean {
  return rule.enabled && !(rule.expiresAt && Date.parse(rule.expiresAt) <= nowMs);
}

function toTarget(action: RuleAction, traffic: TrafficConfig): ProxyTarget | null {
  const id = action.targetId ?? '';
  if (action.type === 'proxy') {
    const proxy = traffic.proxies.find((p) => p.id === id);
    return { id, type: 'proxy', strict: true, hops: proxy ? [proxy] : [] };
  }
  if (action.type !== 'chain') {
    return null;
  }
  const chain = traffic.chains.find((c) => c.id === id);
  const hops = (chain?.proxyIds ?? [])
    .map((proxyId) => traffic.proxies.find((p) => p.id === proxyId))
    .filter((p): p is ProxyNode => Boolean(p?.enabled));
  return {
    id,
    type: 'chain',
    // The engine treats a chain without a strategy as a strict sequence.
    strict: (chain?.strategy ?? 'sequence') === 'sequence',
    hops
  };
}

/** Distinct targets of the enabled, unexpired rules and of the default action. */
export function usedProxyTargets(traffic: TrafficConfig, nowMs: number): ProxyTarget[] {
  const actions = [
    ...traffic.rules
      .filter((rule) => isLive(rule, nowMs))
      .sort((a, b) => a.priority - b.priority)
      .map((rule) => rule.action),
    traffic.defaultAction
  ];
  const targets = new Map<string, ProxyTarget>();
  for (const action of actions) {
    const target = toTarget(action, traffic);
    if (target) {
      targets.set(`${target.type}:${target.id}`, target);
    }
  }
  return Array.from(targets.values());
}

/**
 * The target that stands for "your proxy": the one Simple screens would use when some traffic
 * goes there, else the first one in use.
 */
export function mainProxyTarget(
  traffic: TrafficConfig,
  used: ProxyTarget[]
): ProxyTarget | null {
  const simple = resolveSimpleProxyAction(traffic.proxies, traffic.chains);
  return (
    used.find((t) => t.type === simple?.type && t.id === simple.targetId) ??
    used[0] ??
    null
  );
}

/** First proxy of the main target, falling back to the first enabled one. */
export function mainProxy(traffic: TrafficConfig, nowMs: number): ProxyNode | null {
  const main = mainProxyTarget(traffic, usedProxyTargets(traffic, nowMs));
  return main?.hops[0] ?? traffic.proxies.find((p) => p.enabled) ?? null;
}
