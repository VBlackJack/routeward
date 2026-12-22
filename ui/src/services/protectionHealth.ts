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

import { UI_CONFIG } from '../config/constants';
import {
  ProxyNode,
  SystemDiagnostics,
  TrackedConnection
} from '../types/routeward';
import { formatRelativeAge } from './format';
import {
  mainProxyTarget,
  ProxyTarget,
  TrafficConfig,
  usedProxyTargets
} from './proxyTargets';

/** What the last test of the primary proxy said. `unknown` means it was never tested. */
export type ProxyReachability = 'reachable' | 'unreachable' | 'unknown';

/**
 * The single answer to "am I protected?" shared by the header pill, the home hero, the
 * checklist and the expert banner.
 */
export type ProtectionHealthState =
  | 'service_stopped'
  | 'stopped'
  | 'paused'
  | 'error'
  | 'active_proxy_ok'
  | 'active_proxy_stale'
  | 'active_proxy_untested'
  | 'active_proxy_unreachable'
  | 'active_proxy_unused'
  | 'active_no_proxy'
  | 'active_checking'
  | 'active_interception_stopped';

/** `info` states something dated: neither a success nor a problem. */
export type ProtectionHealthTone = 'ok' | 'info' | 'warn' | 'bad';

/** One dated observation of a proxy, from a test in this window or from the daemon. */
export interface ProxyEvidence {
  reachable: boolean;
  checkedAtEpochMs: number;
}

/** How old and how good the newest evidence about a proxy is. */
export type ProxyCheck = 'fresh_ok' | 'stale_ok' | 'fresh_down' | 'stale_down' | 'none';

export interface ProtectionHealth {
  state: ProtectionHealthState;
  tone: ProtectionHealthTone;
  /** Unix time (ms) at which a pause ends, only set in the `paused` state. */
  pausedUntilEpochMs: number | null;
  /**
   * True when the engine is switched on (any `active_*` state). In
   * `active_interception_stopped` it is on but no longer filters.
   */
  engineActive: boolean;
  /** True only when a proxy answered its last test: the one state that may claim a hidden IP. */
  ipHidden: boolean;
  /** Error key reported by the daemon for the `error` state. */
  errorKey: string | null;
  /** False when apps of a dead proxy connect directly instead of being blocked. */
  killSwitchEnabled: boolean;
  /** Evidence about the proxy in focus; null when the daemon reports none (older daemon). */
  proxyCheck: ProxyCheck | null;
  /** Time of that evidence, null when there is none. */
  proxyCheckedAtEpochMs: number | null;
  /** The proxy the status is about: the one that does not answer, else the main one. */
  focusProxyId: string | null;
  /** Names of the proxies that do not answer, set only when several proxies are configured. */
  downProxyName: string | null;
}

export interface ProtectionHealthInput {
  diagnostics: Pick<
    SystemDiagnostics,
    'daemonConnected' | 'running' | 'pausedUntilEpochMs' | 'autoStartErrorKey'
  > &
    Partial<
      Pick<SystemDiagnostics, 'interceptionMode' | 'interceptionActive' | 'proxyStatus'>
    >;
  primaryProxy: ProxyNode | null;
  /** Only used when the daemon sends no `proxyStatus`. */
  proxyReachability: ProxyReachability;
  /** Last test of the primary proxy made from this window. */
  uiEvidence?: ProxyEvidence | null;
  killSwitchEnabled?: boolean;
  nowMs?: number;
  /**
   * What the traffic really uses. Without it the primary proxy is assumed to carry the
   * traffic; with it, `primaryProxy` must be the proxy `mainProxy` returns.
   */
  traffic?: TrafficConfig;
  /** Tests made from this window, per proxy. `uiEvidence` is the one of `primaryProxy`. */
  uiTests?: Record<string, ProxyEvidence>;
  /**
   * False while a stopped interception is too recent, or explained, to be reported as a
   * problem: the state is then `active_checking`.
   */
  reportInterceptionStopped?: boolean;
}

/** Locale keys of one health state, kept as literals so every key stays traceable in sources. */
export interface ProtectionHealthTexts {
  pill: string;
  title: string;
  desc: string;
  badge: string;
}

export const PROTECTION_HEALTH_TEXTS: Record<
  ProtectionHealthState,
  ProtectionHealthTexts
> = {
  service_stopped: {
    pill: 'dashboard.health.service_stopped.pill',
    title: 'dashboard.health.service_stopped.title',
    desc: 'dashboard.health.service_stopped.desc',
    badge: 'dashboard.health.service_stopped.badge'
  },
  stopped: {
    pill: 'dashboard.health.stopped.pill',
    title: 'dashboard.health.stopped.title',
    desc: 'dashboard.health.stopped.desc',
    badge: 'dashboard.health.stopped.badge'
  },
  paused: {
    pill: 'dashboard.health.paused.pill',
    title: 'dashboard.health.paused.title',
    desc: 'dashboard.health.paused.desc',
    badge: 'dashboard.health.paused.badge'
  },
  error: {
    pill: 'dashboard.health.error.pill',
    title: 'dashboard.health.error.title',
    desc: 'dashboard.health.error.desc',
    badge: 'dashboard.health.error.badge'
  },
  active_proxy_ok: {
    pill: 'dashboard.health.active_proxy_ok.pill',
    title: 'dashboard.health.active_proxy_ok.title',
    desc: 'dashboard.health.active_proxy_ok.desc',
    badge: 'dashboard.health.active_proxy_ok.badge'
  },
  active_proxy_stale: {
    pill: 'dashboard.health.active_proxy_stale.pill',
    title: 'dashboard.health.active_proxy_stale.title',
    desc: 'dashboard.health.active_proxy_stale.desc',
    badge: 'dashboard.health.active_proxy_stale.badge'
  },
  active_proxy_untested: {
    pill: 'dashboard.health.active_proxy_untested.pill',
    title: 'dashboard.health.active_proxy_untested.title',
    desc: 'dashboard.health.active_proxy_untested.desc',
    badge: 'dashboard.health.active_proxy_untested.badge'
  },
  active_proxy_unreachable: {
    pill: 'dashboard.health.active_proxy_unreachable.pill',
    title: 'dashboard.health.active_proxy_unreachable.title',
    desc: 'dashboard.health.active_proxy_unreachable.desc',
    badge: 'dashboard.health.active_proxy_unreachable.badge'
  },
  active_proxy_unused: {
    pill: 'dashboard.health.active_proxy_unused.pill',
    title: 'dashboard.health.active_proxy_unused.title',
    desc: 'dashboard.health.active_proxy_unused.desc',
    badge: 'dashboard.health.active_proxy_unused.badge'
  },
  active_no_proxy: {
    pill: 'dashboard.health.active_no_proxy.pill',
    title: 'dashboard.health.active_no_proxy.title',
    desc: 'dashboard.health.active_no_proxy.desc',
    badge: 'dashboard.health.active_no_proxy.badge'
  },
  active_checking: {
    pill: 'dashboard.health.active_checking.pill',
    title: 'dashboard.health.active_checking.title',
    desc: 'dashboard.health.active_checking.desc',
    badge: 'dashboard.health.active_checking.badge'
  },
  active_interception_stopped: {
    pill: 'dashboard.health.active_interception_stopped.pill',
    title: 'dashboard.health.active_interception_stopped.title',
    desc: 'dashboard.health.active_interception_stopped.desc',
    badge: 'dashboard.health.active_interception_stopped.badge'
  }
};

/** Descriptions that replace the default one of a state in a particular situation. */
export const PROTECTION_HEALTH_VARIANT_KEYS = {
  unreachableWithoutKillSwitch:
    'dashboard.health.active_proxy_unreachable.desc_no_killswitch',
  unreachableNamed: 'dashboard.health.active_proxy_unreachable.desc_named',
  unreachableNamedWithoutKillSwitch:
    'dashboard.health.active_proxy_unreachable.desc_named_no_killswitch',
  checkedTooLongAgo: 'dashboard.health.active_proxy_untested.desc_not_recent'
} as const;

/** Texts of a health state, adjusted to the kill switch and to the age of the evidence. */
export function protectionHealthTexts(
  health: ProtectionHealth
): ProtectionHealthTexts {
  const texts = PROTECTION_HEALTH_TEXTS[health.state];
  if (health.state === 'active_proxy_unreachable') {
    const keys = PROTECTION_HEALTH_VARIANT_KEYS;
    if (health.downProxyName !== null) {
      return {
        ...texts,
        desc: health.killSwitchEnabled
          ? keys.unreachableNamed
          : keys.unreachableNamedWithoutKillSwitch
      };
    }
    return health.killSwitchEnabled
      ? texts
      : { ...texts, desc: keys.unreachableWithoutKillSwitch };
  }
  if (health.state === 'active_proxy_untested' && health.proxyCheck === 'stale_down') {
    return { ...texts, desc: PROTECTION_HEALTH_VARIANT_KEYS.checkedTooLongAgo };
  }
  return texts;
}

/** True when the daemon reports that the engine is on but no longer sees the traffic. */
export function isInterceptionStopped(
  diagnostics: ProtectionHealthInput['diagnostics']
): boolean {
  return (
    diagnostics.daemonConnected &&
    diagnostics.running &&
    diagnostics.interceptionMode !== 'relay' &&
    diagnostics.interceptionActive === false
  );
}

/**
 * True when the chosen mode is not the one that runs: relay-only chosen while traffic is still
 * intercepted, or interception chosen while the engine was started as a relay only.
 */
export function isModeRestartPending(
  diagnostics: ProtectionHealthInput['diagnostics'],
  startedAsRelayOnly = false
): boolean {
  if (!diagnostics.daemonConnected || !diagnostics.running) {
    return false;
  }
  return diagnostics.interceptionMode === 'relay'
    ? diagnostics.interceptionActive === true
    : startedAsRelayOnly && diagnostics.interceptionActive === false;
}

/** Newest evidence about a proxy. At equal times a failure wins: success is never assumed. */
export function resolveProxyEvidence(
  proxyId: string,
  proxyStatus: NonNullable<SystemDiagnostics['proxyStatus']>,
  uiEvidence: ProxyEvidence | null | undefined,
  nowMs: number
): { check: ProxyCheck; checkedAtEpochMs: number | null } {
  const candidates: ProxyEvidence[] = proxyStatus.filter((s) => s.proxyId === proxyId);
  // The daemon drops its evidence when a proxy is edited: without an entry, a test made here
  // may describe the previous settings.
  if (uiEvidence && candidates.length > 0) {
    // The daemon rounds its times down: round ours alike, so that a tie is a tie.
    const step = UI_CONFIG.PROXY_EVIDENCE_GRANULARITY_MS;
    candidates.push({
      reachable: uiEvidence.reachable,
      checkedAtEpochMs: uiEvidence.checkedAtEpochMs - (uiEvidence.checkedAtEpochMs % step)
    });
  }
  const newest = candidates.sort(
    (a, b) =>
      b.checkedAtEpochMs - a.checkedAtEpochMs ||
      Number(a.reachable) - Number(b.reachable)
  )[0];
  if (!newest) {
    return { check: 'none', checkedAtEpochMs: null };
  }
  const age = nowMs - newest.checkedAtEpochMs;
  const fresh = age <= UI_CONFIG.PROXY_EVIDENCE_FRESH_MS;
  const check: ProxyCheck = newest.reachable
    ? fresh
      ? 'fresh_ok'
      : 'stale_ok'
    : fresh
      ? 'fresh_down'
      : 'stale_down';
  return { check, checkedAtEpochMs: newest.checkedAtEpochMs };
}

/**
 * True when a blocked connection still says something about `proxy` (older daemon): it is recent,
 * it concerns that proxy (or does not name one), and no later test succeeded.
 */
export function isRecentProxyFailure(
  failure: TrackedConnection | null | undefined,
  proxy: ProxyNode | null,
  uiEvidence: ProxyEvidence | null | undefined,
  nowMs: number
): boolean {
  if (!failure || !proxy) {
    return false;
  }
  if (failure.proxyId !== undefined && failure.proxyId !== proxy.id) {
    return false;
  }
  const failedAt = Date.parse(failure.startedAt);
  // An unreadable time gives an unknown age: it is not counted.
  if (!(nowMs - failedAt <= UI_CONFIG.PROXY_EVIDENCE_FRESH_MS)) {
    return false;
  }
  return !(uiEvidence?.reachable && uiEvidence.checkedAtEpochMs >= failedAt);
}

interface HopEvidence {
  proxy: ProxyNode;
  check: ProxyCheck;
  checkedAtEpochMs: number | null;
}

/** From the worst to the best thing known about a proxy. */
const CHECK_RANK: Record<ProxyCheck, number> = {
  fresh_down: 0,
  stale_down: 1,
  none: 2,
  stale_ok: 3,
  fresh_ok: 4
};

function hopEvidence(
  proxy: ProxyNode,
  input: ProtectionHealthInput,
  nowMs: number
): HopEvidence {
  const isPrimary = proxy.id === input.primaryProxy?.id;
  const uiEvidence =
    input.uiTests?.[proxy.id] ?? (isPrimary ? input.uiEvidence : undefined);
  if (input.diagnostics.proxyStatus) {
    return {
      proxy,
      ...resolveProxyEvidence(proxy.id, input.diagnostics.proxyStatus, uiEvidence, nowMs)
    };
  }
  // Older daemon: nothing is dated, so there is no stale evidence.
  const reachability = isPrimary
    ? input.proxyReachability
    : resolveProxyReachability(
        proxy,
        uiEvidence?.reachable === false ? [proxy.id] : [],
        uiEvidence?.reachable ? [proxy.id] : [],
        false
      );
  const check: ProxyCheck =
    reachability === 'reachable'
      ? 'fresh_ok'
      : reachability === 'unreachable'
        ? 'fresh_down'
        : 'none';
  return { proxy, check, checkedAtEpochMs: null };
}

/** The hop that decides a target: the worst of a strict chain, else the best one. */
function decidingHop(
  target: ProxyTarget,
  input: ProtectionHealthInput,
  nowMs: number
): HopEvidence | null {
  const hops = target.hops.map((proxy) => hopEvidence(proxy, input, nowMs));
  hops.sort((a, b) =>
    target.strict
      ? CHECK_RANK[a.check] - CHECK_RANK[b.check]
      : CHECK_RANK[b.check] - CHECK_RANK[a.check]
  );
  return hops[0] ?? null;
}

/** What the proxies in use allow to say. */
function assessProxies(input: ProtectionHealthInput, nowMs: number) {
  const { traffic, primaryProxy } = input;
  const used: ProxyTarget[] = traffic
    ? usedProxyTargets(traffic, nowMs)
    : primaryProxy
      ? [{ id: primaryProxy.id, type: 'proxy', strict: true, hops: [primaryProxy] }]
      : [];
  const mainTarget = traffic ? mainProxyTarget(traffic, used) : (used[0] ?? null);
  const down = used
    .map((target) => decidingHop(target, input, nowMs))
    .filter((hop): hop is HopEvidence => hop?.check === 'fresh_down');
  const main = mainTarget
    ? decidingHop(mainTarget, input, nowMs)
    : primaryProxy
      ? hopEvidence(primaryProxy, input, nowMs)
      : null;
  return {
    used,
    hasEnabledProxy: traffic ? traffic.proxies.some((p) => p.enabled) : false,
    down,
    focus: down[0] ?? main,
    downProxyName:
      down.length > 0 && (traffic?.proxies.length ?? 0) > 1
        ? Array.from(new Set(down.map((hop) => hop.proxy.name))).join(', ')
        : null
  };
}

/**
 * Combines the engine state, the pause deadline and the evidence about the proxies the traffic
 * uses into one state. "Your IP is hidden" is only ever the answer when a proxy answered.
 */
export function computeProtectionHealth(
  input: ProtectionHealthInput
): ProtectionHealth {
  const { diagnostics } = input;
  const proxies = assessProxies(input, input.nowMs ?? Date.now());
  // Dated evidence only exists with a daemon that reports it. Known whatever the engine does,
  // so that the proxy card never relies on an undated result.
  const dated = diagnostics.daemonConnected && Boolean(diagnostics.proxyStatus);
  const base: ProtectionHealth = {
    state: 'stopped',
    tone: 'bad',
    pausedUntilEpochMs: null,
    engineActive: false,
    ipHidden: false,
    errorKey: null,
    killSwitchEnabled: input.killSwitchEnabled ?? true,
    proxyCheck: dated ? (proxies.focus?.check ?? null) : null,
    proxyCheckedAtEpochMs: dated ? (proxies.focus?.checkedAtEpochMs ?? null) : null,
    focusProxyId: proxies.focus?.proxy.id ?? null,
    downProxyName: null
  };

  if (!diagnostics.daemonConnected) {
    return { ...base, state: 'service_stopped' };
  }

  if (!diagnostics.running) {
    if (diagnostics.pausedUntilEpochMs !== null) {
      return {
        ...base,
        state: 'paused',
        tone: 'warn',
        pausedUntilEpochMs: diagnostics.pausedUntilEpochMs
      };
    }
    if (diagnostics.autoStartErrorKey) {
      return {
        ...base,
        state: 'error',
        errorKey: diagnostics.autoStartErrorKey
      };
    }
    return base;
  }

  const active = { ...base, engineActive: true };
  if (isInterceptionStopped(diagnostics)) {
    // Not reported yet is still not protected: nothing green until the daemon says it filters.
    return (input.reportInterceptionStopped ?? true)
      ? { ...active, state: 'active_interception_stopped', tone: 'bad' }
      : { ...active, state: 'active_checking', tone: 'info' };
  }
  if (proxies.used.length === 0) {
    return proxies.hasEnabledProxy
      ? { ...active, state: 'active_proxy_unused', tone: 'warn' }
      : { ...active, state: 'active_no_proxy', tone: 'warn' };
  }
  if (proxies.down.length > 0) {
    return {
      ...active,
      state: 'active_proxy_unreachable',
      tone: 'bad',
      downProxyName: proxies.downProxyName
    };
  }
  const check = proxies.focus?.check ?? 'none';
  if (check === 'stale_ok') {
    return {
      ...active,
      state: 'active_proxy_stale',
      tone: active.killSwitchEnabled ? 'info' : 'warn'
    };
  }
  if (check === 'fresh_ok') {
    return { ...active, state: 'active_proxy_ok', tone: 'ok', ipHidden: true };
  }
  return { ...active, state: 'active_proxy_untested', tone: 'warn' };
}

/**
 * Reads the reachability of a proxy from the tests the UI recorded, falling back to the
 * latency the daemon stored after a successful test.
 */
export function resolveProxyReachability(
  proxy: ProxyNode | null,
  unreachableProxyIds: readonly string[],
  reachableProxyIds: readonly string[],
  outageDetected: boolean
): ProxyReachability {
  if (!proxy) {
    return 'unknown';
  }
  if (outageDetected || unreachableProxyIds.includes(proxy.id)) {
    return 'unreachable';
  }
  if (reachableProxyIds.includes(proxy.id) || proxy.lastLatencyMs !== null) {
    return 'reachable';
  }
  return 'unknown';
}

/** Formats the end of a pause as a local wall-clock time (for example 14:35). */
export function formatPauseEnd(epochMs: number, locale: string): string {
  return new Intl.DateTimeFormat(locale, {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false
  }).format(new Date(epochMs));
}

/**
 * Placeholders of a health text: `{{time}}` is the end of a pause, `{{age}}` how long ago the
 * proxy was last observed.
 */
export function protectionHealthParams(
  health: ProtectionHealth,
  locale: string,
  nowMs: number = Date.now()
): { time: string; age: string; name: string } {
  return {
    name: health.downProxyName ?? '',
    time:
      health.pausedUntilEpochMs !== null
        ? formatPauseEnd(health.pausedUntilEpochMs, locale)
        : '',
    age:
      health.proxyCheckedAtEpochMs !== null
        ? formatRelativeAge(health.proxyCheckedAtEpochMs, locale, nowMs)
        : ''
  };
}

const MS_PER_SECOND = 1000;

/** Whole seconds left until `epochMs`, never negative. */
export function secondsUntil(epochMs: number, nowMs: number): number {
  return Math.max(0, Math.ceil((epochMs - nowMs) / MS_PER_SECOND));
}
