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

import { useCallback, useSyncExternalStore } from 'react';
import {
  FakeIpEntry,
  LogEntry,
  ProfileConfig,
  SystemDiagnostics,
  TelemetrySnapshot,
  TrackedConnection
} from '../types/routeward';
import { isProxyOutageReason } from './blockReason';
import { routewardClient } from './ipc';

const subscribeRouteWardClient = (listener: () => void): (() => void) =>
  routewardClient.subscribe(listener);

const getProfileSnapshot = (): ProfileConfig => routewardClient.getProfile();
const getDiagnosticsSnapshot = (): SystemDiagnostics =>
  routewardClient.getDiagnostics();
const getTelemetrySnapshot = (): TelemetrySnapshot =>
  routewardClient.getTelemetry();
const getConnectionsSnapshot = (): TrackedConnection[] =>
  routewardClient.listConnections();
const getFakeIpsSnapshot = (): FakeIpEntry[] => routewardClient.listFakeIps();
const getLogsSnapshot = (): LogEntry[] => routewardClient.listLogs();

export function useRouteWardProfile(): ProfileConfig {
  return useSyncExternalStore(subscribeRouteWardClient, getProfileSnapshot);
}

export function useRouteWardDiagnostics(): SystemDiagnostics {
  return useSyncExternalStore(subscribeRouteWardClient, getDiagnosticsSnapshot);
}

export function useRouteWardTelemetry(): TelemetrySnapshot {
  return useSyncExternalStore(subscribeRouteWardClient, getTelemetrySnapshot);
}

export function useRouteWardConnections(): TrackedConnection[] {
  return useSyncExternalStore(subscribeRouteWardClient, getConnectionsSnapshot);
}

export function useRouteWardFakeIps(): FakeIpEntry[] {
  return useSyncExternalStore(subscribeRouteWardClient, getFakeIpsSnapshot);
}

export function useRouteWardLogs(): LogEntry[] {
  return useSyncExternalStore(subscribeRouteWardClient, getLogsSnapshot);
}

const getFakeIpCountSnapshot = (): number => routewardClient.listFakeIps().length;
const getBlockedCountSnapshot = (): number =>
  routewardClient.getTelemetry().blockedCount;

/** Error details that mark a blocked connection as a proxy or kill-switch failure. */
const PROXY_FAILURE_DETAIL = /kill-?switch|upstream|proxy|timeout|unreachable/i;

/** A known reason decides; the error text is only read for daemons that send none. */
function isProxyFailure(c: TrackedConnection): boolean {
  if (c.status !== 'blocked') {
    return false;
  }
  if (c.blockReason && c.blockReason !== 'unknown') {
    return isProxyOutageReason(c.blockReason);
  }
  return Boolean(c.errorDetail) && PROXY_FAILURE_DETAIL.test(c.errorDetail || '');
}

/** Count only: the caller re-renders when the number changes, not on every tick. */
export function useRouteWardFakeIpCount(): number {
  return useSyncExternalStore(subscribeRouteWardClient, getFakeIpCountSnapshot);
}

/** Count only: the caller re-renders when the number changes, not on every tick. */
export function useRouteWardBlockedCount(): number {
  return useSyncExternalStore(subscribeRouteWardClient, getBlockedCountSnapshot);
}

/** The newest connection that failed on the path of this proxy (or of an unnamed one). */
export function useRouteWardRecentKillSwitchFailure(
  proxyId: string | null
): TrackedConnection | undefined {
  const getSnapshot = useCallback((): TrackedConnection | undefined => {
    let newest: TrackedConnection | undefined;
    for (const c of routewardClient.listConnections()) {
      if (
        isProxyFailure(c) &&
        (c.proxyId === undefined || c.proxyId === proxyId) &&
        (!newest || Date.parse(c.startedAt) > Date.parse(newest.startedAt))
      ) {
        newest = c;
      }
    }
    return newest;
  }, [proxyId]);
  return useSyncExternalStore(subscribeRouteWardClient, getSnapshot);
}
