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

import '@testing-library/jest-dom/vitest';
import { act, cleanup, fireEvent, render } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { UI_CONFIG } from './config/constants';
import { ThemeForgeProvider } from './theme/ThemeForgeContext';
import { routewardClient } from './services/ipc';

const proxiesViewRenders = vi.hoisted(() => ({ count: 0 }));

vi.mock('./components/ProxiesView', () => ({
  ProxiesView: () => {
    proxiesViewRenders.count += 1;
    return <div data-testid="proxies-view-stub" />;
  }
}));

/** Reaches the store internals to simulate what the realtime stream does. */
interface ClientInternals {
  telemetry: unknown;
  connections: unknown[];
  fakeIps: unknown[];
  logs: unknown[];
  notifyListeners: () => void;
}

describe('live data slices stay out of the root App', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.EXPERIENCE_MODE, 'expert');
    window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.WIZARD_COMPLETED, 'true');
    vi.spyOn(routewardClient, 'startRealtimeStream').mockImplementation(() => {});
    vi.spyOn(routewardClient, 'getPacStatus').mockImplementation(
      () => new Promise(() => {})
    );
    vi.spyOn(routewardClient, 'getAutostartStatus').mockImplementation(
      () => new Promise(() => {})
    );
    vi.spyOn(routewardClient, 'getSystemProxyStatus').mockImplementation(
      () => new Promise(() => {})
    );
    vi.spyOn(routewardClient, 'listNamedProfiles').mockImplementation(
      () => new Promise(() => {})
    );
    vi.spyOn(routewardClient, 'getCurrentNetworkInfo').mockImplementation(
      () => new Promise(() => {})
    );
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('does not re-render a non-live view when telemetry, connections, fake IPs or logs change', async () => {
    render(
      <ThemeForgeProvider>
        <App />
      </ThemeForgeProvider>
    );
    fireEvent.keyDown(window, { key: '3', altKey: true });
    await act(async () => {});
    const baseline = proxiesViewRenders.count;
    expect(baseline).toBeGreaterThan(0);

    const internals = routewardClient as unknown as ClientInternals;
    act(() => {
      internals.telemetry = {
        ...(internals.telemetry as object),
        downloadBytesPerSec: 12345,
        totalRxBytes: 999
      };
      internals.connections = [...internals.connections];
      internals.fakeIps = [...internals.fakeIps];
      internals.logs = [...internals.logs];
      internals.notifyListeners();
    });

    expect(proxiesViewRenders.count).toBe(baseline);
  });
});
