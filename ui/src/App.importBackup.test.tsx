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
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from './i18n';
import { App } from './App';
import { UI_CONFIG } from './config/constants';
import { ThemeForgeProvider } from './theme/ThemeForgeContext';
import { routewardClient } from './services/ipc';
import { ProfileSummary, SystemDiagnostics } from './types/routeward';

const diagnostics: SystemDiagnostics = {
  daemonConnected: true,
  running: false,
  osName: 'WINDOWS',
  interceptionMode: 'hybrid',
  elevatedPrivileges: true,
  relayTcpEndpoint: '127.0.0.1:10808',
  relayHttpEndpoint: '127.0.0.1:10809',
  dnsEndpoint: '127.0.0.1:5353',
  fakeIpCidr: '198.18.0.0/15',
  activeLocale: 'fr',
  pausedUntilEpochMs: null,
  autoStartErrorKey: null
};

const summary = (profileId: string, name: string): ProfileSummary => ({
  profileId,
  name,
  proxyCount: 0,
  ruleCount: 0,
  active: false
});

function setupMocks() {
  window.localStorage.clear();
  window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.EXPERIENCE_MODE, 'simple');
  window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.WIZARD_COMPLETED, 'true');
  vi.spyOn(routewardClient, 'startRealtimeStream').mockImplementation(() => {});
  vi.spyOn(routewardClient, 'getDiagnostics').mockReturnValue(diagnostics);
  vi.spyOn(routewardClient, 'getPacStatus').mockImplementation(
    () => new Promise(() => {})
  );
  vi.spyOn(routewardClient, 'getAutostartStatus').mockImplementation(
    () => new Promise(() => {})
  );
  vi.spyOn(routewardClient, 'getSystemProxyStatus').mockImplementation(
    () => new Promise(() => {})
  );
}

describe('Profile import safety backup', () => {
  beforeEach(() => {
    setupMocks();
    vi.spyOn(routewardClient, 'getCurrentNetworkInfo').mockImplementation(
      () => new Promise(() => {})
    );
    vi.spyOn(routewardClient, 'listNamedProfiles').mockResolvedValue([]);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  function dropProfileFile(container: HTMLElement) {
    const file = new File(['{"profileId":"incoming","name":"Incoming"}'], 'p.json', {
      type: 'application/json'
    });
    fireEvent.drop(container.firstElementChild as HTMLElement, {
      dataTransfer: { files: [file] }
    });
  }

  it('saves a backup first, imports, and offers a persistent Undo that restores it', async () => {
    const save = vi
      .spyOn(routewardClient, 'saveNamedProfile')
      .mockImplementation(async (_id, name) => [summary('backup-1', name as string)]);
    const importProfile = vi
      .spyOn(routewardClient, 'importProfileJson')
      .mockResolvedValue(undefined as never);
    const switchProfile = vi
      .spyOn(routewardClient, 'switchNamedProfile')
      .mockResolvedValue({ profileId: 'backup-1', name: 'x' } as never);
    const { container } = render(
      <ThemeForgeProvider>
        <App />
      </ThemeForgeProvider>
    );
    dropProfileFile(container);

    await waitFor(() => expect(importProfile).toHaveBeenCalledTimes(1));
    expect(save.mock.invocationCallOrder[0]).toBeLessThan(
      importProfile.mock.invocationCallOrder[0]
    );
    const backupName = save.mock.calls[0][1] as string;
    expect(backupName.startsWith(i18n.t('app.toast.profile.import_backup_name', { stamp: '' }).trim())).toBe(true);
    expect(
      await screen.findByText(
        i18n.t('app.toast.profile.imported_with_backup', { name: backupName })
      )
    ).toBeInTheDocument();

    // The toast stays beyond the normal duration because it carries an action.
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(UI_CONFIG.TOAST_DURATION_MS * 3);
      });
    } finally {
      vi.useRealTimers();
    }
    fireEvent.click(screen.getByRole('button', { name: i18n.t('app.toast.undo') }));
    await waitFor(() => expect(switchProfile).toHaveBeenCalledWith('backup-1'));
  });

  it('does not import when the backup fails', async () => {
    vi.spyOn(routewardClient, 'saveNamedProfile').mockRejectedValue(new Error('disk full'));
    const importProfile = vi
      .spyOn(routewardClient, 'importProfileJson')
      .mockResolvedValue(undefined as never);
    const { container } = render(
      <ThemeForgeProvider>
        <App />
      </ThemeForgeProvider>
    );
    dropProfileFile(container);

    expect(
      await screen.findByText(i18n.t('app.toast.profile.import_backup_failed'))
    ).toBeInTheDocument();
    expect(importProfile).not.toHaveBeenCalled();
  });
});

describe('Automatic network profile switch', () => {
  beforeEach(() => {
    setupMocks();
    window.localStorage.setItem(
      UI_CONFIG.STORAGE_KEYS.NETWORK_PROFILE_RULES,
      JSON.stringify({ HomeWifi: 'other-profile' })
    );
    vi.spyOn(routewardClient, 'listNamedProfiles').mockResolvedValue([]);
    vi.spyOn(routewardClient, 'getCurrentNetworkInfo').mockResolvedValue({
      networkName: 'HomeWifi'
    } as never);
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('reports a failed switch once per network and retries on the next poll', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const switchProfile = vi
      .spyOn(routewardClient, 'switchNamedProfile')
      .mockRejectedValue(new Error('daemon busy'));
    render(
      <ThemeForgeProvider>
        <App />
      </ThemeForgeProvider>
    );

    expect(
      await screen.findByText(i18n.t('app.toast.profile.auto_switch_failed'))
    ).toBeInTheDocument();
    expect(switchProfile).toHaveBeenCalledTimes(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(UI_CONFIG.NETWORK_POLL_INTERVAL_MS + 1);
    });
    await waitFor(() => expect(switchProfile.mock.calls.length).toBeGreaterThanOrEqual(2));
    expect(screen.getAllByText(i18n.t('app.toast.profile.auto_switch_failed'))).toHaveLength(1);
  });

  it('does not retry after a successful switch', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const switchProfile = vi
      .spyOn(routewardClient, 'switchNamedProfile')
      .mockResolvedValue({ profileId: 'other-profile', name: 'Work' } as never);
    render(
      <ThemeForgeProvider>
        <App />
      </ThemeForgeProvider>
    );
    expect(
      await screen.findByText(i18n.t('app.toast.profile.auto_switched', { name: 'Work' }))
    ).toBeInTheDocument();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(UI_CONFIG.NETWORK_POLL_INTERVAL_MS * 2 + 1);
    });
    expect(switchProfile).toHaveBeenCalledTimes(1);
  });
});
