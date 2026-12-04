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
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from './i18n';
import { App } from './App';
import { UI_CONFIG } from './config/constants';
import { ThemeForgeProvider } from './theme/ThemeForgeContext';
import { routewardClient } from './services/ipc';
import { SystemDiagnostics } from './types/routeward';

const diagnostics = (connected: boolean): SystemDiagnostics => ({
  daemonConnected: connected,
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
});

function renderSettings() {
  render(
    <ThemeForgeProvider>
      <App />
    </ThemeForgeProvider>
  );
  fireEvent.keyDown(window, { key: '5', altKey: true });
}

describe('Reset to defaults safety backup', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.EXPERIENCE_MODE, 'simple');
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
    vi.spyOn(routewardClient, 'getCurrentNetworkInfo').mockImplementation(
      () => new Promise(() => {})
    );
    vi.spyOn(routewardClient, 'listNamedProfiles').mockResolvedValue([]);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  async function armAndConfirm() {
    fireEvent.click(
      await screen.findByRole('button', { name: i18n.t('settings.system.reset_button') })
    );
    fireEvent.click(
      screen.getByRole('button', { name: i18n.t('settings.system.reset_confirm') })
    );
  }

  it('does not overwrite the profile when the backup fails', async () => {
    vi.spyOn(routewardClient, 'getDiagnostics').mockReturnValue(diagnostics(true));
    const save = vi
      .spyOn(routewardClient, 'saveNamedProfile')
      .mockRejectedValue(new Error('disk full'));
    const importProfile = vi
      .spyOn(routewardClient, 'importProfileJson')
      .mockResolvedValue(undefined as never);
    renderSettings();
    await armAndConfirm();

    await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
    expect(
      await screen.findByText(i18n.t('app.toast.profile.reset_backup_failed'))
    ).toBeInTheDocument();
    expect(importProfile).not.toHaveBeenCalled();
    expect(
      screen.queryByText(/Default settings restored|Réglages par défaut rétablis/)
    ).not.toBeInTheDocument();
  });

  it('resets and names the backup only after the backup succeeded', async () => {
    vi.spyOn(routewardClient, 'getDiagnostics').mockReturnValue(diagnostics(true));
    const save = vi
      .spyOn(routewardClient, 'saveNamedProfile')
      .mockResolvedValue([] as never);
    const importProfile = vi
      .spyOn(routewardClient, 'importProfileJson')
      .mockResolvedValue(undefined as never);
    renderSettings();
    await armAndConfirm();

    await waitFor(() => expect(importProfile).toHaveBeenCalledTimes(1));
    expect(save.mock.invocationCallOrder[0]).toBeLessThan(
      importProfile.mock.invocationCallOrder[0]
    );
    const backupName = save.mock.calls[0][1] as string;
    expect(
      await screen.findByText(i18n.t('app.toast.profile.reset_done', { name: backupName }))
    ).toBeInTheDocument();
  });

  it('gives the backup a unique name when the stamped name already exists', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(new Date(2026, 11, 4, 9, 5, 7));
    try {
      vi.spyOn(routewardClient, 'getDiagnostics').mockReturnValue(diagnostics(true));
      const stampedName = i18n.t('app.toast.profile.reset_backup_name', {
        stamp: '2026-12-04 09:05:07'
      });
      vi.spyOn(routewardClient, 'listNamedProfiles').mockResolvedValue([
        { profileId: 'b1', name: stampedName, proxyCount: 0, ruleCount: 0, active: false },
        { profileId: 'b2', name: `${stampedName} 2`, proxyCount: 0, ruleCount: 0, active: false }
      ]);
      const save = vi
        .spyOn(routewardClient, 'saveNamedProfile')
        .mockResolvedValue([] as never);
      vi.spyOn(routewardClient, 'importProfileJson').mockResolvedValue(undefined as never);
      renderSettings();
      await armAndConfirm();

      await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
      expect(save.mock.calls[0][1]).toBe(`${stampedName} 3`);
    } finally {
      vi.useRealTimers();
    }
  });

  it('disables the reset button with a visible reason while the daemon is disconnected', async () => {
    vi.spyOn(routewardClient, 'getDiagnostics').mockReturnValue(diagnostics(false));
    const importProfile = vi.spyOn(routewardClient, 'importProfileJson');
    renderSettings();

    const button = await screen.findByRole('button', {
      name: i18n.t('settings.system.reset_button')
    });
    expect(button).toBeDisabled();
    expect(button).toHaveAccessibleDescription(
      i18n.t('settings.system.reset_offline_hint')
    );
    expect(importProfile).not.toHaveBeenCalled();
  });
});
