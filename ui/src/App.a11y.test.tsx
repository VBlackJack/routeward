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
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from './i18n';
import { App } from './App';
import { ModalContainer } from './components/ModalContainer';
import { UI_CONFIG } from './config/constants';
import { ThemeForgeProvider } from './theme/ThemeForgeContext';
import { routewardClient } from './services/ipc';

describe('App keyboard shortcuts and tab semantics', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en');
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

  function renderApp() {
    return render(
      <ThemeForgeProvider>
        <App />
      </ThemeForgeProvider>
    );
  }

  it('toggles the command palette with Ctrl+K', () => {
    renderApp();
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(screen.getAllByRole('dialog')).toHaveLength(1);

    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(screen.getAllByRole('dialog')).toHaveLength(1);
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('ignores Ctrl+K while another modal is open', () => {
    renderApp();
    render(
      <ModalContainer onClose={() => {}} labelledBy="other-modal-title">
        <h2 id="other-modal-title">Other modal</h2>
      </ModalContainer>
    );
    fireEvent.keyDown(window, { key: 'k', ctrlKey: true });
    expect(screen.getAllByRole('dialog')).toHaveLength(1);
    expect(screen.getByRole('dialog')).toHaveAccessibleName('Other modal');
  });

  it('links each main tab to the tab panel and labels the panel by the active tab', () => {
    renderApp();
    const panel = screen.getByRole('tabpanel');
    const tabs = screen.getAllByRole('tab');
    expect(tabs.length).toBeGreaterThan(1);
    for (const tab of tabs) {
      expect(tab.id).not.toBe('');
      expect(tab).toHaveAttribute('aria-controls', panel.id);
    }
    const active = tabs.find((tab) => tab.getAttribute('aria-selected') === 'true');
    expect(active).toBeDefined();
    expect(panel).toHaveAttribute('aria-labelledby', active!.id);

    fireEvent.keyDown(window, { key: '5', altKey: true });
    const settingsTab = screen
      .getAllByRole('tab')
      .find((tab) => tab.getAttribute('aria-selected') === 'true');
    expect(settingsTab).not.toBe(active);
    expect(screen.getByRole('tabpanel')).toHaveAttribute(
      'aria-labelledby',
      settingsTab!.id
    );
  });
});
