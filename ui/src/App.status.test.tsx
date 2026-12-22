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
import { ProfileConfig, SystemDiagnostics, TrackedConnection } from './types/routeward';

const PROXY = {
  id: 'p1',
  name: 'Proxy',
  protocol: 'socks5' as const,
  host: 'proxy.example.com',
  port: 1080,
  auth: null,
  udpEnabled: true,
  tls: false,
  sni: null,
  enabled: true,
  lastLatencyMs: 12,
  exitIp: null
};

function diagnostics(overrides: Partial<SystemDiagnostics> = {}): SystemDiagnostics {
  return {
    daemonConnected: true,
    running: true,
    osName: 'WINDOWS',
    interceptionMode: 'hybrid',
    elevatedPrivileges: true,
    relayTcpEndpoint: '127.0.0.1:10808',
    relayHttpEndpoint: '127.0.0.1:10809',
    dnsEndpoint: '127.0.0.1:5353',
    fakeIpCidr: '198.18.0.0/15',
    activeLocale: 'en',
    pausedUntilEpochMs: null,
    autoStartErrorKey: null,
    ...overrides
  };
}

function connection(overrides: Partial<TrackedConnection> = {}): TrackedConnection {
  return {
    id: 'c1',
    pid: 4,
    processName: 'System',
    processPath: 'pid:4',
    targetHost: '192.168.1.20',
    resolvedDomain: null,
    targetPort: 445,
    protocol: 'tcp',
    matchedRule: 'SecurityPolicy:unknownProcessAction',
    routeLabel: 'BLOCK',
    latencyMs: 0,
    rxBytes: 0,
    txBytes: 0,
    status: 'blocked',
    startedAt: new Date().toISOString(),
    blockReason: 'unknownProcessPolicy',
    ...overrides
  };
}

const renderApp = () =>
  render(
    <ThemeForgeProvider>
      <App />
    </ThemeForgeProvider>
  );

const useDiagnostics = (overrides: Partial<SystemDiagnostics>) => {
  const value = diagnostics(overrides);
  vi.spyOn(routewardClient, 'getDiagnostics').mockReturnValue(value);
};

const status = (reachable: boolean, ageMs = 0) => [
  { proxyId: 'p1', reachable, checkedAtEpochMs: Date.now() - ageMs }
];

const bannerTitle = () => i18n.t('app.outage_banner.title');

/** Skips the grace delay of a stopped interception; call `vi.useFakeTimers` before rendering. */
const passGrace = () =>
  act(async () => {
    await vi.advanceTimersByTimeAsync(UI_CONFIG.INTERCEPTION_STOPPED_GRACE_MS + 1);
  });

const renderStopped = async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  renderApp();
  await passGrace();
};

const restartButton = () =>
  screen.getByRole('button', { name: i18n.t('dashboard.health.restart_button') });

describe('App: status that matches what the daemon knows', () => {
  let profile: ProfileConfig;

  beforeEach(async () => {
    window.localStorage.clear();
    window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.LOCALE, 'en');
    window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.EXPERIENCE_MODE, 'simple');
    window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.WIZARD_COMPLETED, 'true');
    await i18n.changeLanguage('en');
    vi.spyOn(routewardClient, 'startRealtimeStream').mockImplementation(() => {});
    for (const name of [
      'getPacStatus',
      'getAutostartStatus',
      'getSystemProxyStatus',
      'listNamedProfiles',
      'getCurrentNetworkInfo'
    ] as const) {
      vi.spyOn(routewardClient, name).mockImplementation(() => new Promise<never>(() => {}));
    }
    profile = {
      ...routewardClient.getProfile(),
      proxies: [PROXY],
      defaultAction: { type: 'proxy', targetId: 'p1' }
    };
    vi.spyOn(routewardClient, 'getProfile').mockReturnValue(profile);
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('shows the outage banner together with the unreachable hero only', () => {
    useDiagnostics({ proxyStatus: status(false) });
    renderApp();
    expect(screen.getByText(bannerTitle())).toBeInTheDocument();
    expect(
      screen.getByText(i18n.t('dashboard.health.active_proxy_unreachable.title'))
    ).toBeInTheDocument();
  });

  it('keeps the status when the banner is dismissed', () => {
    useDiagnostics({ proxyStatus: status(false) });
    renderApp();
    fireEvent.click(screen.getByRole('button', { name: i18n.t('app.outage_banner.dismiss') }));
    expect(screen.queryByText(bannerTitle())).not.toBeInTheDocument();
    expect(
      screen.getByText(i18n.t('dashboard.health.active_proxy_unreachable.title'))
    ).toBeInTheDocument();
  });

  it('shows no banner next to a proxy that answers, whatever older errors say', () => {
    useDiagnostics({ proxyStatus: status(true) });
    vi.spyOn(routewardClient, 'listConnections').mockReturnValue([
      connection({ blockReason: 'killSwitchProxyTimeout', proxyId: 'p1' })
    ]);
    renderApp();
    expect(screen.queryByText(bannerTitle())).not.toBeInTheDocument();
    expect(
      screen.getByText(i18n.t('dashboard.health.active_proxy_ok.title'))
    ).toBeInTheDocument();
  });

  it('forgets an old failure reported by an older daemon', () => {
    useDiagnostics({});
    const old = new Date(Date.now() - UI_CONFIG.PROXY_EVIDENCE_FRESH_MS - 1000).toISOString();
    vi.spyOn(routewardClient, 'listConnections').mockReturnValue([
      connection({ blockReason: 'killSwitchProxyTimeout', proxyId: 'p1', startedAt: old })
    ]);
    renderApp();
    expect(screen.queryByText(bannerTitle())).not.toBeInTheDocument();
  });

  it('offers a test on a dead proxy, and no pause when apps already connect directly', async () => {
    useDiagnostics({ proxyStatus: status(false) });
    profile.securityPolicy = {
      killSwitchEnabled: false,
      blockUdpOnTcpOnlyProxy: true,
      strictDnsNoLocalFallback: true
    };
    const test = vi.spyOn(routewardClient, 'testProxy').mockResolvedValue(null);
    renderApp();
    expect(
      screen.queryByRole('button', {
        name: i18n.t('app.outage_banner.pause_15m', { minutes: UI_CONFIG.OUTAGE_PAUSE_MINUTES })
      })
    ).not.toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: i18n.t('app.outage_banner.check_proxy') })
    ).toHaveClass('tf-btn-accent');
    fireEvent.click(screen.getByRole('button', { name: i18n.t('dashboard.health.test_button') }));
    await waitFor(() => expect(test).toHaveBeenCalledWith('p1'));
  });

  it('restarts an engine that no longer filters by stopping then starting it', async () => {
    useDiagnostics({ interceptionActive: false });
    const toggle = vi.spyOn(routewardClient, 'toggleEngine').mockResolvedValue(diagnostics());
    await renderStopped();
    fireEvent.click(restartButton());
    await waitFor(() => expect(toggle.mock.calls).toEqual([[false], [true]]));
  });

  it('does not report a loss of interception that has not lasted', async () => {
    useDiagnostics({ interceptionActive: false });
    vi.useFakeTimers({ shouldAdvanceTime: true });
    renderApp();
    const title = i18n.t('dashboard.health.active_interception_stopped.title');
    expect(screen.queryByText(title)).not.toBeInTheDocument();
    await passGrace();
    expect(screen.getByText(title)).toBeInTheDocument();
  });

  it('shows nothing green nor "protected" until the loss is confirmed, then red', async () => {
    useDiagnostics({ interceptionActive: false, proxyStatus: status(true) });
    vi.useFakeTimers({ shouldAdvanceTime: true });
    renderApp();
    const checking = i18n.t('dashboard.health.active_checking.title');
    const title = screen.getByText(checking);
    const pill = screen.getByText(i18n.t('dashboard.health.active_checking.pill'), {
      selector: 'header span'
    });
    expect(pill.className).toContain('text-tf-cyan');
    expect(pill.innerHTML).not.toContain('tf-green');
    for (const key of ['pill', 'title', 'badge']) {
      expect(
        screen.queryByText(i18n.t(`dashboard.health.active_proxy_ok.${key}`))
      ).not.toBeInTheDocument();
    }
    expect(title.closest('.tf-card')).toHaveClass('border-l-tf-cyan');
    const stopped = i18n.t('dashboard.health.active_interception_stopped.title');
    await passGrace();
    expect(screen.getByText(stopped)).toBeInTheDocument();
    expect(screen.queryByText(checking)).not.toBeInTheDocument();
  });

  it('clears the checking state once traffic is filtered again', () => {
    useDiagnostics({ interceptionActive: false, proxyStatus: status(true) });
    const view = renderApp();
    const checking = i18n.t('dashboard.health.active_checking.title');
    expect(screen.getByText(checking)).toBeInTheDocument();
    useDiagnostics({ interceptionActive: true, proxyStatus: status(true) });
    view.rerender(
      <ThemeForgeProvider>
        <App />
      </ThemeForgeProvider>
    );
    expect(screen.queryByText(checking)).not.toBeInTheDocument();
    expect(
      screen.getByText(i18n.t('dashboard.health.active_proxy_ok.title'))
    ).toBeInTheDocument();
  });

  it('says protection stays off when the start fails after the stop, and offers it', async () => {
    useDiagnostics({ interceptionActive: false });
    const toggle = vi
      .spyOn(routewardClient, 'toggleEngine')
      .mockImplementation(async (on) => {
        if (!on) return diagnostics();
        throw new Error('start');
      });
    await renderStopped();
    fireEvent.click(restartButton());
    expect(
      await screen.findByText(i18n.t('app.toast.engine.restart_left_off'))
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: i18n.t('app.toast.engine.turn_on') }));
    await waitFor(() => expect(toggle).toHaveBeenCalledTimes(3));
  });

  it('starts again even when the stop failed', async () => {
    useDiagnostics({ interceptionActive: false });
    const toggle = vi
      .spyOn(routewardClient, 'toggleEngine')
      .mockRejectedValueOnce(new Error('stop'))
      .mockResolvedValue(diagnostics());
    await renderStopped();
    fireEvent.click(restartButton());
    await waitFor(() => expect(toggle.mock.calls).toEqual([[false], [true]]));
  });

  it('says no app uses the proxy and leads to the apps tab', async () => {
    profile.defaultAction = { type: 'direct' };
    useDiagnostics({ proxyStatus: status(true) });
    renderApp();
    const title = i18n.t('dashboard.health.active_proxy_unused.title');
    expect(screen.getByText(title)).toHaveAttribute('role', 'status');
    expect(
      screen.getByText(i18n.t('dashboard.health.active_proxy_unused.pill'))
    ).toBeInTheDocument();
    const choose = screen.getByRole('button', {
      name: i18n.t('dashboard.health_banner.choose_apps_cta')
    });
    fireEvent.click(choose);
    await waitFor(() => expect(screen.queryByText(title)).not.toBeInTheDocument());
    expect(screen.getByRole('tabpanel')).toHaveAttribute(
      'aria-labelledby',
      `${UI_CONFIG.NAV_TAB_ID_PREFIX}apps`
    );
  });

  it('does not claim a masked address from its own test when the daemon has no evidence', async () => {
    useDiagnostics({ proxyStatus: [] });
    const test = vi
      .spyOn(routewardClient, 'testProxy')
      .mockResolvedValue({ proxyId: 'p1', reachable: true } as never);
    vi.spyOn(routewardClient, 'getDirectIp').mockResolvedValue(null as never);
    renderApp();
    fireEvent.click(
      screen.getByRole('button', { name: i18n.t('dashboard.simple.verify_protection_cta') })
    );
    await waitFor(() => expect(test).toHaveBeenCalled());
    expect(
      await screen.findByText(i18n.t('dashboard.simple.verify_ip_unverified'))
    ).toBeInTheDocument();
  });

  it('forgets a test of an older daemon when the proxy settings change', async () => {
    useDiagnostics({});
    profile.proxies = [{ ...PROXY, lastLatencyMs: null }];
    vi.spyOn(routewardClient, 'testProxy').mockResolvedValue({
      proxyId: 'p1',
      reachable: false
    } as never);
    const view = renderApp();
    fireEvent.click(screen.getByRole('button', { name: i18n.t('dashboard.simple.verify_protection_cta') }));
    const down = i18n.t('dashboard.health.active_proxy_unreachable.title');
    expect(await screen.findByText(down)).toBeInTheDocument();
    profile = { ...profile, proxies: [{ ...profile.proxies[0], port: 1081 }] };
    vi.mocked(routewardClient.getProfile).mockReturnValue(profile);
    view.rerender(
      <ThemeForgeProvider>
        <App key="same" />
      </ThemeForgeProvider>
    );
    await waitFor(() => expect(screen.queryByText(down)).not.toBeInTheDocument());
  });

  it('keeps the green badge of the proxy screen for a fresh success', async () => {
    useDiagnostics({ proxyStatus: status(true, UI_CONFIG.PROXY_EVIDENCE_FRESH_MS * 3) });
    renderApp();
    fireEvent.keyDown(window, { key: '3', altKey: true });
    expect(
      await screen.findByText(/^Last answered /)
    ).toBeInTheDocument();
    expect(screen.queryByText(i18n.t('proxies.simple.status_ok'))).not.toBeInTheDocument();
  });

  it('confirms before opening a public address to every program', async () => {
    useDiagnostics({});
    vi.spyOn(routewardClient, 'listConnections').mockReturnValue([
      connection({ targetHost: '203.0.113.9', resolvedDomain: 'files.example.com' })
    ]);
    const upsert = vi.spyOn(routewardClient, 'upsertRule').mockResolvedValue(profile);
    renderApp();
    fireEvent.keyDown(window, { key: '4', altKey: true });
    fireEvent.click(
      await screen.findByRole('button', { name: i18n.t('programs.unidentified.allow_address') })
    );
    expect(screen.getByText(i18n.t('programs.unidentified.confirm_title'))).toBeInTheDocument();
    expect(upsert).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: i18n.t('dashboard.confirm.apply') }));
    await waitFor(() => expect(upsert).toHaveBeenCalledTimes(1));
    // The real address is allowed, not the name it was reached by.
    expect(upsert.mock.calls[0][0]).toMatchObject({
      domainPatterns: [],
      ipCidrs: ['203.0.113.9/32']
    });
    expect(
      await screen.findByText(
        i18n.t('programs.unidentified.toast_saved', { name: '203.0.113.9' })
      )
    ).toBeInTheDocument();
  });

  it('disables the Expert test button while the test runs', async () => {
    window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.EXPERIENCE_MODE, 'expert');
    useDiagnostics({ proxyStatus: status(false) });
    vi.spyOn(routewardClient, 'testProxy').mockImplementation(() => new Promise<never>(() => {}));
    renderApp();
    const button = screen.getByRole('button', { name: i18n.t('dashboard.health.test_button') });
    fireEvent.click(button);
    expect(button).toBeDisabled();
  });

  it('announces a mode that waits for a restart', () => {
    useDiagnostics({ interceptionMode: 'relay', interceptionActive: true });
    renderApp();
    expect(screen.getByText(i18n.t('app.mode_restart.desc'))).toBeInTheDocument();
  });

  it('sends a destination-only rule for "Allow this address" of the troubleshooter', async () => {
    // Warm the lazy chunk so findByRole waits on React, not on a cold module transform.
    await import('./components/TroubleshootModal');
    useDiagnostics({});
    vi.spyOn(routewardClient, 'listConnections').mockReturnValue([connection()]);
    const upsert = vi.spyOn(routewardClient, 'upsertRule').mockResolvedValue(profile);
    renderApp();
    fireEvent.click(
      screen.getByRole('button', { name: i18n.t('dashboard.simple.troubleshoot_cta') })
    );
    expect(
      await screen.findByRole('button', { name: i18n.t('programs.unidentified.allow_address') })
    ).toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: i18n.t('troubleshoot.modal.allow_app_direct') })
    ).not.toBeInTheDocument();
    expect(
      screen.getByText(i18n.t('blocked.reasons.unknownProcessPolicy.title'))
    ).toBeInTheDocument();
    fireEvent.click(
      screen.getByRole('button', { name: i18n.t('programs.unidentified.allow_address') })
    );
    await waitFor(() => expect(upsert).toHaveBeenCalledTimes(1));
    expect(upsert.mock.calls[0][0]).toMatchObject({
      processPatterns: [],
      domainPatterns: [],
      ipCidrs: ['192.168.1.20/32'],
      action: { type: 'direct' }
    });
    expect(
      await screen.findByRole('button', { name: i18n.t('app.toast.undo') })
    ).toBeInTheDocument();
  });

  it('offers no program choice in the activity list nor in its detail panel', async () => {
    useDiagnostics({});
    vi.spyOn(routewardClient, 'listConnections').mockReturnValue([connection()]);
    const upsert = vi.spyOn(routewardClient, 'upsertRule').mockResolvedValue(profile);
    renderApp();
    fireEvent.keyDown(window, { key: '4', altKey: true });
    fireEvent.click(
      await screen.findByRole('button', { name: i18n.t('programs.unidentified.allow_address') })
    );
    await waitFor(() => expect(upsert).toHaveBeenCalledTimes(1));
    expect(upsert.mock.calls[0][0]).toMatchObject({
      processPatterns: [],
      domainPatterns: [],
      ipCidrs: ['192.168.1.20/32']
    });
    expect(screen.getByText(i18n.t('programs.unidentified.system_name'))).toBeInTheDocument();
    for (const key of ['route_proxy', 'route_direct', 'route_blocked']) {
      expect(
        screen.queryByRole('button', { name: i18n.t(`connections.simple.${key}`) })
      ).not.toBeInTheDocument();
    }
  });

  it('offers no program choice in the Expert detail panel', async () => {
    window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.EXPERIENCE_MODE, 'expert');
    useDiagnostics({});
    vi.spyOn(routewardClient, 'listConnections').mockReturnValue([connection()]);
    renderApp();
    fireEvent.keyDown(window, { key: '4', altKey: true });
    fireEvent.click(await screen.findByText(i18n.t('programs.unidentified.system_name')));
    expect(
      screen.getByRole('button', { name: i18n.t('programs.unidentified.allow_address') })
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', { name: i18n.t('connections.inspector.drawer.block_address') })
    ).toBeInTheDocument();
    for (const key of ['route_process_proxy', 'route_process_direct', 'block_process']) {
      expect(
        screen.queryByRole('button', { name: i18n.t(`connections.inspector.drawer.${key}`) })
      ).not.toBeInTheDocument();
    }
  });

  it('shows the daemon identity in the settings and in a dismissible notice', async () => {
    window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.EXPERIENCE_MODE, 'expert');
    useDiagnostics({
      daemonHost: 'process',
      daemonPid: 4321,
      daemonStartedAtEpochMs: Date.now(),
      daemonVersion: '9.8.7'
    });
    renderApp();
    expect(screen.getByText(i18n.t('app.process_notice.title'))).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: i18n.t('app.process_notice.dismiss') }));
    expect(screen.queryByText(i18n.t('app.process_notice.title'))).not.toBeInTheDocument();
    fireEvent.keyDown(window, { key: '5', altKey: true });
    expect(
      await screen.findByText(i18n.t('settings.diagnostics.daemon_host_process'))
    ).toBeInTheDocument();
    expect(screen.getByText('4321')).toBeInTheDocument();
    expect(screen.getByText('9.8.7')).toBeInTheDocument();
  });
});
