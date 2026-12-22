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
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_PROFILE_DATA, UI_CONFIG } from '../config/constants';
import i18n from '../i18n';
import type {
  ProxyNode,
  RoutingRule,
  SystemDiagnostics,
  TelemetrySnapshot,
  TrackedConnection
} from '../types/routeward';
import { ConnectionsView } from './ConnectionsView';
import { RouteChoice } from './RouteChoice';
import { RulesView } from './RulesView';
import { SimpleDashboardView } from './SimpleDashboardView';
import { resolveRouteChoice } from '../services/routeChoice';

const builtins = DEFAULT_PROFILE_DATA.rules as unknown as RoutingRule[];

const userRule: RoutingRule = {
  id: 'rule-app-firefox-exe',
  name: 'My Firefox rule',
  enabled: true,
  priority: 5,
  processPatterns: ['firefox.exe'],
  domainPatterns: [],
  ipCidrs: [],
  portRanges: [],
  protocol: 'any',
  action: { type: 'block' }
};

const proxy: ProxyNode = {
  id: 'p1',
  name: 'Proxy one',
  protocol: 'socks5',
  host: 'one.example.com',
  port: 1080,
  auth: null,
  udpEnabled: true,
  tls: false,
  sni: null,
  enabled: true,
  lastLatencyMs: null,
  exitIp: null
};

const telemetry = (blockedCount: number): TelemetrySnapshot => ({
  activeConnections: 0,
  downloadBytesPerSec: 0,
  uploadBytesPerSec: 0,
  totalRxBytes: 0,
  totalTxBytes: 0,
  proxiedCount: 0,
  directCount: 0,
  blockedCount,
  bandwidthHistory: [],
  topTalkers: []
});

const diagnostics: SystemDiagnostics = {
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
  autoStartErrorKey: null
};

const renderHome = (
  overrides: Partial<React.ComponentProps<typeof SimpleDashboardView>> = {}
) => {
  const props = {
    telemetry: telemetry(0),
    diagnostics: { ...diagnostics, running: false },
    securityPolicy: {
      killSwitchEnabled: true,
      blockUdpOnTcpOnlyProxy: true,
      strictDnsNoLocalFallback: true
    },
    proxies: [] as ProxyNode[],
    rules: builtins,
    startingProtection: false,
    onUpdateSecurityPolicy: vi.fn(),
    onOpenBlocked: vi.fn(),
    onNavigateRules: vi.fn(),
    ...overrides
  };
  render(<SimpleDashboardView {...props} />);
  return props;
};

const protectedFigure = () =>
  screen.getByText(i18n.t('dashboard.simple.metric_protected_apps')).parentElement!
    .nextElementSibling!.textContent;

const step3 = () =>
  screen.getByRole('button', {
    name: `3. ${i18n.t('dashboard.simple.checklist_step_rules')}`
  });

const renderRules = (rules: RoutingRule[]) =>
  render(
    <RulesView
      rules={rules}
      proxies={[]}
      chains={[]}
      experienceMode="simple"
      onEvaluateRule={vi.fn()}
      onAddRule={vi.fn()}
      onToggleRule={vi.fn()}
      onReorderRule={vi.fn()}
      onRemoveRule={vi.fn()}
    />
  );

const headings = () =>
  screen.getAllByRole('heading', { level: 3 }).map((h) => h.textContent);

describe('Simple home and rules page', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en');
  });
  afterEach(() => cleanup());

  it('counts no rule and leaves the last step open on a fresh profile', () => {
    renderHome();
    expect(protectedFigure()).toBe('0');
    expect(step3()).toBeInTheDocument();
  });

  it('counts the rule of the user and closes the step', () => {
    renderHome({ rules: [...builtins, userRule] });
    expect(protectedFigure()).toBe('1');
    expect(
      screen.queryByRole('button', {
        name: `3. ${i18n.t('dashboard.simple.checklist_step_rules')}`
      })
    ).not.toBeInTheDocument();
  });

  it('keeps the step open while no app goes through the proxy', () => {
    renderHome({
      diagnostics,
      proxies: [proxy],
      health: {
        state: 'active_proxy_unused',
        tone: 'warn',
        engineActive: true,
        ipHidden: false,
        pausedUntilEpochMs: null,
        focusProxyId: null,
        focusProxyName: null,
        proxyCheck: null,
        proxyCheckedAtEpochMs: null,
        killSwitchEnabled: true
      } as never
    });
    const step = screen.getByText(
      `3. ${i18n.t('dashboard.simple.checklist_step_rules')}`,
      { exact: false }
    );
    expect(step.closest('button')).toBeNull();
    expect(step.closest('div')).not.toHaveClass('text-tf-green');
  });

  it('shows the blocked figure as plain text at zero', () => {
    renderHome();
    expect(
      screen.queryByRole('button', { name: i18n.t('blocked.home.cta') })
    ).not.toBeInTheDocument();
  });

  it('turns the blocked figure into the way to the blocked list, once', () => {
    const props = renderHome({ telemetry: telemetry(3) });
    fireEvent.click(screen.getByRole('button', { name: i18n.t('blocked.home.cta') }));
    expect(props.onOpenBlocked).toHaveBeenCalledTimes(1);
    expect(
      screen.queryByText(i18n.t('blocked.home.text', { count: 3 }))
    ).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /expert/i })).not.toBeInTheDocument();
    expect(
      screen.queryByRole('button', { name: i18n.t('dashboard.health_banner.quick_wizard_cta') })
    ).not.toBeInTheDocument();
  });

  it('starts with the app categories when the user has no rule', () => {
    renderRules(builtins);
    expect(headings()[0]).toBe(i18n.t('rules.visual_apps.section_title'));
    expect(headings()).not.toContain(i18n.t('rules.simple.custom_rules_title'));
  });

  it('puts the rules of the user first and the supplied ones last', () => {
    renderRules([...builtins, userRule]);
    expect(headings()).toEqual([
      i18n.t('rules.simple.custom_rules_title'),
      i18n.t('rules.visual_apps.section_title'),
      i18n.t('rules.simple.detected_apps_title'),
      i18n.t('rules.simple.packs_title'),
      i18n.t('rules.simple.tester_title'),
      i18n.t('rules.builtin.title', { count: builtins.length })
    ]);
  });

  it('keeps the supplied rules folded until asked, with translated names', () => {
    renderRules(builtins);
    const toggle = screen.getByRole('button', {
      name: i18n.t('rules.builtin.title', { count: builtins.length })
    });
    const name = `${i18n.t('rules.table.enabled.toggle_aria')}: ${i18n.t('rules.builtin.local.name')}`;
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByRole('checkbox', { name })).not.toBeInTheDocument();
    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
    expect(screen.getByRole('checkbox', { name })).toBeChecked();
    expect(
      screen.getByRole('button', {
        name: `${i18n.t('rules.table.controls.edit')}: ${i18n.t('rules.builtin.local.name')}`
      })
    ).toBeInTheDocument();
  });

  it('says the local network pack is supplied only while the rule is in force', () => {
    const label = i18n.t('rules.simple.pack_lan_title');
    renderRules(builtins);
    expect(screen.getByText(i18n.t('rules.simple.pack_supplied'))).toBeInTheDocument();
    expect(screen.queryByRole('checkbox', { name: label })).not.toBeInTheDocument();
    cleanup();
    renderRules(
      builtins.map((r) =>
        r.id === UI_CONFIG.BUILTIN_LOCAL_RULE_ID ? { ...r, enabled: false } : r
      )
    );
    expect(screen.queryByText(i18n.t('rules.simple.pack_supplied'))).not.toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: label })).not.toBeChecked();
  });
});

describe('activity outcome badge', () => {
  const connection = (
    id: string,
    overrides: Partial<TrackedConnection>
  ): TrackedConnection => ({
    id,
    pid: 1,
    processName: 'spotify.exe',
    processPath: 'C:\\Spotify\\spotify.exe',
    targetHost: 'a.example.com',
    resolvedDomain: null,
    targetPort: 443,
    protocol: 'tcp',
    matchedRule: '',
    routeLabel: 'DIRECT',
    latencyMs: 1,
    rxBytes: 0,
    txBytes: 0,
    status: 'closed',
    startedAt: '2026-11-15T08:00:00Z',
    ...overrides
  });
  const show = (connections: TrackedConnection[], rules: RoutingRule[] = []) =>
    render(
      <ConnectionsView
        rules={rules}
        connections={connections}
        proxies={[]}
        experienceMode="simple"
        onScanOsSockets={vi.fn()}
        onClearClosed={vi.fn()}
        onTerminateConnection={vi.fn()}
        onQuickCreateRule={vi.fn()}
      />
    );
  const later = { startedAt: '2026-11-15T09:00:00Z' };
  const badge = (key: string) =>
    screen.queryByText(i18n.t(`connections.simple.outcome_${key}`), { selector: 'span' });
  const filterBlocked = () =>
    fireEvent.click(
      screen.getByRole('button', { name: i18n.t('connections.simple.filter_blocked') })
    );

  beforeEach(async () => {
    await i18n.changeLanguage('en');
  });
  afterEach(() => cleanup());

  it('marks a row whose latest connection was blocked and keeps it under the filter', () => {
    show([connection('1', {}), connection('2', { status: 'blocked', ...later })]);
    expect(badge('blocked')).toBeInTheDocument();
    filterBlocked();
    expect(badge('blocked')).toBeInTheDocument();
  });

  it('drops an older block of the same destination, on the row and in the filter', () => {
    show([connection('1', { status: 'blocked' }), connection('2', later)]);
    expect(badge('blocked')).not.toBeInTheDocument();
    filterBlocked();
    expect(screen.getByText(i18n.t('connections.simple.no_apps'))).toBeInTheDocument();
  });

  it('says partly blocked when only some destinations are', () => {
    show([
      connection('1', { status: 'blocked' }),
      connection('2', { targetHost: 'b.example.com', ...later })
    ]);
    expect(badge('partly_blocked')).toBeInTheDocument();
  });

  const throughProxy: RoutingRule = {
    ...userRule,
    processPatterns: ['spotify.exe'],
    action: { type: 'proxy', targetId: 'p1' }
  };

  it('says direct when an app meant for the proxy went out without it, over a block', () => {
    show(
      [connection('1', { status: 'blocked' }), connection('2', { targetHost: 'b.example.com' })],
      [throughProxy]
    );
    expect(badge('direct')).toBeInTheDocument();
    expect(badge('partly_blocked')).not.toBeInTheDocument();
  });

  it('keeps a direct row with a blocked destination under the Blocked filter', () => {
    show(
      [connection('1', { status: 'blocked' }), connection('2', { targetHost: 'b.example.com' })],
      [throughProxy]
    );
    filterBlocked();
    expect(badge('direct')).toBeInTheDocument();
  });

  it('does not count a local network destination as direct', () => {
    show([connection('1', { targetHost: '192.168.1.5' })], [throughProxy]);
    expect(badge('direct')).not.toBeInTheDocument();
  });

  it('ignores records of a socket scan', () => {
    show([connection('1', { status: 'blocked', simulated: true })]);
    expect(badge('blocked')).not.toBeInTheDocument();
  });

  it('clears the badge once each destination got through again', () => {
    show([
      connection('1', { status: 'blocked' }),
      connection('2', { targetHost: 'b.example.com' }),
      connection('3', later)
    ]);
    expect(badge('partly_blocked')).not.toBeInTheDocument();
    expect(badge('blocked')).not.toBeInTheDocument();
  });
});

describe('what the rules really decide', () => {
  const choose = (program: string | { name: string; path: string }, rules: RoutingRule[]) =>
    resolveRouteChoice([program], rules, { type: 'direct' });
  const blockRule = (overrides: Partial<RoutingRule>): RoutingRule => ({
    ...userRule,
    ...overrides
  });

  it('keeps the proxy choice of a rule when no proxy is enabled', () => {
    render(
      <RulesView
        rules={[
          blockRule({
            processPatterns: ['firefox.exe', 'firefox', 'chrome*', 'brave*', 'msedge.exe', 'vivaldi*', 'opera*'],
            action: { type: 'proxy', targetId: 'gone' }
          })
        ]}
        proxies={[]}
        chains={[]}
        experienceMode="simple"
        onEvaluateRule={vi.fn()}
        onAddRule={vi.fn()}
        onToggleRule={vi.fn()}
        onReorderRule={vi.fn()}
        onRemoveRule={vi.fn()}
      />
    );
    const card = screen.getByRole('group', {
      name: i18n.t('rules.route_choice.group_label', {
        app: i18n.t('rules.visual_apps.browsers.name')
      })
    });
    expect(
      within(card).queryByRole('button', { name: 'Normal connection', pressed: true })
    ).not.toBeInTheDocument();
  });

  it('reads process patterns as the daemon does', () => {
    const excluded = blockRule({ processPatterns: ['*.exe', '!chrome.exe'] });
    expect(choose('chrome.exe', [excluded]).selected).toBe('direct');
    expect(choose('a.exe', [excluded]).selected).toBe('block');
    const single = blockRule({ processPatterns: ['chrome?.exe'] });
    expect(choose('Chrome1.EXE', [single]).selected).toBe('block');
    const byPath = blockRule({ processPatterns: ['c:\\games\\*'] });
    expect(
      choose({ name: 'game.exe', path: 'C:\\Games\\game.exe' }, [byPath]).selected
    ).toBe('block');
  });

  it('shows mixed, not a default, for a rule limited to a port', () => {
    const state = choose('firefox.exe', [
      blockRule({ portRanges: [{ start: 80, end: 80 }] })
    ]);
    expect(state).toEqual({ selected: null, byDefault: false, mixed: true });
  });

  it('keeps the pack checkbox and warns when an earlier rule overrides the supplied one', () => {
    renderRules([...builtins, blockRule({ processPatterns: [], priority: 1 })]);
    expect(screen.queryByText(i18n.t('rules.simple.pack_supplied'))).not.toBeInTheDocument();
    fireEvent.click(
      screen.getByRole('button', {
        name: i18n.t('rules.builtin.title', { count: builtins.length })
      })
    );
    expect(
      screen.getAllByRole('button', { name: i18n.t('rules.simple.promote_first') }).length
    ).toBeGreaterThan(0);
  });

  it('says that a supplied rule is off instead of describing its effect', () => {
    renderRules(builtins.map((r) => ({ ...r, enabled: false })));
    fireEvent.click(
      screen.getByRole('button', {
        name: i18n.t('rules.builtin.title', { count: builtins.length })
      })
    );
    expect(screen.getAllByText(i18n.t('rules.builtin.off'))).toHaveLength(builtins.length);
    expect(screen.queryByText(i18n.t('rules.builtin.local.desc'))).not.toBeInTheDocument();
  });
});

describe('three-way route choice', () => {
  const labels = { proxy: 'Use proxy', direct: 'Normal connection', block: 'Block' };
  const pressed = () =>
    within(screen.getByRole('group', { name: i18n.t('rules.route_choice.group_label', { app: 'Apps' }) }))
      .getAllByRole('button')
      .filter((b) => b.getAttribute('aria-pressed') === 'true')
      .map((b) => b.textContent);
  const show = (names: string[], rules: RoutingRule[]) =>
    render(
      <RouteChoice
        appName="Apps"
        state={resolveRouteChoice(names, rules, { type: 'direct' })}
        labels={labels}
        onChoose={vi.fn()}
      />
    );

  beforeEach(async () => {
    await i18n.changeLanguage('en');
  });
  afterEach(() => cleanup());

  it('selects the default action and says so when no rule applies', () => {
    show(['firefox.exe'], []);
    expect(pressed()).toEqual([labels.direct]);
    expect(screen.getByText(i18n.t('rules.route_choice.by_default'))).toBeInTheDocument();
    for (const name of Object.values(labels)) {
      expect(screen.getByRole('button', { name })).toBeInTheDocument();
    }
  });

  it('selects the one action of the rule that applies', () => {
    show(['firefox.exe'], [userRule]);
    expect(pressed()).toEqual([labels.block]);
    expect(screen.queryByText(i18n.t('rules.route_choice.by_default'))).not.toBeInTheDocument();
  });

  it('selects nothing and says mixed when the programs differ', () => {
    show(['firefox.exe', 'chrome.exe'], [userRule]);
    expect(pressed()).toEqual([]);
    expect(screen.getByText(i18n.t('rules.route_choice.mixed'))).toBeInTheDocument();
  });
});
