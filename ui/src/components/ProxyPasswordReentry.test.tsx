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
import { afterEach, describe, expect, it, vi } from 'vitest';
import i18n from '../i18n';
import { ProxiesView } from './ProxiesView';
import { ProxyNode } from '../types/routeward';
import { storedPasswordNeedsReentry } from '../services/proxyCredentials';

const storedProxy: ProxyNode = {
  id: 'p-secret',
  name: 'Office proxy',
  protocol: 'http',
  host: 'proxy.example.com',
  port: 8080,
  auth: { username: 'alice', hasPassword: true },
  udpEnabled: false,
  tls: false,
  tlsSkipVerify: false,
  sni: null,
  enabled: true,
  lastLatencyMs: null,
  exitIp: null
};

function renderView(onAddProxy: (node: ProxyNode) => void) {
  render(
    <ProxiesView
      proxies={[storedProxy]}
      chains={[]}
      experienceMode="expert"
      onTestProxy={vi.fn().mockResolvedValue(undefined)}
      onTestAllProxies={vi.fn().mockResolvedValue(undefined)}
      onAddProxy={onAddProxy}
      onImportUris={vi.fn()}
      onCopyUri={vi.fn()}
      onRemoveProxy={vi.fn()}
      onAddChain={vi.fn()}
      onRemoveChain={vi.fn()}
    />
  );
  fireEvent.click(
    screen.getByRole('button', { name: i18n.t('proxies.card.action.edit') })
  );
}

describe('stored proxy password re-entry', () => {
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it('detects every field that moves the stored password', () => {
    const same = {
      protocol: 'http' as const,
      host: 'proxy.example.com',
      port: 8080,
      tls: false,
      tlsSkipVerify: false,
      sni: null,
      username: 'alice'
    };
    expect(storedPasswordNeedsReentry(storedProxy, same)).toBe(false);
    expect(storedPasswordNeedsReentry(storedProxy, { ...same, host: 'evil.test' })).toBe(true);
    expect(storedPasswordNeedsReentry(storedProxy, { ...same, port: 9 })).toBe(true);
    expect(storedPasswordNeedsReentry(storedProxy, { ...same, protocol: 'socks5' })).toBe(true);
    expect(storedPasswordNeedsReentry(storedProxy, { ...same, tls: true })).toBe(true);
    expect(storedPasswordNeedsReentry(storedProxy, { ...same, tlsSkipVerify: true })).toBe(true);
    // The SNI only matters with TLS: a changed SNI on a plain proxy moves nothing.
    expect(storedPasswordNeedsReentry(storedProxy, { ...same, sni: 'other.test' })).toBe(false);
    expect(
      storedPasswordNeedsReentry({ ...storedProxy, tls: true }, { ...same, tls: true, sni: 'other.test' })
    ).toBe(true);
    expect(storedPasswordNeedsReentry(storedProxy, { ...same, username: 'bob' })).toBe(true);
    expect(storedPasswordNeedsReentry({ ...storedProxy, auth: null }, { ...same, host: 'x' })).toBe(false);
    expect(storedPasswordNeedsReentry(undefined, same)).toBe(false);
  });

  it('saves without a password while the endpoint is unchanged', () => {
    const onAddProxy = vi.fn();
    renderView(onAddProxy);
    expect(
      screen.queryByText(i18n.t('proxies.modal.add_proxy.password_reenter_hint'))
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: i18n.t('proxies.modal.add_proxy.submit') }));
    expect(onAddProxy).toHaveBeenCalledTimes(1);
    expect(onAddProxy.mock.calls[0][0].auth.hasPassword).toBe(true);
  });

  it('shows the hint and blocks the save when the host changes without a new password', () => {
    const onAddProxy = vi.fn();
    renderView(onAddProxy);
    fireEvent.change(screen.getByLabelText(i18n.t('proxies.modal.add_proxy.host_label')), {
      target: { value: 'other.example.com' }
    });
    expect(
      screen.getByText(i18n.t('proxies.modal.add_proxy.password_reenter_hint'))
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: i18n.t('proxies.modal.add_proxy.submit') }));
    expect(onAddProxy).not.toHaveBeenCalled();

    fireEvent.change(screen.getByLabelText(i18n.t('proxies.modal.add_proxy.password_label')), {
      target: { value: 'new-secret' }
    });
    fireEvent.click(screen.getByRole('button', { name: i18n.t('proxies.modal.add_proxy.submit') }));
    expect(onAddProxy).toHaveBeenCalledTimes(1);
    const saved = onAddProxy.mock.calls[0][0] as ProxyNode;
    expect(saved.host).toBe('other.example.com');
    expect(saved.auth?.password).toBe('new-secret');
  });

  it('treats an implicit SNI equal to the host as unchanged', () => {
    const tlsProxy: ProxyNode = { ...storedProxy, tls: true, sni: null };
    const fields = {
      protocol: 'http' as const,
      host: 'proxy.example.com',
      port: 8080,
      tls: true,
      tlsSkipVerify: false,
      sni: 'proxy.example.com',
      username: 'alice'
    };
    expect(storedPasswordNeedsReentry(tlsProxy, fields)).toBe(false);
    expect(storedPasswordNeedsReentry(tlsProxy, { ...fields, sni: ' PROXY.example.com ' })).toBe(false);
    expect(storedPasswordNeedsReentry(tlsProxy, { ...fields, sni: 'other.test' })).toBe(true);
    expect(storedPasswordNeedsReentry(tlsProxy, { ...fields, host: 'other.test', sni: 'other.test' })).toBe(true);
  });

  it('clears the credentials without re-entry when the username is emptied', () => {
    const onAddProxy = vi.fn();
    renderView(onAddProxy);
    fireEvent.change(screen.getByLabelText(i18n.t('proxies.modal.add_proxy.username_label')), {
      target: { value: '' }
    });
    expect(
      screen.queryByText(i18n.t('proxies.modal.add_proxy.password_reenter_hint'))
    ).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: i18n.t('proxies.modal.add_proxy.submit') }));
    expect(onAddProxy).toHaveBeenCalledTimes(1);
    expect(onAddProxy.mock.calls[0][0].auth).toBeNull();
  });
});
