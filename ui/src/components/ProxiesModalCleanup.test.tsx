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
import i18n from '../i18n';
import { ProxiesView } from './ProxiesView';

function renderView() {
  return render(
    <ProxiesView
      proxies={[]}
      chains={[]}
      experienceMode="expert"
      onTestProxy={vi.fn().mockResolvedValue(undefined)}
      onTestAllProxies={vi.fn().mockResolvedValue(undefined)}
      onAddProxy={vi.fn()}
      onImportUris={vi.fn()}
      onCopyUri={vi.fn()}
      onRemoveProxy={vi.fn()}
      onAddChain={vi.fn()}
      onRemoveChain={vi.fn()}
    />
  );
}

describe('ProxiesView batch URI modal cleanup', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en');
  });

  afterEach(() => {
    cleanup();
  });

  const openAndType = () => {
    fireEvent.click(
      screen.getByRole('button', { name: i18n.t('proxies.section.servers.import_uri') })
    );
    fireEvent.change(screen.getByRole('textbox'), {
      target: { value: 'socks5://user:secret@host:1080' }
    });
  };

  const reopenedText = () => {
    fireEvent.click(
      screen.getByRole('button', { name: i18n.t('proxies.section.servers.import_uri') })
    );
    return (screen.getByRole('textbox') as HTMLTextAreaElement).value;
  };

  it('wipes the typed text on Cancel', () => {
    renderView();
    openAndType();
    fireEvent.click(
      screen.getByRole('button', { name: i18n.t('proxies.modal.import_uri.cancel') })
    );
    expect(reopenedText()).toBe('');
  });

  it('wipes the typed text on Escape', () => {
    renderView();
    openAndType();
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(reopenedText()).toBe('');
  });

  it('wipes the typed text on backdrop click', () => {
    renderView();
    openAndType();
    fireEvent.click(screen.getByRole('dialog').parentElement as HTMLElement);
    expect(reopenedText()).toBe('');
  });
});
