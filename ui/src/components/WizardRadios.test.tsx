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
import { QuickSetupWizardModal } from './QuickSetupWizardModal';
import { radioTabIndex } from './radioGroupKeys';

function renderWizard() {
  render(
    <QuickSetupWizardModal
      proxies={[]}
      chains={[]}
      currentMode="simple"
      onImportUris={vi.fn().mockResolvedValue([])}
      onAddRule={vi.fn().mockResolvedValue(undefined)}
      onSelectMode={vi.fn()}
      onComplete={vi.fn()}
      onClose={vi.fn()}
    />
  );
}

const next = () =>
  fireEvent.click(screen.getByRole('button', { name: i18n.t('wizard.modal.next') }));

describe('radioTabIndex', () => {
  it('makes the checked radio tabbable, or the first one when none is checked', () => {
    expect([0, 1, 2].map((i) => radioTabIndex(1, i))).toEqual([-1, 0, -1]);
    expect([0, 1, 2].map((i) => radioTabIndex(-1, i))).toEqual([0, -1, -1]);
  });
});

describe('setup assistant radio groups', () => {
  beforeEach(async () => {
    await i18n.changeLanguage('en');
  });

  afterEach(() => {
    cleanup();
  });

  it('uses a roving tabindex and arrow keys on the goal radios', () => {
    renderWizard();
    const radios = screen.getAllByRole('radio');
    expect(radios).toHaveLength(3);
    expect(radios.map((r) => r.tabIndex)).toEqual([0, -1, -1]);
    expect(radios[0]).toHaveAttribute('aria-checked', 'true');

    radios[0].focus();
    fireEvent.keyDown(radios[0], { key: 'ArrowDown' });
    expect(radios[1]).toHaveAttribute('aria-checked', 'true');
    expect(radios[1]).toHaveFocus();
    expect(screen.getAllByRole('radio').map((r) => r.tabIndex)).toEqual([-1, 0, -1]);

    fireEvent.keyDown(radios[1], { key: 'ArrowRight' });
    expect(radios[2]).toHaveAttribute('aria-checked', 'true');

    fireEvent.keyDown(radios[2], { key: 'ArrowDown' });
    expect(radios[0]).toHaveAttribute('aria-checked', 'true');
    expect(radios[0]).toHaveFocus();

    fireEvent.keyDown(radios[0], { key: 'ArrowUp' });
    expect(radios[2]).toHaveAttribute('aria-checked', 'true');
  });

  it('uses a roving tabindex and arrow keys on the interface mode radios', () => {
    renderWizard();
    next();
    fireEvent.click(
      screen.getByRole('button', { name: i18n.t('wizard.modal.step2_skip_direct_cta') })
    );
    expect(screen.getByText(i18n.t('wizard.modal.step3_title'))).toBeInTheDocument();
    const radios = screen.getAllByRole('radio');
    expect(radios).toHaveLength(2);
    expect(radios.map((r) => r.tabIndex)).toEqual([0, -1]);

    radios[0].focus();
    fireEvent.keyDown(radios[0], { key: 'ArrowRight' });
    expect(radios[1]).toHaveAttribute('aria-checked', 'true');
    expect(radios[1]).toHaveFocus();
    expect(screen.getAllByRole('radio').map((r) => r.tabIndex)).toEqual([-1, 0]);
  });
});
