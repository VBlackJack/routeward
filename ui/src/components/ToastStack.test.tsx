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
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import i18n from '../i18n';
import { ToastStack } from './ToastStack';
import { UI_CONFIG } from '../config/constants';
import { ToastNotification } from '../types/routeward';

const plain: ToastNotification = { id: 't1', message: 'Saved', severity: 'success' };
const withUndo: ToastNotification = {
  id: 't2',
  message: 'Shield off',
  severity: 'success',
  actionLabel: 'Undo',
  onAction: vi.fn()
};

describe('ToastStack timers', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it('dismisses a plain toast after its duration', () => {
    const onDismiss = vi.fn();
    render(<ToastStack toasts={[plain]} onDismiss={onDismiss} />);
    act(() => {
      vi.advanceTimersByTime(UI_CONFIG.TOAST_DURATION_MS + 1);
    });
    expect(onDismiss).toHaveBeenCalledWith('t1');
  });

  it('pauses while hovered and restarts the delay afterwards', () => {
    const onDismiss = vi.fn();
    render(<ToastStack toasts={[plain]} onDismiss={onDismiss} />);
    const toast = screen.getByText('Saved').parentElement as HTMLElement;
    fireEvent.mouseEnter(toast);
    act(() => {
      vi.advanceTimersByTime(UI_CONFIG.TOAST_DURATION_MS * 5);
    });
    expect(onDismiss).not.toHaveBeenCalled();
    fireEvent.mouseLeave(toast);
    act(() => {
      vi.advanceTimersByTime(UI_CONFIG.TOAST_DURATION_MS + 1);
    });
    expect(onDismiss).toHaveBeenCalledWith('t1');
  });

  it('pauses while focus is inside the toast', () => {
    const onDismiss = vi.fn();
    render(<ToastStack toasts={[plain]} onDismiss={onDismiss} />);
    const toast = screen.getByText('Saved').parentElement as HTMLElement;
    fireEvent.focusIn(toast);
    act(() => {
      vi.advanceTimersByTime(UI_CONFIG.TOAST_DURATION_MS * 5);
    });
    expect(onDismiss).not.toHaveBeenCalled();
    fireEvent.focusOut(toast);
    act(() => {
      vi.advanceTimersByTime(UI_CONFIG.TOAST_DURATION_MS + 1);
    });
    expect(onDismiss).toHaveBeenCalledWith('t1');
  });

  it('keeps an Undo toast until it is dismissed and offers a dismiss button', () => {
    const onDismiss = vi.fn();
    render(<ToastStack toasts={[withUndo]} onDismiss={onDismiss} />);
    act(() => {
      vi.advanceTimersByTime(UI_CONFIG.TOAST_DURATION_MS * 20);
    });
    expect(onDismiss).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: i18n.t('app.toast.dismiss') }));
    expect(onDismiss).toHaveBeenCalledWith('t2');
  });
});

describe('ToastStack live region', () => {
  afterEach(() => {
    cleanup();
  });

  it('keeps one polite status region mounted even with no toast', () => {
    const { rerender } = render(<ToastStack toasts={[]} onDismiss={vi.fn()} />);
    const region = screen.getByRole('status');
    expect(region).toHaveAttribute('aria-live', 'polite');
    expect(region).toBeEmptyDOMElement();

    rerender(<ToastStack toasts={[plain]} onDismiss={vi.fn()} />);
    expect(screen.getAllByRole('status')).toHaveLength(1);
    expect(screen.getByRole('status')).toBe(region);
    expect(region).toHaveTextContent('Saved');
  });

  it('keeps the alert role for errors only', () => {
    const error: ToastNotification = { id: 'e1', message: 'Failed', severity: 'error' };
    render(<ToastStack toasts={[plain, error]} onDismiss={vi.fn()} />);
    expect(screen.getAllByRole('alert')).toHaveLength(1);
    expect(screen.getByRole('alert')).toHaveTextContent('Failed');
    expect(screen.getAllByRole('status')).toHaveLength(1);
    expect(screen.getByRole('status')).not.toContainElement(screen.getByRole('alert'));
    expect(screen.getByRole('status')).toHaveTextContent('Saved');
  });
});
