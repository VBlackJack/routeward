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
import { isAnyModalOpen, ModalContainer } from './ModalContainer';

describe('ModalContainer stack', () => {
  afterEach(() => {
    cleanup();
  });

  it('lets only the topmost modal handle Escape', () => {
    const closeBottom = vi.fn();
    const closeTop = vi.fn();
    render(
      <>
        <ModalContainer onClose={closeBottom}>
          <button type="button">bottom</button>
        </ModalContainer>
        <ModalContainer onClose={closeTop}>
          <button type="button">top</button>
        </ModalContainer>
      </>
    );
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(closeTop).toHaveBeenCalledTimes(1);
    expect(closeBottom).not.toHaveBeenCalled();
  });

  it('hands Escape back to the lower modal once the top one unmounts', () => {
    const closeBottom = vi.fn();
    const closeTop = vi.fn();
    const { rerender } = render(
      <>
        <ModalContainer onClose={closeBottom}>
          <button type="button">bottom</button>
        </ModalContainer>
        <ModalContainer onClose={closeTop}>
          <button type="button">top</button>
        </ModalContainer>
      </>
    );
    rerender(
      <ModalContainer onClose={closeBottom}>
        <button type="button">bottom</button>
      </ModalContainer>
    );
    fireEvent.keyDown(window, { key: 'Escape' });
    expect(closeBottom).toHaveBeenCalledTimes(1);
    expect(closeTop).not.toHaveBeenCalled();
  });

  it('traps Tab only inside the topmost modal', () => {
    render(
      <>
        <ModalContainer onClose={vi.fn()}>
          <button type="button">bottom-a</button>
          <button type="button">bottom-b</button>
        </ModalContainer>
        <ModalContainer onClose={vi.fn()}>
          <button type="button">top-a</button>
          <button type="button">top-b</button>
        </ModalContainer>
      </>
    );
    const topB = screen.getByRole('button', { name: 'top-b' });
    topB.focus();
    fireEvent.keyDown(window, { key: 'Tab' });
    expect(screen.getByRole('button', { name: 'top-a' })).toHaveFocus();
  });

  it('reports whether a modal is open', () => {
    expect(isAnyModalOpen()).toBe(false);
    const { unmount } = render(
      <ModalContainer onClose={vi.fn()}>
        <button type="button">only</button>
      </ModalContainer>
    );
    expect(isAnyModalOpen()).toBe(true);
    unmount();
    expect(isAnyModalOpen()).toBe(false);
  });
});
