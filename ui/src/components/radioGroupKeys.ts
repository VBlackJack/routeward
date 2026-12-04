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

import type React from 'react';

/** Roving tabindex: only the checked radio (or the first one when none is checked) is tabbable. */
export const radioTabIndex = (checkedIndex: number, index: number): 0 | -1 => {
  const tabbableIndex = checkedIndex < 0 ? 0 : checkedIndex;
  return index === tabbableIndex ? 0 : -1;
};

/**
 * Arrow-key navigation for a radio group built from role="radio" buttons.
 * Right/Down select the next radio, Left/Up the previous one (wrapping), and
 * focus follows the selection, as in the WAI-ARIA radio group pattern.
 */
export const handleRadioGroupKeyDown = (
  event: React.KeyboardEvent<HTMLElement>,
  index: number,
  count: number,
  select: (nextIndex: number) => void
): void => {
  let nextIndex: number | null = null;
  if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
    nextIndex = (index + 1) % count;
  } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
    nextIndex = (index - 1 + count) % count;
  }
  if (nextIndex === null) {
    return;
  }
  event.preventDefault();
  select(nextIndex);
  const radios = event.currentTarget.parentElement?.querySelectorAll<HTMLElement>(
    '[role="radio"]'
  );
  radios?.[nextIndex]?.focus();
};
