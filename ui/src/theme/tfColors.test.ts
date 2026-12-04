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

import { describe, expect, it } from 'vitest';
import { buildTfColors, TF_COLOR_VARIABLES } from './tfColors';

describe('tf Tailwind colors', () => {
  const colors = buildTfColors();

  it('emits the plain variable when no opacity modifier is used', () => {
    expect(colors.green({})).toBe('var(--tf-Green)');
    expect(colors['surface-alt']({ opacityValue: undefined })).toBe(
      'var(--tf-SurfaceAlt)'
    );
  });

  it('mixes the variable with transparent for an opacity modifier', () => {
    expect(colors.green({ opacityValue: '0.2' })).toBe(
      'color-mix(in srgb, var(--tf-Green) calc(0.2 * 100%), transparent)'
    );
    expect(colors.red({ opacityValue: 0.4 })).toContain('var(--tf-Red)');
  });

  it('generates one function per listed color', () => {
    expect(Object.keys(colors)).toEqual(Object.keys(TF_COLOR_VARIABLES));
    for (const fn of Object.values(colors)) {
      expect(typeof fn).toBe('function');
    }
  });
});
