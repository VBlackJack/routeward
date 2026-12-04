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

import { buildTfColors } from './src/theme/tfColors.ts';

/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        tf: buildTfColors()
      },
      borderRadius: {
        'tf-xs': 'var(--tf-radius-xs)',
        'tf-sm': 'var(--tf-radius-sm)',
        'tf-md': 'var(--tf-radius-md)',
        'tf-lg': 'var(--tf-radius-lg)',
        'tf-xl': 'var(--tf-radius-xl)'
      }
    }
  },
  // Opacity comes from the color functions (color-mix), so the legacy opacity utilities are off.
  corePlugins: {
    backgroundOpacity: false,
    textOpacity: false,
    borderOpacity: false,
    ringOpacity: false,
    divideOpacity: false,
    placeholderOpacity: false
  },
  plugins: []
};
