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

/** Percent factor applied to a Tailwind opacity value before it feeds color-mix. */
const PERCENT_PER_UNIT = 100;

/**
 * Tailwind color name to ThemeForge CSS variable suffix. ThemeForge writes plain hex values
 * into these variables, so opacity is applied with color-mix instead of RGB channels.
 */
export const TF_COLOR_VARIABLES: Readonly<Record<string, string>> = {
  bg: 'Background',
  line: 'CurrentLine',
  selection: 'Selection',
  fg: 'Foreground',
  comment: 'Comment',
  surface: 'Surface',
  'surface-alt': 'SurfaceAlt',
  accent: 'Accent',
  'accent-hover': 'AccentHover',
  'accent-pressed': 'AccentPressed',
  primary: 'TextPrimary',
  secondary: 'TextSecondary',
  border: 'Border',
  success: 'Success',
  warning: 'Warning',
  error: 'Error',
  info: 'Info',
  blue: 'Blue',
  cyan: 'Cyan',
  green: 'Green',
  orange: 'Orange',
  pink: 'Pink',
  purple: 'Purple',
  red: 'Red',
  yellow: 'Yellow'
};

export interface TfColorFunctionArgs {
  opacityValue?: string | number;
}

export type TfColorFunction = (args: TfColorFunctionArgs) => string;

/** Builds the Tailwind color function for one ThemeForge variable. */
export const tfColor =
  (variable: string): TfColorFunction =>
  ({ opacityValue }) =>
    opacityValue === undefined
      ? `var(--tf-${variable})`
      : `color-mix(in srgb, var(--tf-${variable}) calc(${opacityValue} * ${PERCENT_PER_UNIT}%), transparent)`;

/** The full `tf` color map for tailwind.config.js. */
export const buildTfColors = (): Record<string, TfColorFunction> =>
  Object.fromEntries(
    Object.entries(TF_COLOR_VARIABLES).map(([name, variable]) => [
      name,
      tfColor(variable)
    ])
  );
