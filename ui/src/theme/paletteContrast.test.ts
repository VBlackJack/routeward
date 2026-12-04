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

/// <reference types="vite/client" />

import { describe, expect, it } from 'vitest';
import { THEMEFORGE_CATALOG_DATA } from '../config/constants';
import { TF_COLOR_VARIABLES } from './tfColors';

/** Minimum WCAG contrast ratio for normal text (AA). */
const MIN_CONTRAST = 4.5;
const FULL_ALPHA_PERCENT = 100;
const HEX_BASE = 16;
const CHANNEL_MAX = 255;
const SRGB_LINEAR_CUTOFF = 0.03928;
const SRGB_LINEAR_DIVISOR = 12.92;
const SRGB_GAMMA_OFFSET = 0.055;
const SRGB_GAMMA_DIVISOR = 1.055;
const SRGB_GAMMA_EXPONENT = 2.4;
const LUMA_RED = 0.2126;
const LUMA_GREEN = 0.7152;
const LUMA_BLUE = 0.0722;
const LUMA_FLARE = 0.05;
const DEFAULT_ACCENT = 'Default';

const sources = import.meta.glob(['../**/*.tsx', '!../**/*.test.tsx'], {
  query: '?raw',
  import: 'default',
  eager: true
}) as Record<string, string>;

type Rgb = [number, number, number];

interface Palette {
  name: string;
  colors: Record<string, string>;
}

const palettes = THEMEFORGE_CATALOG_DATA.palettes as unknown as Palette[];
const accentChoices = THEMEFORGE_CATALOG_DATA.accents as unknown as string[];

const parseHex = (hex: string): Rgb => {
  const clean = hex.replace('#', '');
  const rgb = clean.length === 8 ? clean.slice(2) : clean;
  return [0, 2, 4].map((i) =>
    parseInt(rgb.slice(i, i + 2), HEX_BASE)
  ) as Rgb;
};

const luminance = ([r, g, b]: Rgb): number => {
  const lin = (c: number) => {
    const v = c / CHANNEL_MAX;
    return v <= SRGB_LINEAR_CUTOFF
      ? v / SRGB_LINEAR_DIVISOR
      : ((v + SRGB_GAMMA_OFFSET) / SRGB_GAMMA_DIVISOR) ** SRGB_GAMMA_EXPONENT;
  };
  return LUMA_RED * lin(r) + LUMA_GREEN * lin(g) + LUMA_BLUE * lin(b);
};

const contrast = (a: Rgb, b: Rgb): number => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + LUMA_FLARE) / (lo + LUMA_FLARE);
};

/** Blends `top` at `percent` opacity over `under`, like color-mix in sRGB. */
const blend = (top: Rgb, under: Rgb, percent: number): Rgb =>
  top.map((c, i) =>
    Math.round((c * percent + under[i] * (FULL_ALPHA_PERCENT - percent)) / FULL_ALPHA_PERCENT)
  ) as Rgb;

/** A parsed Tailwind color reference such as `tf-red/20` (name `red`, percent 20). */
interface ColorRef {
  name: string;
  percent: number;
  /** True when the class sits behind a state variant such as `hover:`. */
  variant: boolean;
}

const TOKEN_STRIP_VARIANTS = /^(?:[a-z-]+:)+/;
const TEXT_TOKEN = /^text-tf-([a-z-]+?)(?:\/(\d+))?$/;
const BG_TOKEN = /^bg-tf-([a-z-]+?)(?:\/(\d+))?$/;
const CLASS_CHUNK = /[^"'`{}]+/g;
const SKIPPED_COLORS = new Set(['accent-hover', 'accent-pressed']);

interface ClassGroup {
  file: string;
  texts: ColorRef[];
  bgs: ColorRef[];
  /** Explicit opaque base backgrounds in the group (component classes included). */
  bases: string[];
}

const BASE_CLASSES: Record<string, string> = {
  'tf-surface-alt': 'surface-alt',
  'tf-surface': 'surface',
  'tf-card': 'surface'
};

/** Collects every class group (text color + background) found in the UI sources. */
const collectGroups = (): ClassGroup[] => {
  const groups: ClassGroup[] = [];
  for (const [file, source] of Object.entries(sources)) {
    for (const match of source.matchAll(CLASS_CHUNK)) {
      const tokens = match[0].split(/\s+/).filter((t) => t.includes('tf-'));
      if (tokens.length === 0) continue;
      const group: ClassGroup = { file, texts: [], bgs: [], bases: [] };
      for (const raw of tokens) {
        const token = raw.replace(TOKEN_STRIP_VARIANTS, '');
        const text = TEXT_TOKEN.exec(token);
        const bg = BG_TOKEN.exec(token);
        if (text && text[1] in TF_COLOR_VARIABLES && !SKIPPED_COLORS.has(text[1])) {
          group.texts.push({
            name: text[1],
            percent: Number(text[2] ?? FULL_ALPHA_PERCENT),
            variant: token !== raw
          });
        } else if (bg && bg[1] in TF_COLOR_VARIABLES && !SKIPPED_COLORS.has(bg[1])) {
          const percent = Number(bg[2] ?? FULL_ALPHA_PERCENT);
          if (percent === FULL_ALPHA_PERCENT && (bg[1] === 'surface-alt' || bg[1] === 'surface' || bg[1] === 'bg')) {
            group.bases.push(bg[1]);
          } else {
            group.bgs.push({ name: bg[1], percent, variant: token !== raw });
          }
        } else if (token in BASE_CLASSES) {
          group.bases.push(BASE_CLASSES[token]);
        }
      }
      if (group.texts.length > 0) groups.push(group);
    }
  }
  return groups;
};

/** Surfaces assumed under a text that sets no background of its own. */
const DEFAULT_PARENTS = ['surface', 'bg'];

interface Failure {
  palette: string;
  pair: string;
  /** Source files that use the pair, to point at what to change. */
  files: string[];
}

const resolve = (palette: Palette, name: string, accent: string): Rgb => {
  if (name === 'accent' && accent !== DEFAULT_ACCENT) {
    return parseHex(palette.colors[accent]);
  }
  return parseHex(palette.colors[TF_COLOR_VARIABLES[name]]);
};

/** Every contrast failure for the pairs the components use, across palettes and accent choices. */
const computeFailures = (): Failure[] => {
  const failures = new Map<string, Failure>();
  for (const group of collectGroups()) {
    const baseNames = group.bases.length > 0 ? group.bases : DEFAULT_PARENTS;
    for (const palette of palettes) {
      for (const accent of accentChoices) {
        for (const baseName of baseNames) {
          const base = resolve(palette, baseName, accent);
          const backgrounds: { label: string; rgb: Rgb }[] = [];
          // A background that is always on replaces the base; state variants add to it.
          if (!group.bgs.some((bg) => !bg.variant)) {
            backgrounds.push({ label: baseName, rgb: base });
          }
          for (const tint of group.bgs) {
            backgrounds.push({
              label: `${tint.name}/${tint.percent} over ${baseName}`,
              rgb: blend(resolve(palette, tint.name, accent), base, tint.percent)
            });
          }
          for (const text of group.texts) {
            for (const bg of backgrounds) {
              const fg = blend(resolve(palette, text.name, accent), bg.rgb, text.percent);
              if (contrast(fg, bg.rgb) < MIN_CONTRAST) {
                const accentNote =
                  text.name === 'accent' || bg.label.startsWith('accent')
                    ? ` [accent ${accent}]`
                    : '';
                const pair = `text-${text.name}/${text.percent} on ${bg.label}${accentNote}`;
                const key = `${palette.name}|${pair}`;
                const known = failures.get(key);
                if (known) {
                  if (!known.files.includes(group.file)) known.files.push(group.file);
                } else {
                  failures.set(key, { palette: palette.name, pair, files: [group.file] });
                }
              }
            }
          }
        }
      }
    }
  }
  return [...failures.values()];
};

let cachedFailures: Failure[] | null = null;
const findFailures = (): Failure[] => {
  cachedFailures ??= computeFailures();
  return cachedFailures;
};

const DEFAULT_PALETTES = new Set(['Drakul', 'Dracula']);
const TINT_MARKER = ' over ';

/**
 * Opaque pairs that stay below AA in palettes other than the two defaults. They come from the
 * 2026-12-04 audit (I8) and need a palette decision, not a component change: every other
 * opaque failure fails the test.
 */
const KNOWN_PALETTE_EXEMPTIONS: Pick<Failure, 'palette' | 'pair'>[] = [
  { palette: 'Cinder', pair: 'text-orange/100 on surface-alt' },
  { palette: 'Bracken', pair: 'text-orange/100 on surface-alt' },
  { palette: 'Tarn', pair: 'text-orange/100 on surface-alt' },
  { palette: 'Wormwood', pair: 'text-orange/100 on surface-alt' },
  { palette: 'Parchment', pair: 'text-cyan/100 on surface-alt' },
  { palette: 'Parchment', pair: 'text-green/100 on surface-alt' },
  { palette: 'Folio', pair: 'text-cyan/100 on surface-alt' },
  { palette: 'Folio', pair: 'text-green/100 on surface-alt' }
];

const label = (f: Failure): string => `${f.palette}: ${f.pair} (${f.files.join(', ')})`;

describe('palette contrast of the pairs used by the components', () => {
  it('scans the component sources', () => {
    expect(Object.keys(sources).length).toBeGreaterThan(0);
    expect(collectGroups().length).toBeGreaterThan(0);
    expect(accentChoices).toContain(DEFAULT_ACCENT);
  });

  it('keeps the default palettes at 4.5:1 or better for every used pair, tints included', () => {
    const failing = findFailures().filter((f) => DEFAULT_PALETTES.has(f.palette));
    expect(failing.map(label)).toEqual([]);
  });

  it('keeps opaque pairs at 4.5:1 in every palette except the exempted ones', () => {
    const exempt = new Set(KNOWN_PALETTE_EXEMPTIONS.map((f) => `${f.palette}|${f.pair}`));
    const failing = findFailures().filter(
      (f) => !f.pair.includes(TINT_MARKER) && !exempt.has(`${f.palette}|${f.pair}`)
    );
    expect(failing.map(label)).toEqual([]);
  });

  it('lists only exemptions that still fail', () => {
    const failing = new Set(findFailures().map((f) => `${f.palette}|${f.pair}`));
    for (const e of KNOWN_PALETTE_EXEMPTIONS) {
      expect(failing.has(`${e.palette}|${e.pair}`), `${e.palette} ${e.pair}`).toBe(true);
    }
  });
});
