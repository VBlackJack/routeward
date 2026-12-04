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

/** Minimum WCAG 1.4.3 contrast ratio for normal text (AA). */
const MIN_CONTRAST = 4.5;
/** Minimum WCAG 1.4.11 contrast ratio for non-text graphics such as icons. */
const MIN_GRAPHIC_CONTRAST = 3;
/**
 * Marker class put on elements that hold only an icon (no readable text). It carries no style;
 * the scan applies the 1.4.11 graphic threshold to every color class in the same class string,
 * hover variants included. Keep it off any element that shows text.
 */
const ICON_ONLY_MARKER = 'tf-icon-only';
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
  /** True when the class string carries the icon-only marker. */
  iconOnly: boolean;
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
      const group: ClassGroup = {
        file,
        texts: [],
        bgs: [],
        bases: [],
        iconOnly: tokens.includes(ICON_ONLY_MARKER)
      };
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
  /** Lowest contrast ratio seen for the pair. */
  ratio: number;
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
              const ratio = contrast(fg, bg.rgb);
              const threshold = group.iconOnly ? MIN_GRAPHIC_CONTRAST : MIN_CONTRAST;
              if (ratio < threshold) {
                const accentNote =
                  text.name === 'accent' || bg.label.startsWith('accent')
                    ? ` [accent ${accent}]`
                    : '';
                const kind = group.iconOnly ? ' (icon)' : '';
                const pair = `text-${text.name}/${text.percent} on ${bg.label}${accentNote}${kind}`;
                const key = `${palette.name}|${pair}`;
                const known = failures.get(key);
                if (known) {
                  if (!known.files.includes(group.file)) known.files.push(group.file);
                  known.ratio = Math.min(known.ratio, ratio);
                } else {
                  failures.set(key, { palette: palette.name, pair, ratio, files: [group.file] });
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

/** One failing pair with the lowest ratio accepted in each non-default palette. */
interface ExemptedPair {
  pair: string;
  floors: Record<string, number>;
}

/**
 * Pairs that stay below their threshold in palettes other than the two defaults, measured for
 * the audit 2026-12-04 (the stored number is the ratio, floored to two decimals). They are
 * tinted badge text (text-orange, text-green, text-cyan on a 10 to 30 percent tint of the
 * same color) and a few opaque pairs on surface-alt. Fixing them needs a palette decision, not
 * a component change. Every failure that is not listed here fails the test, a listed pair
 * that no longer fails is reported as stale, and a listed pair may not get worse than its floor.
 */
const KNOWN_PALETTE_EXEMPTIONS: ExemptedPair[] = [
  {
    pair: 'text-green/100 on green/15 over surface',
    floors: {
      Parchment: 4.13, Folio: 4.08
    }
  },
  {
    pair: 'text-green/100 on green/15 over bg',
    floors: {
      Parchment: 4.13, Folio: 4.08
    }
  },
  {
    pair: 'text-orange/100 on orange/25 over surface',
    floors: {
      Striga: 3.91, Cinder: 3.71, Bracken: 3.79, Tarn: 3.80, Mortis: 3.89, Slate: 4.01,
      Voivode: 4.02, Carmilla: 3.95, Whitby: 3.94, Vesper: 3.95, Parchment: 3.93, Folio: 3.90,
      Wormwood: 3.81, Sconce: 3.89
    }
  },
  {
    pair: 'text-orange/100 on orange/25 over bg',
    floors: {
      Striga: 3.91, Cinder: 3.71, Bracken: 3.79, Tarn: 3.80, Mortis: 3.89, Slate: 4.01,
      Voivode: 4.02, Carmilla: 3.95, Whitby: 3.94, Vesper: 3.95, Parchment: 3.93, Folio: 3.90,
      Wormwood: 3.81, Sconce: 3.89
    }
  },
  {
    pair: 'text-orange/100 on surface-alt',
    floors: {
      Cinder: 4.44, Bracken: 4.45, Tarn: 4.43, Wormwood: 4.44
    }
  },
  {
    pair: 'text-cyan/100 on surface-alt',
    floors: {
      Parchment: 4.47, Folio: 4.33
    }
  },
  {
    pair: 'text-green/100 on surface-alt',
    floors: {
      Parchment: 4.33, Folio: 4.20
    }
  },
  {
    pair: 'text-green/100 on green/20 over surface',
    floors: {
      Parchment: 3.81, Folio: 3.80
    }
  },
  {
    pair: 'text-green/100 on green/20 over bg',
    floors: {
      Parchment: 3.81, Folio: 3.80
    }
  },
  {
    pair: 'text-orange/100 on orange/20 over surface',
    floors: {
      Striga: 4.34, Cinder: 4.12, Bracken: 4.17, Tarn: 4.17, Mortis: 4.26, Slate: 4.44,
      Voivode: 4.47, Carmilla: 4.37, Whitby: 4.36, Vesper: 4.38, Parchment: 4.24, Folio: 4.20,
      Wormwood: 4.18, Sconce: 4.30
    }
  },
  {
    pair: 'text-orange/100 on orange/20 over bg',
    floors: {
      Striga: 4.34, Cinder: 4.12, Bracken: 4.17, Tarn: 4.17, Mortis: 4.26, Slate: 4.44,
      Voivode: 4.47, Carmilla: 4.37, Whitby: 4.36, Vesper: 4.38, Parchment: 4.24, Folio: 4.20,
      Wormwood: 4.18, Sconce: 4.30
    }
  },
  {
    pair: 'text-cyan/100 on cyan/20 over surface',
    floors: {
      Cinder: 4.45, Bracken: 4.43, Tarn: 4.42, Parchment: 3.95, Folio: 3.91, Wormwood: 4.43
    }
  },
  {
    pair: 'text-cyan/100 on cyan/20 over bg',
    floors: {
      Cinder: 4.45, Bracken: 4.43, Tarn: 4.42, Parchment: 3.95, Folio: 3.91, Wormwood: 4.43
    }
  },
  {
    pair: 'text-cyan/100 on cyan/25 over surface',
    floors: {
      Striga: 4.24, Cinder: 3.98, Bracken: 4.03, Tarn: 4.00, Mortis: 4.10, Slate: 4.25,
      Voivode: 4.29, Carmilla: 4.26, Whitby: 4.26, Vesper: 4.28, Parchment: 3.66, Folio: 3.65,
      Wormwood: 4.01, Sconce: 4.13
    }
  },
  {
    pair: 'text-cyan/100 on cyan/25 over bg',
    floors: {
      Striga: 4.24, Cinder: 3.98, Bracken: 4.03, Tarn: 4.00, Mortis: 4.10, Slate: 4.25,
      Voivode: 4.29, Carmilla: 4.26, Whitby: 4.26, Vesper: 4.28, Parchment: 3.66, Folio: 3.65,
      Wormwood: 4.01, Sconce: 4.13
    }
  },
  {
    pair: 'text-cyan/100 on cyan/15 over surface',
    floors: {
      Parchment: 4.23, Folio: 4.22
    }
  },
  {
    pair: 'text-cyan/100 on cyan/15 over bg',
    floors: {
      Parchment: 4.23, Folio: 4.22
    }
  },
  {
    pair: 'text-green/100 on green/25 over surface',
    floors: {
      Striga: 4.32, Cinder: 4.10, Bracken: 4.09, Tarn: 4.08, Mortis: 4.18, Slate: 4.35,
      Voivode: 4.45, Carmilla: 4.41, Whitby: 4.41, Vesper: 4.42, Parchment: 3.55, Folio: 3.54,
      Wormwood: 4.06, Sconce: 4.26
    }
  },
  {
    pair: 'text-green/100 on green/25 over bg',
    floors: {
      Striga: 4.32, Cinder: 4.10, Bracken: 4.09, Tarn: 4.08, Mortis: 4.18, Slate: 4.35,
      Voivode: 4.45, Carmilla: 4.41, Whitby: 4.41, Vesper: 4.42, Parchment: 3.55, Folio: 3.54,
      Wormwood: 4.06, Sconce: 4.26
    }
  },
  {
    pair: 'text-green/100 on green/30 over surface',
    floors: {
      Striga: 3.89, Cinder: 3.69, Bracken: 3.67, Tarn: 3.67, Mortis: 3.76, Slate: 3.91,
      Voivode: 3.95, Carmilla: 3.93, Whitby: 3.93, Vesper: 3.93, Parchment: 3.29, Folio: 3.26,
      Wormwood: 3.69, Sconce: 3.84
    }
  },
  {
    pair: 'text-green/100 on green/30 over bg',
    floors: {
      Striga: 3.89, Cinder: 3.69, Bracken: 3.67, Tarn: 3.67, Mortis: 3.76, Slate: 3.91,
      Voivode: 3.95, Carmilla: 3.93, Whitby: 3.93, Vesper: 3.93, Parchment: 3.29, Folio: 3.26,
      Wormwood: 3.69, Sconce: 3.84
    }
  },
  {
    pair: 'text-green/100 on green/10 over surface',
    floors: {
      Parchment: 4.42, Folio: 4.37
    }
  },
  {
    pair: 'text-green/100 on green/10 over bg',
    floors: {
      Parchment: 4.42, Folio: 4.37
    }
  }
];

const exemptionFloors = new Map<string, number>(
  KNOWN_PALETTE_EXEMPTIONS.flatMap(({ pair, floors }) =>
    Object.entries(floors).map(([palette, floor]): [string, number] => [`${palette}|${pair}`, floor])
  )
);

const label = (f: Failure): string =>
  `${f.palette}: ${f.pair} ratio ${f.ratio.toFixed(2)} (${f.files.join(', ')})`;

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

  it('keeps every pair at its threshold in every palette except the exempted ones', () => {
    const failing = findFailures().filter(
      (f) => !exemptionFloors.has(`${f.palette}|${f.pair}`)
    );
    expect(failing.map(label)).toEqual([]);
  });

  it('never lets an exempted pair get worse than its recorded floor', () => {
    const worse = findFailures().filter((f) => {
      const floor = exemptionFloors.get(`${f.palette}|${f.pair}`);
      return floor !== undefined && f.ratio < floor;
    });
    expect(worse.map(label)).toEqual([]);
  });

  it('lists only exemptions that still fail', () => {
    const failing = new Set(findFailures().map((f) => `${f.palette}|${f.pair}`));
    for (const key of exemptionFloors.keys()) {
      expect(failing.has(key), `stale exemption ${key}`).toBe(true);
    }
  });

  it('exempts nothing in the default palettes', () => {
    for (const key of exemptionFloors.keys()) {
      expect(DEFAULT_PALETTES.has(key.split('|')[0]), key).toBe(false);
    }
  });
});
