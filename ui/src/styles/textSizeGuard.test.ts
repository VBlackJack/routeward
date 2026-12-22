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

const MIN_PX = 12;
const ROOT_FONT_PX = 16;

// Stylesheets are real here because the Vitest configuration processes them (`test.css`).
const sources = import.meta.glob(['../**/*.{ts,tsx,css}', '!./textSizeGuard.test.ts'], {
  query: '?raw',
  import: 'default',
  eager: true
}) as Record<string, string>;

/** Arbitrary Tailwind sizes and CSS or inline font sizes, with their unit. */
const SIZE_PATTERNS = [
  /\btext-\[(\d*\.?\d+)(px|rem)\]/g,
  /\bfont-size\s*:\s*(\d*\.?\d+)(px|rem)/g,
  /\bfontSize\s*:\s*['"]?(\d*\.?\d+)(px|rem)?/g
];

function tooSmall(source: string): string[] {
  return SIZE_PATTERNS.flatMap((pattern) =>
    Array.from(source.matchAll(pattern))
      .filter(([, value, unit]) => Number(value) * (unit === 'rem' ? ROOT_FONT_PX : 1) < MIN_PX)
      .map(([match]) => match)
  );
}

describe('text size guard', () => {
  it('reaches files in sub-directories', () => {
    const names = Object.keys(sources);
    expect(names.some((name) => name.startsWith('../components/'))).toBe(true);
    const css = names.filter((name) => name.endsWith('.css'));
    expect(css.length).toBeGreaterThan(0);
    for (const name of css) {
      expect(sources[name].length, name).toBeGreaterThan(0);
    }
  });

  it('detects the sizes it forbids', () => {
    const small = ['text-[' + '11px]', 'text-[' + '0.7rem]', 'font-size' + ': 10px', 'fontSize' + ': 9'];
    for (const sample of small) {
      expect(tooSmall(sample), sample).toHaveLength(1);
    }
    expect(tooSmall('text-[' + '12px] font-size' + ': 1rem')).toEqual([]);
  });

  const offenders = (files: Record<string, string>) =>
    Object.entries(files).flatMap(([name, source]) =>
      tooSmall(source).map((match) => `${name}: ${match}`)
    );

  it('fails when a stylesheet gets a small size', () => {
    const name = Object.keys(sources).find((file) => file.endsWith('.css'))!;
    const altered = `${sources[name]}\n.probe { font-size${':'} 10px; }`;
    expect(offenders({ ...sources, [name]: altered })).toHaveLength(1);
  });

  it('finds no text below 12 px', () => {
    expect(offenders(sources)).toEqual([]);
  });
});
