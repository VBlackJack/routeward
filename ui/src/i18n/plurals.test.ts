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

import { afterEach, describe, expect, it } from 'vitest';
import i18n from './index';

const COUNTED_KEYS = [
  'analyzer.findings.proxyUnreachable.body',
  'analyzer.findings.quicOrDohBlockedInfo.body',
  'analyzer.findings.unattributedDropsHigh.body',
  'analyzer.findings.fakeIpGuardHits.body',
  'app.toast.proxy.imported_uris',
  'app.toast.foxyproxy.imported',
  'proxies.simple.failover_disabled_rules_toast'
];

describe('counted messages use plural forms', () => {
  afterEach(async () => {
    await i18n.changeLanguage('en');
  });

  it.each(['en', 'fr'])('%s: the singular and plural forms differ and carry the count', async (lng) => {
    await i18n.changeLanguage(lng);
    for (const key of COUNTED_KEYS) {
      const one = i18n.t(key, { count: 1 });
      const many = i18n.t(key, { count: 5 });
      expect(one, key).toContain('1');
      expect(many, key).toContain('5');
      expect(one.replace('1', '#'), key).not.toBe(many.replace('5', '#'));
    }
  });

  it('keeps the base analyzer keys that the CLI reads', async () => {
    await i18n.changeLanguage('en');
    expect(i18n.exists('analyzer.findings.fakeIpGuardHits.body')).toBe(true);
    expect(i18n.exists('analyzer.findings.proxyUnreachable.body')).toBe(true);
  });
});
