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

import { useEffect } from 'react';
import { UI_CONFIG } from '../config/constants';
import type { AppI18n } from './appTypes';
import { routewardClient } from './ipc';
import { safeStorageSet } from './storage';

interface UseLocaleSyncParams {
  i18n: AppI18n;
}

/** Keeps the document language and the desktop locale in step with i18n, and owns the language switches. */
export const useLocaleSync = (params: UseLocaleSyncParams) => {
  const { i18n } = params;

  useEffect(() => {
    const activeLocale: 'fr' | 'en' = i18n.language.startsWith('fr')
      ? 'fr'
      : 'en';
    document.documentElement.lang = activeLocale;
    void routewardClient.setDesktopLocale(activeLocale);
  }, [i18n.language]);

  const handleSetLanguage = (nextLang: 'en' | 'fr') => {
    i18n.changeLanguage(nextLang);
    safeStorageSet(UI_CONFIG.STORAGE_KEYS.LOCALE, nextLang);
  };

  const handleToggleLanguage = () => {
    handleSetLanguage(i18n.language.startsWith('fr') ? 'en' : 'fr');
  };

  return { handleSetLanguage, handleToggleLanguage };
};
