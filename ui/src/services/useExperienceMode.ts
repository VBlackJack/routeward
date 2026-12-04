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

import { useState } from 'react';
import { UI_CONFIG } from '../config/constants';
import type { ExperienceMode } from '../components/QuickSetupWizardModal';
import { safeStorageGet, safeStorageSet } from './storage';

/** Simple / Expert switch, restored from and saved to local storage. */
export const useExperienceMode = () => {
  const [experienceMode, setExperienceMode] = useState<ExperienceMode>(() => {
    const saved = safeStorageGet(UI_CONFIG.STORAGE_KEYS.EXPERIENCE_MODE);
    return saved === 'expert' ? 'expert' : 'simple';
  });

  const handleSetExperienceMode = (mode: ExperienceMode) => {
    setExperienceMode(mode);
    safeStorageSet(UI_CONFIG.STORAGE_KEYS.EXPERIENCE_MODE, mode);
  };

  return { experienceMode, handleSetExperienceMode };
};
