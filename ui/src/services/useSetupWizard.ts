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

import { useEffect, useRef, useState } from 'react';
import { UI_CONFIG } from '../config/constants';
import { safeStorageGet } from './storage';

interface UseSetupWizardParams {
  daemonConnected: boolean;
}

/** Quick setup wizard: auto-opens once on first connection, remembers completion. */
export const useSetupWizard = (params: UseSetupWizardParams) => {
  const { daemonConnected } = params;
  const [showWizardModal, setShowWizardModal] = useState(false);
  const [wizardCompleted, setWizardCompleted] = useState(
    () => safeStorageGet(UI_CONFIG.STORAGE_KEYS.WIZARD_COMPLETED) === 'true'
  );
  const wizardAutoCheckedRef = useRef(false);

  useEffect(() => {
    if (!daemonConnected || wizardAutoCheckedRef.current) {
      return;
    }
    wizardAutoCheckedRef.current = true;
    const alreadyCompleted =
      safeStorageGet(UI_CONFIG.STORAGE_KEYS.WIZARD_COMPLETED) === 'true';
    if (!alreadyCompleted) {
      setShowWizardModal(true);
    }
  }, [daemonConnected]);

  /** The setup is saved: the assistant no longer opens by itself. Closing it does not count. */
  const markWizardCompleted = () => {
    try {
      window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.WIZARD_COMPLETED, 'true');
    } catch {
      // Storage can be unavailable; the assistant then simply offers itself again.
    }
    setWizardCompleted(true);
  };

  return { showWizardModal, setShowWizardModal, wizardCompleted, markWizardCompleted };
};
