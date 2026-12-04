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
import type { SystemApplicationEntry } from '../types/routeward';
import { routewardClient } from './ipc';

interface UseSystemAppsPickerParams {
  onListSystemApps?: () => Promise<SystemApplicationEntry[]>;
}

/** Installed and running applications offered to the rule editor and the Simple detected-apps card. */
export const useSystemAppsPicker = (params: UseSystemAppsPickerParams) => {
  const { onListSystemApps } = params;

  // System apps picker state
  const [showAppPicker, setShowAppPicker] = useState(false);
  const [loadingApps, setLoadingApps] = useState(false);
  const [systemApps, setSystemApps] = useState<SystemApplicationEntry[]>([]);
  const [detectedAppSearch, setDetectedAppSearch] = useState('');
  const [detectedAppsLoaded, setDetectedAppsLoaded] = useState(false);

  const fetchSystemAppsList = async () => {
    if (loadingApps) return;
    setLoadingApps(true);
    try {
      const fetcher =
        onListSystemApps ?? (() => routewardClient.listSystemApplications());
      const apps = await fetcher();
      setSystemApps(apps);
      setDetectedAppsLoaded(true);
    } finally {
      setLoadingApps(false);
    }
  };

  const loadSystemApps = async () => {
    setShowAppPicker((prev) => !prev);
    if (systemApps.length > 0 || loadingApps) return;
    await fetchSystemAppsList();
  };

  return {
    showAppPicker,
    setShowAppPicker,
    loadingApps,
    systemApps,
    detectedAppSearch,
    setDetectedAppSearch,
    detectedAppsLoaded,
    fetchSystemAppsList,
    loadSystemApps
  };
};
