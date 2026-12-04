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

import { useEffect, useState } from 'react';
import { buildDefaultPacUrl } from '../config/constants';
import type { AppTranslate, PushErrorToast, PushToast } from './appTypes';
import { routewardClient } from './ipc';

interface UseSystemIntegrationParams {
  t: AppTranslate;
  pushToast: PushToast;
  pushErrorToast: PushErrorToast;
}

/** System proxy, PAC and autostart switches, loaded once and toggled through the daemon. */
export const useSystemIntegration = (params: UseSystemIntegrationParams) => {
  const { t, pushToast, pushErrorToast } = params;
  const [systemProxyEnabled, setSystemProxyEnabled] = useState(false);
  const [pacEnabled, setPacEnabled] = useState(false);
  const [pacUrl, setPacUrl] = useState(buildDefaultPacUrl());
  const [autostartEnabled, setAutostartEnabled] = useState(false);

  useEffect(() => {
    let cancelled = false;
    void routewardClient.getPacStatus().then((res) => {
      if (cancelled) return;
      setPacEnabled(res.enabled);
      setPacUrl(res.pacUrl);
    });
    void routewardClient.getAutostartStatus().then((res) => {
      if (cancelled) return;
      setAutostartEnabled(res.enabled);
    });
    void routewardClient.getSystemProxyStatus().then((res) => {
      if (cancelled) return;
      setSystemProxyEnabled(res.enabled);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleToggleSystemProxy = async () => {
    const next = !systemProxyEnabled;
    try {
      const applied = await routewardClient.setSystemProxy(next);
      setSystemProxyEnabled(applied);
      pushToast(
        applied
          ? t('app.toast.system.proxy_enabled')
          : t('app.toast.system.proxy_disabled'),
        applied ? 'success' : 'info'
      );
    } catch (err) {
      pushErrorToast(err, 'app.toast.system.proxy_error');
    }
  };

  const handleTogglePac = async () => {
    const next = !pacEnabled;
    try {
      const res = await routewardClient.setSystemPac(next);
      setPacEnabled(res.enabled);
      setPacUrl(res.pacUrl);
      pushToast(
        res.enabled
          ? t('app.toast.system.pac_enabled')
          : t('app.toast.system.pac_disabled'),
        res.enabled ? 'success' : 'info'
      );
    } catch (err) {
      pushErrorToast(err, 'app.toast.system.pac_error');
    }
  };

  const handleToggleAutostart = async () => {
    const next = !autostartEnabled;
    try {
      const res = await routewardClient.setAutostart(next);
      setAutostartEnabled(res.enabled);
      pushToast(
        res.enabled
          ? t('app.toast.system.autostart_enabled')
          : t('app.toast.system.autostart_disabled'),
        res.enabled ? 'success' : 'info'
      );
    } catch (err) {
      pushErrorToast(err, 'app.toast.system.autostart_error');
    }
  };

  return {
    systemProxyEnabled,
    pacEnabled,
    pacUrl,
    autostartEnabled,
    handleToggleSystemProxy,
    handleTogglePac,
    handleToggleAutostart
  };
};
