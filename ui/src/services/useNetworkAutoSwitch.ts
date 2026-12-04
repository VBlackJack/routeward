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
import type { AppTranslate, PushErrorToast, PushToast } from './appTypes';
import { routewardClient } from './ipc';
import { safeStorageSet } from './storage';

interface UseNetworkAutoSwitchParams {
  t: AppTranslate;
  daemonConnected: boolean;
  profileId: string;
  pushToast: PushToast;
  pushErrorToast: PushErrorToast;
}

/** Remembers which profile belongs to which network and switches to it when that network appears. */
export const useNetworkAutoSwitch = (params: UseNetworkAutoSwitchParams) => {
  const { t, daemonConnected, profileId, pushToast, pushErrorToast } = params;
  const [currentNetworkName, setCurrentNetworkName] = useState<string | null>(
    null
  );
  const [networkProfileRules, setNetworkProfileRules] = useState<
    Record<string, string>
  >(() => {
    try {
      const raw = window.localStorage.getItem(
        UI_CONFIG.STORAGE_KEYS.NETWORK_PROFILE_RULES
      );
      return raw ? (JSON.parse(raw) as Record<string, string>) : {};
    } catch {
      return {};
    }
  });
  const lastAutoSwitchedNetworkRef = useRef<string | null>(null);
  /** Last network whose automatic profile switch failed, so the error toast shows once per network. */
  const failedAutoSwitchNetworkRef = useRef<string | null>(null);

  const handleSetNetworkProfileRule = (
    networkName: string,
    profileId: string | null
  ) => {
    setNetworkProfileRules((prev) => {
      const next = { ...prev };
      if (profileId === null) {
        delete next[networkName];
      } else {
        next[networkName] = profileId;
      }
      safeStorageSet(
        UI_CONFIG.STORAGE_KEYS.NETWORK_PROFILE_RULES,
        JSON.stringify(next)
      );
      return next;
    });
  };

  useEffect(() => {
    let cancelled = false;
    const pollNetwork = () => {
      void routewardClient.getCurrentNetworkInfo().then((info) => {
        if (cancelled) return;
        setCurrentNetworkName(info.networkName);
        if (
          info.networkName &&
          daemonConnected &&
          lastAutoSwitchedNetworkRef.current !== info.networkName
        ) {
          const targetProfileId = networkProfileRules[info.networkName];
          if (targetProfileId && targetProfileId !== profileId) {
            const networkName = info.networkName;
            lastAutoSwitchedNetworkRef.current = networkName;
            void routewardClient
              .switchNamedProfile(targetProfileId)
              .then((switched) => {
                failedAutoSwitchNetworkRef.current = null;
                if (cancelled) return;
                pushToast(
                  t('app.toast.profile.auto_switched', { name: switched.name }),
                  'info'
                );
              })
              .catch((err: unknown) => {
                // Allow a retry on the next poll; the error is reported once per network.
                if (lastAutoSwitchedNetworkRef.current === networkName) {
                  lastAutoSwitchedNetworkRef.current = null;
                }
                if (failedAutoSwitchNetworkRef.current !== networkName) {
                  failedAutoSwitchNetworkRef.current = networkName;
                  pushErrorToast(err, 'app.toast.profile.auto_switch_failed');
                }
              });
          }
        }
      });
    };
    pollNetwork();
    const timer = window.setInterval(
      pollNetwork,
      UI_CONFIG.NETWORK_POLL_INTERVAL_MS
    );
    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, [
    daemonConnected,
    networkProfileRules,
    profileId,
    pushToast,
    pushErrorToast,
    t
  ]);

  return { currentNetworkName, networkProfileRules, handleSetNetworkProfileRule };
};
