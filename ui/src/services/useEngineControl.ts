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

import { useCallback, useEffect, useRef, useState } from 'react';
import type { Dispatch, SetStateAction } from 'react';
import { UI_CONFIG } from '../config/constants';
import type { SystemDiagnostics } from '../types/routeward';
import type { AppI18n, AppTranslate, PushErrorToast, PushToast } from './appTypes';
import { HttpResponseError, routewardClient } from './ipc';
import { formatPauseEnd } from './protectionHealth';

interface UseEngineControlParams {
  t: AppTranslate;
  i18n: AppI18n;
  diagnostics: SystemDiagnostics;
  wizardCompleted: boolean;
  setShowWizardModal: Dispatch<SetStateAction<boolean>>;
  pushToast: PushToast;
  pushErrorToast: PushErrorToast;
}

/** Daemon start, protection toggle and temporary pause, plus the one-time service notice. */
export const useEngineControl = (params: UseEngineControlParams) => {
  const {
    t,
    i18n,
    diagnostics,
    wizardCompleted,
    setShowWizardModal,
    pushToast,
    pushErrorToast
  } = params;
  const [startingDaemon, setStartingDaemon] = useState(false);
  const [togglingEngine, setTogglingEngine] = useState(false);
  const togglingEngineRef = useRef(false);
  const [showServiceNotice, setShowServiceNotice] = useState(false);
  const prevPausedUntilRef = useRef<number | null>(null);

  const markServiceNoticeShown = () => {
    try {
      window.localStorage.setItem(UI_CONFIG.STORAGE_KEYS.SERVICE_NOTICE_SHOWN, 'true');
    } catch {
      // Storage can be unavailable; the notice then simply shows again next time.
    }
  };

  const handleStartDaemon = async (): Promise<boolean> => {
    if (startingDaemon) return false;
    setStartingDaemon(true);
    try {
      const res = await routewardClient.startDaemon();
      if (res.connected) {
        pushToast(t('app.toast.daemon.started'), 'success');
        if (res.fallbackReasonKey) {
          // The service could not be set up: say so, protection will not survive a restart.
          pushToast(t(res.fallbackReasonKey), 'warning');
        }
        let noticeSeen = false;
        try {
          noticeSeen =
            window.localStorage.getItem(
              UI_CONFIG.STORAGE_KEYS.SERVICE_NOTICE_SHOWN
            ) === 'true';
        } catch {
          noticeSeen = false;
        }
        if (!noticeSeen) {
          // One-time explanation that protection now lives in the background.
          setShowServiceNotice(true);
          markServiceNoticeShown();
        }
        return true;
      }
      pushToast(t('app.toast.daemon.start_failed'), 'warning');
      return false;
    } catch (err) {
      if (err instanceof HttpResponseError) {
        if (err.errorKey === 'uac_cancelled') {
          pushToast(t('app.toast.daemon.uac_cancelled'), 'warning');
          return false;
        }
        const errorToastMap: Record<string, string> = {
          access_denied: 'app.toast.daemon.access_denied',
          linux_group_required: 'app.toast.daemon.linux_group_required',
          linux_service_not_running: 'app.toast.daemon.linux_service_not_running',
          unsupported_os: 'app.toast.daemon.start_failed',
          insecure_profile: 'app.toast.daemon.insecure_profile',
          ipc_error: 'app.toast.daemon.ipc_error',
          not_elevated: 'app.toast.daemon.not_elevated',
          config_invalid: 'app.toast.daemon.config_invalid',
          daemon_exited: 'app.toast.daemon.daemon_exited'
        };
        const key = err.errorKey ? errorToastMap[err.errorKey] : undefined;
        if (key) {
          pushToast(t(key), 'error');
          return false;
        }
      }
      pushErrorToast(err, 'app.toast.daemon.start_failed');
      return false;
    } finally {
      setStartingDaemon(false);
    }
  };

  const handleStartAndEnableProtection = async () => {
    if (startingDaemon || togglingEngineRef.current) return;
    const connected = await handleStartDaemon();
    if (connected && !routewardClient.getDiagnostics().running) {
      await handleToggleEngine(true);
    }
  };

  /**
   * Start button of the home hero and of the service banner. On the very first run only the
   * service starts and the setup assistant opens (it decides what to protect); afterwards the
   * service starts and protection is switched on, like the tray does.
   */
  const handleStartFromHome = async () => {
    if (startingDaemon || togglingEngineRef.current) return;
    if (!wizardCompleted) {
      const connected = await handleStartDaemon();
      if (connected) {
        setShowWizardModal(true);
      }
      return;
    }
    await handleStartAndEnableProtection();
  };

  const handleToggleEngine = useCallback(
    async (targetState: boolean): Promise<boolean> => {
      if (togglingEngineRef.current) return false;
      togglingEngineRef.current = true;
      setTogglingEngine(true);
      try {
        const diag = await routewardClient.toggleEngine(targetState);
        if (targetState && diag && diag.running === false) {
          pushToast(t('app.toast.engine.start_failed'), 'error');
          return false;
        }
        return true;
      } catch (err) {
        pushErrorToast(err, 'app.toast.engine.start_failed');
        return false;
      } finally {
        togglingEngineRef.current = false;
        setTogglingEngine(false);
      }
    },
    [pushErrorToast, pushToast, t]
  );

  /** Switches the engine off then on again, as one action with one busy state. */
  const handleRestartProtection = async () => {
    if (togglingEngineRef.current) return;
    togglingEngineRef.current = true;
    setTogglingEngine(true);
    // A failed stop must not prevent the start: the engine may have stopped anyway.
    let stopped = false;
    let startError: unknown = null;
    try {
      try {
        await routewardClient.toggleEngine(false);
        stopped = true;
      } catch {
        stopped = false;
      }
      let started = false;
      try {
        const diag = await routewardClient.toggleEngine(true);
        started = !(diag && diag.running === false);
      } catch (err) {
        startError = err;
      }
      if (started) return;
      if (stopped || !routewardClient.getDiagnostics().running) {
        pushToast(t('app.toast.engine.restart_left_off'), 'error', {
          label: t('app.toast.engine.turn_on'),
          onAction: () => {
            void handleToggleEngine(true);
          }
        });
      } else if (startError) {
        pushErrorToast(startError, 'app.toast.engine.start_failed');
      } else {
        pushToast(t('app.toast.engine.start_failed'), 'error');
      }
    } finally {
      togglingEngineRef.current = false;
      setTogglingEngine(false);
    }
  };

  /** Pauses protection in the daemon: it resumes by itself, even if this window is closed. */
  const handleTemporaryPause = async (minutes: number) => {
    if (togglingEngineRef.current) return;
    togglingEngineRef.current = true;
    setTogglingEngine(true);
    try {
      const diag = await routewardClient.pauseEngine(
        minutes * UI_CONFIG.SECONDS_PER_MINUTE
      );
      pushToast(
        diag && diag.pausedUntilEpochMs !== null
          ? t('app.toast.engine.paused_until', {
              time: formatPauseEnd(diag.pausedUntilEpochMs, i18n.language)
            })
          : t('app.toast.engine.paused_temporarily', { minutes }),
        'info'
      );
    } catch (err) {
      pushErrorToast(err, 'app.toast.engine.start_failed');
    } finally {
      togglingEngineRef.current = false;
      setTogglingEngine(false);
    }
  };

  // The daemon ends a pause by itself: say so when the deadline passes while the window is open.
  useEffect(() => {
    const previous = prevPausedUntilRef.current;
    prevPausedUntilRef.current = diagnostics.pausedUntilEpochMs;
    if (
      previous !== null &&
      diagnostics.pausedUntilEpochMs === null &&
      diagnostics.running &&
      Date.now() >= previous - UI_CONFIG.PAUSE_RESUME_TOAST_TOLERANCE_MS
    ) {
      pushToast(t('app.toast.engine.resumed_automatically'), 'success');
    }
  }, [diagnostics.pausedUntilEpochMs, diagnostics.running, pushToast, t]);

  return {
    startingDaemon,
    togglingEngine,
    showServiceNotice,
    setShowServiceNotice,
    handleStartDaemon,
    handleStartAndEnableProtection,
    handleStartFromHome,
    handleToggleEngine,
    handleRestartProtection,
    handleTemporaryPause
  };
};
