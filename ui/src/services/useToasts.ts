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

import { useCallback, useState } from 'react';
import { generateClientId, HttpResponseError } from './ipc';
import type { ToastNotification } from '../types/routeward';
import type { AppI18n, AppTranslate } from './appTypes';

interface UseToastsParams {
  t: AppTranslate;
  i18n: AppI18n;
}

/** Owns the toast list and the helpers that push success, info and error toasts. */
export const useToasts = (params: UseToastsParams) => {
  const { t, i18n } = params;
  const [toasts, setToasts] = useState<ToastNotification[]>([]);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((item) => item.id !== id));
  }, []);

  const pushToast = useCallback(
    (
      message: string,
      severity: ToastNotification['severity'] = 'success',
      action?: { label: string; onAction: () => void }
    ) => {
      const id = generateClientId('toast');
      setToasts((prev) => [
        ...prev,
        {
          id,
          message,
          severity,
          actionLabel: action?.label,
          onAction: action?.onAction
        }
      ]);
    },
    []
  );

  /** Builds the user-facing message of a failed call: translated errorKey, else detail, else fallback. */
  const describeError = useCallback(
    (err: unknown, fallbackKey: string): string => {
      if (err instanceof HttpResponseError) {
        if (err.errorKey && i18n.exists(err.errorKey)) {
          return t(err.errorKey);
        }
      }
      // Technical detail stays in the console; the person only sees a plain sentence.
      console.warn('RouteWard request failed', err);
      return t(fallbackKey);
    },
    [i18n, t]
  );

  const pushErrorToast = useCallback(
    (err: unknown, fallbackKey: string = 'app.toast.error.generic') => {
      pushToast(describeError(err, fallbackKey), 'error');
    },
    [describeError, pushToast]
  );

  /** Runs a mutation: the success callback fires only after it resolves, otherwise an error toast shows. */
  const runMutation = useCallback(
    <T,>(
      operation: () => Promise<T>,
      onSuccess?: (result: T) => void,
      fallbackKey?: string
    ): void => {
      void operation()
        .then((result) => {
          onSuccess?.(result);
        })
        .catch((err: unknown) => {
          pushErrorToast(err, fallbackKey);
        });
    },
    [pushErrorToast]
  );

  return { toasts, dismissToast, pushToast, pushErrorToast, runMutation };
};
