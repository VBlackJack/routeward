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

import React, { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { AlertTriangle, CheckCircle2, X } from 'lucide-react';
import { ToastNotification } from '../types/routeward';
import { UI_CONFIG } from '../config/constants';

interface ToastStackProps {
  toasts: ToastNotification[];
  onDismiss: (id: string) => void;
}

interface ToastItemProps {
  toast: ToastNotification;
  onDismiss: (id: string) => void;
}

/** Whether a toast stays on screen until the person dismisses it (WCAG 2.2.1). */
const isPersistent = (toast: ToastNotification): boolean =>
  toast.severity === 'error' || Boolean(toast.actionLabel && toast.onAction);

const ToastItem: React.FC<ToastItemProps> = ({ toast, onDismiss }) => {
  const { t } = useTranslation();
  const [hovered, setHovered] = useState(false);
  const [focused, setFocused] = useState(false);
  const persistent = isPersistent(toast);
  const paused = hovered || focused;
  const id = toast.id;

  // The timer restarts each time the pause ends, so a toast never vanishes under the pointer.
  useEffect(() => {
    if (persistent || paused) {
      return undefined;
    }
    const handle = window.setTimeout(() => {
      onDismiss(id);
    }, UI_CONFIG.TOAST_DURATION_MS);
    return () => {
      window.clearTimeout(handle);
    };
  }, [persistent, paused, id, onDismiss]);

  return (
    <div
      role={toast.severity === 'error' ? 'alert' : undefined}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      onFocus={() => setFocused(true)}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
          setFocused(false);
        }
      }}
      className={`tf-card flex items-center gap-2.5 border-l-4 px-4 py-2.5 text-xs font-medium text-tf-primary shadow-xl ${
        toast.severity === 'error' ? 'border-l-tf-red' : 'border-l-tf-accent'
      }`}
    >
      {toast.severity === 'error' ? (
        <AlertTriangle className="h-4 w-4 text-tf-red" />
      ) : (
        <CheckCircle2 className="h-4 w-4 text-tf-accent" />
      )}
      <span>{toast.message}</span>
      {toast.actionLabel && toast.onAction && (
        <button
          type="button"
          onClick={() => {
            toast.onAction?.();
            onDismiss(toast.id);
          }}
          className="ml-1 rounded-tf-sm bg-tf-accent/20 px-2 py-0.5 text-[11px] font-bold text-tf-primary transition hover:bg-tf-accent/30"
        >
          {toast.actionLabel}
        </button>
      )}
      {persistent && (
        <button
          type="button"
          onClick={() => onDismiss(toast.id)}
          aria-label={t('app.toast.dismiss')}
          className="ml-1 rounded-tf-sm p-0.5 text-tf-secondary hover:bg-tf-surface-alt hover:text-tf-primary"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  );
};

export const ToastStack: React.FC<ToastStackProps> = ({ toasts, onDismiss }) => {
  const onDismissRef = useRef(onDismiss);
  onDismissRef.current = onDismiss;
  const stableDismiss = React.useCallback((id: string) => {
    onDismissRef.current(id);
  }, []);

  const polite = toasts.filter((toast) => toast.severity !== 'error');
  const alerts = toasts.filter((toast) => toast.severity === 'error');

  // The polite live region is always mounted so assistive technology registers it
  // before the first message is inserted (a region added with its content is often skipped).
  // Error toasts carry role="alert" and live outside it, so they are announced only once.
  return (
    <div className="fixed bottom-12 right-6 z-50 flex flex-col">
      <div role="status" aria-live="polite" className="flex flex-col gap-2">
        {polite.map((toast) => (
          <ToastItem key={toast.id} toast={toast} onDismiss={stableDismiss} />
        ))}
      </div>
      {alerts.length > 0 && (
        <div className="mt-2 flex flex-col gap-2">
          {alerts.map((toast) => (
            <ToastItem key={toast.id} toast={toast} onDismiss={stableDismiss} />
          ))}
        </div>
      )}
    </div>
  );
};
