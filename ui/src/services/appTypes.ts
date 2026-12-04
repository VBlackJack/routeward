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

import type { useTranslation } from 'react-i18next';
import type { ToastNotification } from '../types/routeward';

type TranslationHook = ReturnType<typeof useTranslation>;

/** Translation function handed down from the single useTranslation call of App. */
export type AppTranslate = TranslationHook['t'];

/** i18n instance handed down from the single useTranslation call of App. */
export type AppI18n = TranslationHook['i18n'];

/** Optional action button shown on a toast (for example "Undo"). */
export interface ToastAction {
  label: string;
  onAction: () => void;
}

export type PushToast = (
  message: string,
  severity?: ToastNotification['severity'],
  action?: ToastAction
) => void;

export type PushErrorToast = (err: unknown, fallbackKey?: string) => void;

export type RunMutation = <T>(
  operation: () => Promise<T>,
  onSuccess?: (result: T) => void,
  fallbackKey?: string
) => void;
