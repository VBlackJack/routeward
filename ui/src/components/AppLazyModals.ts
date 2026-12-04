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

import { lazy } from 'react';

export const ThemeForgeModal = lazy(() =>
  import('./ThemeForgeModal').then((m) => ({
    default: m.ThemeForgeModal
  }))
);
export const ProcessLauncherModal = lazy(() =>
  import('./ProcessLauncherModal').then((m) => ({
    default: m.ProcessLauncherModal
  }))
);
export const QuickSetupWizardModal = lazy(() =>
  import('./QuickSetupWizardModal').then((m) => ({
    default: m.QuickSetupWizardModal
  }))
);
export const GlossaryModal = lazy(() =>
  import('./GlossaryModal').then((m) => ({
    default: m.GlossaryModal
  }))
);
export const DiagnosticExportModal = lazy(() =>
  import('./DiagnosticExportModal').then((m) => ({
    default: m.DiagnosticExportModal
  }))
);
