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
import type { FormEvent } from 'react';
import type { FoxyProxyImportResult } from '../types/routeward';
import { routewardClient } from './ipc';

interface UseFoxyProxyImportParams {
  onImportFoxyProxy?: (
    jsonText: string,
    processPatterns: string[]
  ) => Promise<FoxyProxyImportResult | null>;
}

/** State and submit handler of the FoxyProxy JSON import modal. */
export const useFoxyProxyImport = (params: UseFoxyProxyImportParams) => {
  const { onImportFoxyProxy } = params;

  // FoxyProxy import modal state
  const [showFoxyProxyModal, setShowFoxyProxyModal] = useState(false);
  const [foxyJsonText, setFoxyJsonText] = useState('');
  const [foxyProcessFilter, setFoxyProcessFilter] = useState('msedge.exe');
  const [foxySubmitting, setFoxySubmitting] = useState(false);

  const handleSubmitFoxyProxy = async (e: FormEvent) => {
    e.preventDefault();
    if (!foxyJsonText.trim() || foxySubmitting) return;
    setFoxySubmitting(true);
    try {
      const procs = foxyProcessFilter
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const importer =
        onImportFoxyProxy ??
        ((json: string, patterns: string[]) =>
          routewardClient.importFoxyProxyJson(json, patterns));
      const res = await importer(foxyJsonText, procs);
      if (res) {
        setFoxyJsonText('');
        setShowFoxyProxyModal(false);
      }
    } finally {
      setFoxySubmitting(false);
    }
  };

  return {
    showFoxyProxyModal,
    setShowFoxyProxyModal,
    foxyJsonText,
    setFoxyJsonText,
    foxyProcessFilter,
    setFoxyProcessFilter,
    foxySubmitting,
    handleSubmitFoxyProxy
  };
};
