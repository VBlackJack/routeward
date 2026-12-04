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

import React, { useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { Upload } from 'lucide-react';
import { ModalContainer } from './ModalContainer';

interface FoxyProxyImportModalProps {
  foxyModalTitleId: string;
  setShowFoxyProxyModal: (show: boolean) => void;
  foxyJsonText: string;
  setFoxyJsonText: (value: string) => void;
  foxyProcessFilter: string;
  setFoxyProcessFilter: (value: string) => void;
  foxySubmitting: boolean;
  handleSubmitFoxyProxy: (e: React.FormEvent) => Promise<void>;
}

/** FoxyProxy JSON import modal of the Expert rules page. */
export const FoxyProxyImportModal: React.FC<FoxyProxyImportModalProps> = ({
  foxyModalTitleId,
  setShowFoxyProxyModal,
  foxyJsonText,
  setFoxyJsonText,
  foxyProcessFilter,
  setFoxyProcessFilter,
  foxySubmitting,
  handleSubmitFoxyProxy
}) => {
  const { t } = useTranslation();
  const foxyFileInputRef = useRef<HTMLInputElement | null>(null);

  return (
    <ModalContainer
      labelledBy={foxyModalTitleId}
      onClose={() => setShowFoxyProxyModal(false)}
      backdropClassName="bg-black/70 p-4"
    >
      <form
        onSubmit={(e) => {
          void handleSubmitFoxyProxy(e);
        }}
        className="tf-card w-full max-w-lg space-y-4 p-6"
      >
        <div className="flex items-start justify-between gap-2">
          <div>
            <h3
              id={foxyModalTitleId}
              className="text-base font-bold text-tf-primary"
            >
              {t('rules.modal.foxyproxy.title')}
            </h3>
            <p className="mt-1 text-xs text-tf-secondary">
              {t('rules.modal.foxyproxy.subtitle')}
            </p>
          </div>
          <input name="foxyproxy-file"
            ref={foxyFileInputRef}
            type="file"
            accept="application/json,.json"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) {
                const reader = new FileReader();
                reader.onload = () => {
                  if (typeof reader.result === 'string') {
                    setFoxyJsonText(reader.result);
                  }
                };
                reader.readAsText(file);
              }
              e.target.value = '';
            }}
          />
          <button
            type="button"
            onClick={() => foxyFileInputRef.current?.click()}
            className="tf-surface-alt flex shrink-0 items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-tf-cyan hover:border-tf-cyan"
          >
            <Upload className="h-3.5 w-3.5" />
            {t('rules.modal.foxyproxy.load_file')}
          </button>
        </div>

        <div>
          <label
            htmlFor="foxyproxy-process-filter"
            className="block text-xs text-tf-secondary"
          >
            {t('rules.modal.foxyproxy.process_label')}
          </label>
          <input
            id="foxyproxy-process-filter"
            type="text"
            value={foxyProcessFilter}
            onChange={(e) => setFoxyProcessFilter(e.target.value)}
            placeholder={t('rules.modal.foxyproxy.process_placeholder')}
            className="tf-input mt-1 w-full px-3 py-1.5 text-sm font-mono"
          />
        </div>

        <textarea name="foxyproxy-json"
          rows={6}
          required
          aria-label={t('rules.modal.foxyproxy.title')}
          value={foxyJsonText}
          onChange={(e) => setFoxyJsonText(e.target.value)}
          placeholder={t('rules.modal.foxyproxy.json_placeholder')}
          className="tf-input w-full p-3 font-mono text-xs"
        />

        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={() => setShowFoxyProxyModal(false)}
            className="tf-surface-alt px-4 py-1.5 text-xs text-tf-secondary"
          >
            {t('rules.modal.foxyproxy.cancel')}
          </button>
          <button
            type="submit"
            disabled={foxySubmitting}
            className="tf-btn-accent px-4 py-1.5 text-xs disabled:opacity-60"
          >
            {t('rules.modal.foxyproxy.submit')}
          </button>
        </div>
      </form>
    </ModalContainer>
  );
};
