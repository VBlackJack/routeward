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

import React from 'react';
import { useTranslation } from 'react-i18next';
import { Sparkles } from 'lucide-react';
import { SYSTEM_CONSTANTS } from '../config/constants';

interface RulePresetGalleryProps {
  handleApplyPreset: (
    preset: (typeof SYSTEM_CONSTANTS.rulePresets)[number]
  ) => void;
}

/** One-click rule templates shown in the Expert rules header. */
export const RulePresetGallery: React.FC<RulePresetGalleryProps> = ({
  handleApplyPreset
}) => {
  const { t } = useTranslation();

  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
      {SYSTEM_CONSTANTS.rulePresets.map((preset) => (
        <button
          key={preset.id}
          onClick={() => handleApplyPreset(preset)}
          className="tf-card flex flex-col justify-between p-4 text-left transition hover:border-tf-accent"
        >
          <div>
            <div className="flex items-center justify-between">
              <Sparkles className="h-4 w-4 text-tf-accent" />
              <span className="rounded bg-tf-surface-alt px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-tf-primary">
                #{preset.priority} • {preset.suggestedActionType}
              </span>
            </div>
            <div className="mt-2 text-xs font-bold text-tf-primary">
              {t(`${preset.i18nKey}.name`)}
            </div>
            <p className="mt-1 text-[11px] text-tf-secondary">
              {t(`${preset.i18nKey}.desc`)}
            </p>
          </div>
          <div className="mt-3 text-[11px] font-semibold text-tf-accent">
            + {t('rules.header.add_button')}
          </div>
        </button>
      ))}
    </div>
  );
};
