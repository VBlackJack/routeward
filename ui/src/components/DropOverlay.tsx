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

/** Full-window hint shown while a file is dragged over the app. */
export const DropOverlay: React.FC = () => {
  const { t } = useTranslation();

  return (
    <div className="pointer-events-none fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-6 backdrop-blur-sm">
      <div className="tf-card flex max-w-md flex-col items-center gap-2 border-2 border-dashed border-tf-accent p-8 text-center shadow-2xl">
        <Sparkles className="h-8 w-8 text-tf-accent" />
        <div className="text-base font-bold text-tf-primary">
          {t('app.dropzone.title')}
        </div>
        <p className="text-xs text-tf-secondary">
          {t('app.dropzone.subtitle')}
        </p>
      </div>
    </div>
  );
};
