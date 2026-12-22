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
import { BookOpen, Power, Sparkles, Terminal, Wand2 } from 'lucide-react';
import type { ExperienceMode } from './QuickSetupWizardModal';
import type { NavTabId } from './CommandPaletteModal';
import { RouteWardLogo } from './RouteWardLogo';
import type { ProtectionHealth } from '../services/protectionHealth';

interface AppHeaderProps {
  experienceMode: ExperienceMode;
  activeTab: NavTabId;
  daemonConnected: boolean;
  togglingEngine: boolean;
  isEngineRunning: boolean;
  healthTone: ProtectionHealth['tone'];
  statusPillText: string;
  onSetExperienceMode: (mode: ExperienceMode) => void;
  onOpenWizard: () => void;
  onOpenGlossary: () => void;
  onToggleEngine: () => void;
}

const statusToneClasses = (tone: ProtectionHealth['tone']) => {
  const pillClass =
    tone === 'ok'
      ? 'bg-tf-green/15 text-tf-green border-tf-green/40'
      : tone === 'info'
        ? 'bg-tf-cyan/10 text-tf-cyan border-tf-cyan/40'
      : tone === 'warn'
        ? 'bg-tf-orange/15 text-tf-orange border-tf-orange/40'
        : 'bg-tf-red/15 text-tf-primary border-tf-red/40';
  const dotClass =
    tone === 'ok'
      ? 'bg-tf-green'
      : tone === 'info'
        ? 'bg-tf-cyan'
      : tone === 'warn'
        ? 'bg-tf-orange'
        : 'bg-tf-red';
  return { pillClass, dotClass };
};

export const AppHeader: React.FC<AppHeaderProps> = ({
  experienceMode,
  activeTab,
  daemonConnected,
  togglingEngine,
  isEngineRunning,
  healthTone,
  statusPillText,
  onSetExperienceMode,
  onOpenWizard,
  onOpenGlossary,
  onToggleEngine
}) => {
  const { t } = useTranslation();
  const { pillClass, dotClass } = statusToneClasses(healthTone);

  return (
    <header className="border-b border-tf-border bg-tf-surface px-6 py-3">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <RouteWardLogo size="md" />
          <div>
            <div className="flex items-center gap-2.5">
              <h1 className="text-base font-bold leading-tight text-tf-primary">
                {t('app.header.brand.title')}
              </h1>
              <span
                className={`flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-bold ${pillClass}`}
              >
                <span className={`h-1.5 w-1.5 rounded-full ${dotClass}`} />
                {statusPillText}
              </span>
            </div>
            {experienceMode === 'expert' && (
              <p className="text-xs text-tf-secondary">
                {t('app.header.brand.subtitle')}
              </p>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Simple / Advanced Experience Mode Switcher */}
          <div
            className="flex items-center rounded-tf-md border border-tf-border bg-tf-bg p-0.5"
            title={t('app.experience_mode.tooltip')}
          >
            <button
              type="button"
              aria-pressed={experienceMode === 'simple'}
              onClick={() => onSetExperienceMode('simple')}
              className={`flex items-center gap-1 rounded-tf-sm px-2.5 py-1 text-xs font-bold transition ${
                experienceMode === 'simple'
                  ? 'bg-tf-green text-tf-bg'
                  : 'text-tf-secondary hover:text-tf-primary'
              }`}
            >
              <Sparkles className="h-3 w-3" />
              <span>{t('app.experience_mode.simple')}</span>
            </button>
            <button
              type="button"
              aria-pressed={experienceMode === 'expert'}
              onClick={() => onSetExperienceMode('expert')}
              className={`flex items-center gap-1 rounded-tf-sm px-2.5 py-1 text-xs font-bold transition ${
                experienceMode === 'expert'
                  ? 'bg-tf-cyan text-tf-bg'
                  : 'text-tf-secondary hover:text-tf-primary'
              }`}
            >
              <Terminal className="h-3 w-3" />
              <span>{t('app.experience_mode.expert')}</span>
            </button>
          </div>

          {/* Quick Setup Button */}
          <button
            type="button"
            onClick={onOpenWizard}
            className="tf-surface-alt flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-tf-primary hover:border-tf-accent"
          >
            <Wand2 className="h-3.5 w-3.5" />
            <span>{t('app.help.wizard_button')}</span>
          </button>

          {experienceMode === 'simple' && (
            <button
              type="button"
              onClick={onOpenGlossary}
              className="tf-surface-alt flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-tf-secondary hover:border-tf-accent hover:text-tf-primary"
            >
              <BookOpen className="h-3.5 w-3.5 text-tf-accent" />
              <span>{t('app.help.glossary_button')}</span>
            </button>
          )}

          {/* Primary Enable / Pause Protection CTA (hidden on Simple Home where hero CTA leads) */}
          {!(experienceMode === 'simple' && activeTab === 'home') && (
            <button
              type="button"
              disabled={!daemonConnected || togglingEngine}
              onClick={onToggleEngine}
              className={`flex items-center gap-2 rounded-tf-md px-3.5 py-1.5 text-xs font-bold transition disabled:cursor-not-allowed disabled:opacity-50 ${
                isEngineRunning
                  ? 'border border-tf-orange bg-tf-orange/15 text-tf-orange hover:bg-tf-orange/25'
                  : 'bg-tf-green text-tf-bg hover:opacity-90'
              }`}
            >
              <Power className="h-3.5 w-3.5" />
              {isEngineRunning
                ? t('app.header.engine.pause')
                : t('app.header.engine.start')}
            </button>
          )}
        </div>
      </div>
    </header>
  );
};
