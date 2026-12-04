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
import { Activity, Home, Server, Settings, Shield } from 'lucide-react';
import { UI_CONFIG } from '../config/constants';
import type { NavTabId } from './CommandPaletteModal';

interface AppTabBarProps {
  activeTab: NavTabId;
  onSelectTab: (tab: NavTabId) => void;
}

const NAV_ITEMS: Array<{
  id: NavTabId;
  icon: React.FC<{ className?: string }>;
}> = [
  { id: 'home', icon: Home },
  { id: 'apps', icon: Shield },
  { id: 'proxy', icon: Server },
  { id: 'activity', icon: Activity },
  { id: 'settings', icon: Settings }
];

export const AppTabBar: React.FC<AppTabBarProps> = ({
  activeTab,
  onSelectTab
}) => {
  const { t } = useTranslation();
  const tabRefs = useRef<Partial<Record<NavTabId, HTMLButtonElement | null>>>({});

  return (
    <nav className="border-b border-tf-border bg-tf-surface/60 px-6">
      <div
        role="tablist"
        aria-label={t('app.nav.tablist_label')}
        className="mx-auto flex max-w-7xl gap-1 overflow-x-auto"
      >
        {NAV_ITEMS.map(({ id, icon: Icon }, idx) => {
          const active = activeTab === id;
          return (
            <button
              key={id}
              ref={(el) => {
                tabRefs.current[id] = el;
              }}
              type="button"
              id={`${UI_CONFIG.NAV_TAB_ID_PREFIX}${id}`}
              role="tab"
              aria-selected={active}
              aria-controls={UI_CONFIG.NAV_TABPANEL_ID}
              tabIndex={active ? 0 : -1}
              onClick={() => onSelectTab(id)}
              onKeyDown={(e) => {
                let targetIdx: number | null = null;
                if (e.key === 'ArrowRight') {
                  targetIdx = (idx + 1) % NAV_ITEMS.length;
                } else if (e.key === 'ArrowLeft') {
                  targetIdx = (idx - 1 + NAV_ITEMS.length) % NAV_ITEMS.length;
                } else if (e.key === 'Home') {
                  targetIdx = 0;
                } else if (e.key === 'End') {
                  targetIdx = NAV_ITEMS.length - 1;
                }
                if (targetIdx !== null) {
                  e.preventDefault();
                  const nextId = NAV_ITEMS[targetIdx].id;
                  onSelectTab(nextId);
                  tabRefs.current[nextId]?.focus();
                }
              }}
              className={`flex items-center gap-2 border-b-2 px-4 py-3 text-xs font-semibold transition ${
                active
                  ? 'border-tf-accent text-tf-accent'
                  : 'border-transparent text-tf-secondary hover:text-tf-primary'
              }`}
            >
              <Icon className="h-4 w-4" />
              <span>{t(`app.nav.${id}.tab`)}</span>
            </button>
          );
        })}
      </div>
    </nav>
  );
};
