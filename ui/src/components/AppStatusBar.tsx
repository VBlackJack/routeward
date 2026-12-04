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
import { ShieldAlert } from 'lucide-react';

interface AppStatusBarProps {
  isEngineRunning: boolean;
  relayTcpEndpoint: string;
  fakeIpCidr: string;
  fakeIpCount: number;
  killSwitchEnabled: boolean;
  paletteDisplayName: string;
}

/** Technical status bar shown in Expert mode only (the gate stays in App). */
export const AppStatusBar: React.FC<AppStatusBarProps> = ({
  isEngineRunning,
  relayTcpEndpoint,
  fakeIpCidr,
  fakeIpCount,
  killSwitchEnabled,
  paletteDisplayName
}) => {
  const { t } = useTranslation();

  return (
    <footer className="border-t border-tf-border bg-tf-surface px-6 py-2 text-[11px] text-tf-secondary">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-4">
          <span className="flex items-center gap-1.5 font-mono">
            <span
              className={`h-2 w-2 rounded-full ${
                isEngineRunning ? 'bg-tf-green' : 'bg-tf-red'
              }`}
            />
            {t('app.statusbar.relay.label')}:{' '}
            <strong className="text-tf-primary">
              {relayTcpEndpoint}
            </strong>
          </span>
          <span className="font-mono">
            {t('app.statusbar.dns.label')}:{' '}
            <strong className="text-tf-cyan">
              {fakeIpCidr} ({fakeIpCount})
            </strong>
          </span>
          <span
            className={`flex items-center gap-1 font-semibold ${
              killSwitchEnabled
                ? 'text-tf-green'
                : 'text-tf-orange'
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            {killSwitchEnabled
              ? t('app.statusbar.killswitch.active')
              : t('app.statusbar.killswitch.inactive')}
          </span>
        </div>

        <div className="flex items-center gap-4">
          <span>{t('app.statusbar.shortcut.hint')}</span>
          <span className="font-mono text-tf-accent">
            ThemeForge • {paletteDisplayName}
          </span>
        </div>
      </div>
    </footer>
  );
};
