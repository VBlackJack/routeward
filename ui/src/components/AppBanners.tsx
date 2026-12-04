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
import { AlertTriangle, Power, RefreshCw, ShieldAlert } from 'lucide-react';
import { UI_CONFIG } from '../config/constants';
import { routewardClient } from '../services/ipc';
import { canStartDaemonFromUi } from '../services/platform';
import type { ExperienceMode } from './QuickSetupWizardModal';

interface DaemonDisconnectedBannerProps {
  experienceMode: ExperienceMode;
  osName: string;
  startingDaemon: boolean;
  onStart: () => Promise<void>;
}

interface NotElevatedBannerProps {
  osName: string;
  startingDaemon: boolean;
  onStartDaemon: () => Promise<boolean>;
}

interface AutoStartErrorBannerProps {
  errorKey: string;
  togglingEngine: boolean;
  onRetry: () => Promise<boolean>;
}

interface ServiceNoticeBannerProps {
  onDismiss: () => void;
}

interface ProxyOutageBannerProps {
  killSwitchEnabled: boolean;
  onPause: () => void;
  onCheckProxy: () => void;
  onDismiss: () => void;
}

export const DaemonDisconnectedBanner: React.FC<DaemonDisconnectedBannerProps> = ({
  experienceMode,
  osName,
  startingDaemon,
  onStart
}) => {
  const { t } = useTranslation();

  return (
    <div className="border-b border-tf-red/40 bg-tf-red/15 px-6 py-2.5">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 text-xs lg:flex-nowrap">
        <div className="flex items-center gap-2.5 lg:min-w-0 lg:flex-1">
          <AlertTriangle className="h-4 w-4 shrink-0 text-tf-red" />
          <div>
            <span className="font-bold text-tf-red">
              {experienceMode === 'simple'
                ? t('app.daemon_banner.simple_disconnected_title')
                : t('app.daemon_banner.disconnected_title')}
            </span>{' '}
            <span className="text-tf-primary">
              -{' '}
              {experienceMode === 'simple'
                ? osName === 'WINDOWS'
                  ? t('app.daemon_banner.simple_disconnected_desc')
                  : t('app.daemon_banner.simple_disconnected_non_windows')
                : t('app.daemon_banner.disconnected_desc')}
            </span>
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <span className="rounded bg-tf-red/20 px-2 py-0.5 font-mono text-[10px] font-bold uppercase text-tf-primary">
            {t('app.daemon_banner.reconnecting_badge')}
          </span>
          {canStartDaemonFromUi(osName) && (
            <button
              type="button"
              disabled={startingDaemon}
              onClick={() => {
                void onStart();
              }}
              className="tf-btn-accent flex items-center gap-1.5 px-3 py-1 text-xs disabled:opacity-60"
            >
              <Power className="h-3 w-3" />
              {startingDaemon
                ? t('app.daemon_banner.starting_button')
                : t('app.daemon_banner.start_button')}
            </button>
          )}
          <button
            type="button"
            onClick={() => {
              void routewardClient.fetchState();
            }}
            className="tf-surface-alt flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold text-tf-primary hover:border-tf-accent"
          >
            <RefreshCw className="h-3 w-3" />
            {t('app.daemon_banner.retry_button')}
          </button>
        </div>
      </div>
    </div>
  );
};

export const NotElevatedBanner: React.FC<NotElevatedBannerProps> = ({ osName, startingDaemon, onStartDaemon }) => {
  const { t } = useTranslation();

  return (
    <div className="border-b border-tf-orange/40 bg-tf-orange/15 px-6 py-2.5">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-2.5 text-xs">
        <ShieldAlert className="h-4 w-4 shrink-0 text-tf-orange" />
        <div className="min-w-0 flex-1">
          <span className="font-bold text-tf-orange">
            {t('app.daemon_banner.not_elevated_title')}
          </span>{' '}
          <span className="text-tf-primary">
            - {t('app.daemon_banner.not_elevated_desc')}
          </span>
        </div>
        {osName === 'WINDOWS' && (
          <button
            type="button"
            disabled={startingDaemon}
            onClick={() => {
              void onStartDaemon();
            }}
            className="tf-btn-accent flex items-center gap-1.5 px-3 py-1 text-xs disabled:opacity-60"
          >
            <Power className="h-3 w-3" />
            {startingDaemon
              ? t('app.daemon_banner.starting_button')
              : t('app.daemon_banner.not_elevated_button')}
          </button>
        )}
      </div>
    </div>
  );
};

export const AutoStartErrorBanner: React.FC<AutoStartErrorBannerProps> = ({ errorKey, togglingEngine, onRetry }) => {
  const { t } = useTranslation();

  return (
    <div
      role="alert"
      className="border-b border-tf-red/40 bg-tf-red/15 px-6 py-2.5"
    >
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-2.5">
          <AlertTriangle className="h-4 w-4 shrink-0 text-tf-red" />
          <div>
            <span className="font-bold text-tf-red">
              {t('app.auto_start_error.title')}
            </span>{' '}
            <span className="text-tf-primary">
              - {t(errorKey)}
            </span>
          </div>
        </div>
        <button
          type="button"
          disabled={togglingEngine}
          onClick={() => {
            void onRetry();
          }}
          className="tf-btn-accent px-3 py-1 text-xs disabled:opacity-60"
        >
          {t('app.auto_start_error.retry')}
        </button>
      </div>
    </div>
  );
};

export const ServiceNoticeBanner: React.FC<ServiceNoticeBannerProps> = ({ onDismiss }) => {
  const { t } = useTranslation();

  return (
    <div role="status" className="border-b border-tf-cyan/40 bg-tf-cyan/10 px-6 py-2.5">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 text-xs">
        <div>
          <span className="font-bold text-tf-cyan">
            {t('app.service_notice.title')}
          </span>{' '}
          <span className="text-tf-primary">
            - {t('app.service_notice.desc')}
          </span>
        </div>
        <button
          type="button"
          onClick={() => onDismiss()}
          className="tf-surface-alt px-3 py-1 text-xs font-semibold text-tf-primary hover:border-tf-accent"
        >
          {t('app.service_notice.dismiss')}
        </button>
      </div>
    </div>
  );
};

export const ProxyOutageBanner: React.FC<ProxyOutageBannerProps> = ({
  killSwitchEnabled,
  onPause,
  onCheckProxy,
  onDismiss
}) => {
  const { t } = useTranslation();

  return (
    <div
      role="alert"
      className="border-b border-tf-orange/50 bg-tf-orange/15 px-6 py-2.5"
    >
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 text-xs">
        <div className="flex items-center gap-2.5">
          <AlertTriangle className="h-4 w-4 shrink-0 text-tf-orange" />
          <div>
            <span className="font-bold text-tf-orange">
              {killSwitchEnabled
                ? t('app.outage_banner.title')
                : t('app.outage_banner.title_no_killswitch')}
            </span>{' '}
            <span className="text-tf-primary">
              -{' '}
              {killSwitchEnabled
                ? t('app.outage_banner.desc')
                : t('app.outage_banner.desc_no_killswitch')}
            </span>
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onPause}
            className="tf-btn-accent px-3 py-1 text-xs"
          >
            {t('app.outage_banner.pause_15m', {
              minutes: UI_CONFIG.OUTAGE_PAUSE_MINUTES
            })}
          </button>
          <button
            type="button"
            onClick={onCheckProxy}
            className="tf-surface-alt px-2.5 py-1 text-xs font-semibold text-tf-primary hover:border-tf-accent"
          >
            {t('app.outage_banner.check_proxy')}
          </button>
          <button
            type="button"
            onClick={onDismiss}
            className="rounded px-2 py-1 text-xs text-tf-secondary hover:text-tf-primary"
          >
            {t('app.outage_banner.dismiss')}
          </button>
        </div>
      </div>
    </div>
  );
};
