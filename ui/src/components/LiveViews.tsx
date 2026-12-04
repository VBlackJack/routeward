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

import React, { lazy } from 'react';
import {
  useRouteWardConnections,
  useRouteWardFakeIpCount,
  useRouteWardFakeIps,
  useRouteWardLogs,
  useRouteWardTelemetry
} from '../services/useRouteWardState';
import { DashboardView, DashboardViewProps } from './DashboardView';
import { ConnectionsView, ConnectionsViewProps } from './ConnectionsView';
import { SettingsView, SettingsViewProps } from './SettingsView';
import type { TroubleshootModalProps } from './TroubleshootModal';

const TroubleshootModal = lazy(() =>
  import('./TroubleshootModal').then((m) => ({
    default: m.TroubleshootModal
  }))
);

/*
 * Thin containers that own the high-frequency live slices (telemetry, connections, fake IPs,
 * logs). The root App does not subscribe to them, so a tick re-renders only the view that
 * actually displays the data.
 */

export const LiveDashboardView: React.FC<
  Omit<DashboardViewProps, 'telemetry' | 'dnsCount'>
> = (props) => {
  const telemetry = useRouteWardTelemetry();
  const dnsCount = useRouteWardFakeIpCount();
  return <DashboardView {...props} telemetry={telemetry} dnsCount={dnsCount} />;
};

export const LiveConnectionsView: React.FC<
  Omit<ConnectionsViewProps, 'connections'>
> = (props) => {
  const connections = useRouteWardConnections();
  return <ConnectionsView {...props} connections={connections} />;
};

export const LiveSettingsView: React.FC<
  Omit<SettingsViewProps, 'fakeIps' | 'logs'>
> = (props) => {
  const fakeIps = useRouteWardFakeIps();
  const logs = useRouteWardLogs();
  return <SettingsView {...props} fakeIps={fakeIps} logs={logs} />;
};

export const LiveTroubleshootModal: React.FC<
  Omit<TroubleshootModalProps, 'connections'>
> = (props) => {
  const connections = useRouteWardConnections();
  return <TroubleshootModal {...props} connections={connections} />;
};
