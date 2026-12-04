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

import { ProxyNode } from '../types/routeward';

/** The fields of a proxy form that decide where its stored password may be sent. */
export interface ProxyEndpointFields {
  protocol: ProxyNode['protocol'];
  host: string;
  port: number;
  tls: boolean;
  tlsSkipVerify: boolean;
  sni: string | null;
  username: string;
}

function normalizeSni(value: string | null | undefined): string | null {
  const trimmed = (value ?? '').trim().toLowerCase();
  return trimmed === '' ? null : trimmed;
}

/** The SNI the daemon actually presents: only with TLS, falling back to the host. */
function effectiveSni(fields: {
  tls: boolean;
  sni?: string | null;
  host: string;
}): string | null {
  if (!fields.tls) {
    return null;
  }
  return normalizeSni(fields.sni) ?? normalizeSni(fields.host);
}

/**
 * True when an edit moves a proxy that has a stored password to another endpoint or identity.
 * The daemon drops the stored password in that case, so the person must type it again.
 */
export function storedPasswordNeedsReentry(
  existing: ProxyNode | undefined,
  next: ProxyEndpointFields
): boolean {
  if (!existing || !existing.auth?.hasPassword) {
    return false;
  }
  // Clearing the username removes the credentials, so there is no password left to protect.
  if (next.username === '') {
    return false;
  }
  return (
    existing.protocol !== next.protocol ||
    existing.host !== next.host ||
    existing.port !== next.port ||
    existing.tls !== next.tls ||
    Boolean(existing.tlsSkipVerify) !== next.tlsSkipVerify ||
    effectiveSni(existing) !== effectiveSni(next) ||
    (existing.auth.username ?? '') !== next.username
  );
}
