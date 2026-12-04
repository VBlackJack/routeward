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
  return (
    existing.protocol !== next.protocol ||
    existing.host !== next.host ||
    existing.port !== next.port ||
    existing.tls !== next.tls ||
    Boolean(existing.tlsSkipVerify) !== next.tlsSkipVerify ||
    (existing.sni ?? null) !== next.sni ||
    (existing.auth.username ?? '') !== next.username
  );
}
