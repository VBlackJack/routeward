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

import type { TrackedConnection } from '../types/routeward';
import { isUnidentifiedProgram } from './programIdentity';

const IPV4_PATTERN = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV4_HOST_PREFIX_LENGTH = 32;
const IPV6_HOST_PREFIX_LENGTH = 128;
/** IPv6 ranges that stay on this machine or this network: loopback, unique local, link local. */
const LOCAL_IPV6_PATTERN = /^(::1$|f[cd][0-9a-f]{2}:|fe[89ab][0-9a-f]:|ff02:)/;
const LOCAL_NAME_PATTERN = /^localhost$|\.(local|lan)$/;

/** Removes the brackets and the zone index an IPv6 address may carry. */
function normalizeAddress(value: string): string {
  return value.trim().replace(/^\[|\]$/g, '').replace(/%.*$/, '');
}

export function isIpAddress(value: string): boolean {
  const address = normalizeAddress(value);
  return IPV4_PATTERN.test(address) || address.includes(':');
}

/** Rule criteria of one destination: an address is matched as a range, a name as a domain. */
export function destinationCriteria(destination: string): {
  domainPatterns: string[];
  ipCidrs: string[];
} {
  if (!isIpAddress(destination)) {
    return { domainPatterns: [destination], ipCidrs: [] };
  }
  const address = normalizeAddress(destination);
  const prefix = address.includes(':')
    ? IPV6_HOST_PREFIX_LENGTH
    : IPV4_HOST_PREFIX_LENGTH;
  return { domainPatterns: [], ipCidrs: [`${address}/${prefix}`] };
}

const IPV4_BITS = 32;

function ipv4Number(address: string): number | null {
  const match = IPV4_PATTERN.exec(address);
  return match
    ? match.slice(1).reduce((total, part) => total * 256 + Number(part), 0)
    : null;
}

/**
 * True when `value` is a real network address: an IP address outside the Fake-IP range. With an
 * unreadable range nothing is claimed.
 */
export function isRealAddress(value: string, fakeIpCidr: string): boolean {
  const [network, prefix] = fakeIpCidr.split('/');
  const base = ipv4Number(network);
  if (!isIpAddress(value) || base === null || !prefix) {
    return false;
  }
  const address = ipv4Number(normalizeAddress(value));
  const size = 2 ** (IPV4_BITS - Number(prefix));
  return address === null || Math.floor(address / size) !== Math.floor(base / size);
}

/**
 * What a rule or a label should name for a connection. An unidentified program is judged on the
 * address it really reached; the domain only stands in for a Fake-IP address.
 */
export function connectionDestination(
  conn: Pick<
    TrackedConnection,
    'processName' | 'processPath' | 'targetHost' | 'resolvedDomain'
  >,
  fakeIpCidr: string
): string {
  if (
    isUnidentifiedProgram(conn.processName, conn.processPath) &&
    isRealAddress(conn.targetHost, fakeIpCidr)
  ) {
    return conn.targetHost;
  }
  return conn.resolvedDomain || conn.targetHost;
}

/** True for a destination on this machine or the local network. Anything unsure counts as public. */
export function isLocalDestination(destination: string): boolean {
  const address = normalizeAddress(destination).toLowerCase();
  const ipv4 = IPV4_PATTERN.exec(address);
  if (ipv4) {
    const [a, b, c, d] = ipv4.slice(1).map(Number);
    return (
      a === 10 ||
      a === 127 ||
      a === 239 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254) ||
      (a === 224 && b === 0 && c === 0) ||
      (a === 255 && b === 255 && c === 255 && d === 255)
    );
  }
  return address.includes(':')
    ? LOCAL_IPV6_PATTERN.test(address)
    : LOCAL_NAME_PATTERN.test(address);
}
