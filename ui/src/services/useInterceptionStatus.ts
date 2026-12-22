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

import { useEffect, useRef, useState } from 'react';
import { UI_CONFIG } from '../config/constants';
import type { SystemDiagnostics } from '../types/routeward';
import { isInterceptionStopped, isModeRestartPending } from './protectionHealth';

/**
 * Tells a pending restart and a lasting loss of interception apart from the passing states a
 * toggle goes through.
 */
export function useInterceptionStatus(diagnostics: SystemDiagnostics, busy: boolean) {
  // The daemon reports the chosen mode, not the running one: remember how the engine started.
  const startedAsRelayOnly = useRef(false);
  if (!diagnostics.running || diagnostics.interceptionActive === true) {
    startedAsRelayOnly.current = false;
  } else if (
    diagnostics.interceptionMode === 'relay' &&
    diagnostics.interceptionActive === false
  ) {
    startedAsRelayOnly.current = true;
  }
  const restartPending = isModeRestartPending(diagnostics, startedAsRelayOnly.current);
  const suspect = !busy && !restartPending && isInterceptionStopped(diagnostics);
  const [lasted, setLasted] = useState(false);
  useEffect(() => {
    if (!suspect) {
      setLasted(false);
      return undefined;
    }
    const timer = window.setTimeout(
      () => setLasted(true),
      UI_CONFIG.INTERCEPTION_STOPPED_GRACE_MS
    );
    return () => window.clearTimeout(timer);
  }, [suspect]);
  return { restartPending, reportInterceptionStopped: suspect && lasted };
}
