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

import { useEffect, useRef } from 'react';
import type { Dispatch, SetStateAction } from 'react';
import type { NavTabId } from '../components/CommandPaletteModal';
import { isAnyModalOpen } from '../components/ModalContainer';

interface UseGlobalShortcutsParams {
  showCommandPalette: boolean;
  setShowCommandPalette: Dispatch<SetStateAction<boolean>>;
  setActiveTab: Dispatch<SetStateAction<NavTabId>>;
}

/** Ctrl/Cmd+K toggles the command palette; Alt+1..5 switches tab. */
export const useGlobalShortcuts = (params: UseGlobalShortcutsParams) => {
  const { showCommandPalette, setShowCommandPalette, setActiveTab } = params;
  const showCommandPaletteRef = useRef(showCommandPalette);
  showCommandPaletteRef.current = showCommandPalette;

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (isAnyModalOpen() && !showCommandPaletteRef.current) {
          return;
        }
        setShowCommandPalette((prev) => !prev);
      } else if (e.altKey) {
        const map: Record<string, NavTabId> = {
          '1': 'home',
          '2': 'apps',
          '3': 'proxy',
          '4': 'activity',
          '5': 'settings'
        };
        if (map[e.key]) {
          e.preventDefault();
          setActiveTab(map[e.key]);
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);
};
