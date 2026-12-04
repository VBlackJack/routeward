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

import { useRef, useState } from 'react';
import type { DragEvent } from 'react';

interface UseFileDropParams {
  handleDroppedFile: (file: File) => void;
}

/** Tracks a file dragged over the window and hands a dropped file to the caller. */
export const useFileDrop = (params: UseFileDropParams) => {
  const { handleDroppedFile } = params;
  const [draggingFile, setDraggingFile] = useState(false);
  const dragDepthRef = useRef(0);

  const dropZoneHandlers = {
    onDragEnter: (e: DragEvent<HTMLDivElement>) => {
      if (e.dataTransfer?.types?.includes('Files')) {
        e.preventDefault();
        dragDepthRef.current += 1;
        setDraggingFile(true);
      }
    },
    onDragOver: (e: DragEvent<HTMLDivElement>) => {
      if (e.dataTransfer?.types?.includes('Files')) {
        e.preventDefault();
      }
    },
    onDragLeave: (e: DragEvent<HTMLDivElement>) => {
      if (e.dataTransfer?.types?.includes('Files')) {
        e.preventDefault();
        dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
        if (dragDepthRef.current === 0) {
          setDraggingFile(false);
        }
      }
    },
    onDrop: (e: DragEvent<HTMLDivElement>) => {
      e.preventDefault();
      dragDepthRef.current = 0;
      setDraggingFile(false);
      const dropped = e.dataTransfer?.files?.[0];
      if (dropped) {
        handleDroppedFile(dropped);
      }
    }
  };

  return { draggingFile, dropZoneHandlers };
};
