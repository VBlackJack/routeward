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

import React, { useId } from 'react';
import { useTranslation } from 'react-i18next';
import type { RouteChoiceState, RouteChoiceValue } from '../services/routeChoice';

interface RouteChoiceProps {
  /** Name of the app or category the choice is about, for screen readers. */
  appName: string;
  state: RouteChoiceState;
  labels: Record<RouteChoiceValue, string>;
  onChoose: (choice: RouteChoiceValue) => void;
}

const CHOICES: readonly RouteChoiceValue[] = ['proxy', 'direct', 'block'];

const SELECTED_STYLES: Record<RouteChoiceValue, string> = {
  proxy: 'bg-tf-accent text-tf-bg',
  direct: 'bg-tf-cyan text-tf-bg',
  block: 'bg-tf-red text-tf-bg'
};

/** Lighter form of the selection, for a choice the user did not make. */
const DEFAULT_STYLES: Record<RouteChoiceValue, string> = {
  proxy: 'border-tf-accent text-tf-primary',
  direct: 'border-tf-cyan text-tf-primary',
  block: 'border-tf-red text-tf-primary'
};

/** Segmented control of the three ways an app can connect. */
export const RouteChoice: React.FC<RouteChoiceProps> = ({
  appName,
  state,
  labels,
  onChoose
}) => {
  const { t } = useTranslation();
  const noteId = useId();
  const hasNote = state.byDefault || state.mixed;

  return (
    <div className="max-w-full space-y-1">
      <div
        role="group"
        aria-label={t('rules.route_choice.group_label', { app: appName })}
        aria-describedby={hasNote ? noteId : undefined}
        className="flex flex-wrap gap-0.5 rounded-tf-md border border-tf-border bg-tf-bg p-0.5"
      >
        {CHOICES.map((choice) => (
          <button
            key={choice}
            type="button"
            aria-pressed={state.selected === choice}
            onClick={() => onChoose(choice)}
            className={`flex-1 whitespace-nowrap rounded-tf-sm border px-2.5 py-1.5 text-xs font-bold transition ${
              state.selected !== choice
                ? 'border-transparent text-tf-secondary hover:bg-tf-surface-alt hover:text-tf-primary'
                : state.byDefault
                  ? DEFAULT_STYLES[choice]
                  : `border-transparent ${SELECTED_STYLES[choice]}`
            }`}
          >
            {labels[choice]}
          </button>
        ))}
      </div>
      {hasNote && (
        <div id={noteId} className="text-xs text-tf-secondary">
          {state.mixed
            ? t('rules.route_choice.mixed')
            : t('rules.route_choice.by_default')}
        </div>
      )}
    </div>
  );
};
