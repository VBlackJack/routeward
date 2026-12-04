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
import { FolderSearch } from 'lucide-react';
import { normalizeDomainPatterns, normalizeProcessList } from '../services/domain';
import { mergeCommaPattern, splitList } from '../services/ruleForm';
import type { useRuleEditor } from '../services/useRuleEditor';
import type { useSystemAppsPicker } from '../services/useSystemAppsPicker';
import type {
  ProxyChain,
  ProxyNode,
  RuleAction,
  TransportProtocol
} from '../types/routeward';
import { ModalContainer } from './ModalContainer';
import type { ExperienceMode } from './QuickSetupWizardModal';

interface RuleEditorModalProps {
  addRuleModalTitleId: string;
  formId: string;
  experienceMode: ExperienceMode;
  windows: boolean;
  hasEnabledProxy: boolean;
  primaryEnabledProxyId: string;
  enabledChains: ProxyChain[];
  enabledProxies: ProxyNode[];
  onMissingProxy?: () => void;
  editor: ReturnType<typeof useRuleEditor>;
  picker: ReturnType<typeof useSystemAppsPicker>;
}

/** Add / edit rule modal, in its Simple and Advanced forms. */
export const RuleEditorModal: React.FC<RuleEditorModalProps> = ({
  addRuleModalTitleId,
  formId,
  experienceMode,
  windows,
  hasEnabledProxy,
  primaryEnabledProxyId,
  enabledChains,
  enabledProxies,
  onMissingProxy,
  editor,
  picker
}) => {
  const { t } = useTranslation();
  const {
    editingRuleId,
    editingRequiresAdvanced,
    showAdvancedFields,
    setShowAdvancedFields,
    formError,
    setFormError,
    simpleTargetType,
    setSimpleTargetType,
    simpleTargetValue,
    setSimpleTargetValue,
    simpleOptionalDomains,
    setSimpleOptionalDomains,
    simpleOptionalApps,
    setSimpleOptionalApps,
    ruleName,
    setRuleName,
    priority,
    setPriority,
    processesText,
    setProcessesText,
    domainsText,
    setDomainsText,
    cidrsText,
    setCidrsText,
    portsText,
    setPortsText,
    protocol,
    setProtocol,
    actionType,
    setActionType,
    actionTargetId,
    setActionTargetId,
    handleCreateRule,
    closeRuleModal,
    appendProcessPattern,
    handleShowAdvancedFields
  } = editor;
  const {
    showAppPicker,
    loadingApps,
    systemApps,
    detectedAppsLoaded,
    loadSystemApps
  } = picker;

  return (
    <ModalContainer
      labelledBy={addRuleModalTitleId}
      onClose={closeRuleModal}
    >
      <form
        onSubmit={handleCreateRule}
        className="tf-card w-full max-w-lg space-y-3.5 p-6"
      >
        <h3
          id={addRuleModalTitleId}
          className="text-base font-bold text-tf-primary"
        >
          {editingRuleId
            ? t('rules.modal.add.edit_title')
            : experienceMode === 'simple'
              ? t('rules.simple.add_button')
              : t('rules.modal.add.title')}
        </h3>

        {experienceMode === 'simple' && !showAdvancedFields ? (
          <>
            {formError && (
              <p role="alert" className="text-xs font-semibold text-tf-red">
                {formError}
              </p>
            )}
            <div className="flex gap-2">
              <button
                type="button"
                aria-pressed={simpleTargetType === 'app'}
                onClick={() => setSimpleTargetType('app')}
                className={`flex-1 rounded-tf-md px-3 py-2 text-xs font-bold transition ${
                  simpleTargetType === 'app'
                    ? 'bg-tf-accent text-tf-bg'
                    : 'tf-surface-alt text-tf-secondary hover:text-tf-primary'
                }`}
              >
                {t('rules.simple.type_app')}
              </button>
              <button
                type="button"
                aria-pressed={simpleTargetType === 'site'}
                onClick={() => setSimpleTargetType('site')}
                className={`flex-1 rounded-tf-md px-3 py-2 text-xs font-bold transition ${
                  simpleTargetType === 'site'
                    ? 'bg-tf-accent text-tf-bg'
                    : 'tf-surface-alt text-tf-secondary hover:text-tf-primary'
                }`}
              >
                {t('rules.simple.type_site')}
              </button>
            </div>

            <div>
              <div className="flex items-center justify-between gap-2">
                <label
                  htmlFor="simple-rule-target"
                  className="block text-xs text-tf-secondary"
                >
                  {simpleTargetType === 'app'
                    ? t('rules.simple.target_app_label')
                    : t('rules.simple.target_site_label')}
                </label>
                  {simpleTargetType === 'app' && (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => appendProcessPattern('msedge.exe', 'simple')}
                        className="rounded border border-tf-cyan/40 bg-tf-cyan/10 px-2 py-0.5 text-[10px] font-semibold text-tf-cyan hover:bg-tf-cyan/20"
                      >
                        + {t('rules.simple.quick_edge_chip')}
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          void loadSystemApps();
                        }}
                        className="flex items-center gap-1 text-[11px] font-semibold text-tf-cyan hover:underline"
                      >
                        <FolderSearch className="h-3 w-3" />
                        {t('rules.modal.add.pick_app')}
                      </button>
                    </div>
                  )}
              </div>
              <input
                id="simple-rule-target"
                type="text"
                required
                value={simpleTargetValue}
                onChange={(e) => {
                  setSimpleTargetValue(e.target.value);
                  setFormError(null);
                }}
                placeholder={
                  simpleTargetType === 'app'
                    ? t('rules.simple.target_app_placeholder')
                    : t('rules.simple.target_site_placeholder')
                }
                className="tf-input mt-1 w-full px-3 py-1.5 text-sm"
              />
              {simpleTargetType === 'app' &&
                (() => {
                  const typed = splitList(simpleTargetValue);
                  const completed = normalizeProcessList(
                    simpleTargetValue,
                    windows
                  );
                  const changed = completed.filter(
                    (name, idx) =>
                      typed[idx] !== undefined &&
                      name.toLowerCase() !== typed[idx].toLowerCase()
                  );
                  const unmatched = detectedAppsLoaded
                    ? completed.filter(
                        (name) =>
                          !systemApps.some(
                            (app) =>
                              app.running &&
                              app.name.toLowerCase() === name.toLowerCase()
                          )
                      )
                    : [];
                  return (
                    <>
                      {changed.length > 0 && (
                        <p className="mt-1 text-[11px] font-semibold text-tf-green">
                          {t('rules.simple.app_name_completed', {
                            name: changed.join(', ')
                          })}
                        </p>
                      )}
                      {unmatched.length > 0 && (
                        <p className="mt-1 text-[11px] font-semibold text-tf-orange">
                          {t('rules.simple.app_not_running_warning', {
                            app: unmatched.join(', ')
                          })}
                        </p>
                      )}
                    </>
                  );
                })()}
              {simpleTargetType === 'site' &&
                (() => {
                  const preview = normalizeDomainPatterns(simpleTargetValue);
                  return (preview.normalizedFromUrl ||
                    preview.coversSubdomains) &&
                    preview.primaryDomain ? (
                    <p className="mt-1 text-[11px] font-semibold text-tf-green">
                      {t('rules.simple.url_preview', {
                        domain: preview.primaryDomain
                      })}
                    </p>
                  ) : null;
                })()}
              {simpleTargetType === 'app' && showAppPicker && (
                <div className="mt-2 max-h-40 overflow-y-auto rounded-tf-md border border-tf-border bg-tf-surface-alt p-2 text-xs">
                  {loadingApps ? (
                    <div className="py-2 text-center text-tf-secondary">
                      {t('rules.modal.add.pick_app_loading')}
                    </div>
                  ) : systemApps.length === 0 ? (
                    <div className="py-2 text-center text-tf-secondary">
                      {t('rules.modal.add.pick_app_empty')}
                    </div>
                  ) : (
                    <div className="space-y-1">
                      {systemApps.map((app) => (
                        <button
                          key={`${app.name}-${app.executablePath}`}
                          type="button"
                          onClick={() => appendProcessPattern(app.name, 'simple')}
                          className="flex w-full items-center justify-between rounded px-2 py-1 text-left hover:bg-tf-surface"
                        >
                          <span className="truncate font-mono text-tf-primary">
                            {app.name}
                          </span>
                          <span
                            className={`ml-2 shrink-0 rounded px-1.5 py-0.5 text-[10px] font-bold ${
                              app.running
                                ? 'bg-tf-green/20 text-tf-green'
                                : 'bg-tf-surface text-tf-secondary'
                            }`}
                          >
                            {app.running
                              ? t('rules.modal.add.pick_app_running')
                              : t('rules.modal.add.pick_app_installed')}
                          </span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}
              {simpleTargetType === 'app' ? (
                <div className="mt-3">
                  <label
                    htmlFor="simple-rule-optional-domains"
                    className="block text-xs text-tf-secondary"
                  >
                    {t('rules.simple.optional_site_label')}
                  </label>
                  <input
                    id="simple-rule-optional-domains"
                    type="text"
                    value={simpleOptionalDomains}
                    onChange={(e) => setSimpleOptionalDomains(e.target.value)}
                    placeholder={t('rules.simple.optional_site_placeholder')}
                    className="tf-input mt-1 w-full px-3 py-1.5 text-sm font-mono"
                  />
                  {(() => {
                    const preview = normalizeDomainPatterns(
                      simpleOptionalDomains
                    );
                    return (preview.normalizedFromUrl ||
                      preview.coversSubdomains) &&
                      preview.primaryDomain ? (
                      <p className="mt-1 text-[11px] font-semibold text-tf-green">
                        {t('rules.simple.url_preview', {
                          domain: preview.primaryDomain
                        })}
                      </p>
                    ) : null;
                  })()}
                  <p className="mt-1 text-[11px] text-tf-secondary">
                    {t('rules.simple.optional_site_hint')}
                  </p>
                </div>
              ) : (
                <div className="mt-3">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="simple-rule-optional-apps"
                      className="block text-xs text-tf-secondary"
                    >
                      {t('rules.simple.optional_app_label')}
                    </label>
                    <button
                      type="button"
                      onClick={() =>
                        setSimpleOptionalApps((prev) =>
                          mergeCommaPattern(prev, 'msedge.exe')
                        )
                      }
                      className="rounded border border-tf-cyan/40 bg-tf-cyan/10 px-2 py-0.5 text-[10px] font-semibold text-tf-cyan hover:bg-tf-cyan/20"
                    >
                      + {t('rules.simple.quick_edge_chip')}
                    </button>
                  </div>
                  <input
                    id="simple-rule-optional-apps"
                    type="text"
                    value={simpleOptionalApps}
                    onChange={(e) => setSimpleOptionalApps(e.target.value)}
                    placeholder={t('rules.simple.optional_app_placeholder')}
                    className="tf-input mt-1 w-full px-3 py-1.5 text-sm font-mono"
                  />
                </div>
              )}
            </div>

            <div>
              <label className="block text-xs text-tf-secondary">
                {t('rules.simple.action_label')}
              </label>
              <div className="mt-1 grid grid-cols-3 gap-2">
                {(
                  [
                    {
                      type: 'proxy' as const,
                      label: t('connections.simple.route_proxy'),
                      activeClass: 'bg-tf-accent text-tf-bg'
                    },
                    {
                      type: 'direct' as const,
                      label: t('connections.simple.route_direct'),
                      activeClass: 'bg-tf-green text-tf-bg'
                    },
                    {
                      type: 'block' as const,
                      label: t('connections.simple.route_blocked'),
                      activeClass: 'bg-tf-red text-tf-bg'
                    }
                  ]
                ).map((opt) => (
                  <button
                    key={opt.type}
                    type="button"
                    aria-pressed={actionType === opt.type}
                    onClick={() => {
                      if (opt.type === 'proxy' && !hasEnabledProxy) {
                        onMissingProxy?.();
                        return;
                      }
                      setActionType(opt.type);
                      if (opt.type === 'proxy' && !actionTargetId) {
                        setActionTargetId(primaryEnabledProxyId);
                      }
                    }}
                    className={`rounded-tf-md px-3 py-2 text-xs font-bold transition ${
                      actionType === opt.type
                        ? opt.activeClass
                        : 'tf-surface-alt text-tf-secondary hover:text-tf-primary'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>

            <button
              type="button"
              onClick={handleShowAdvancedFields}
              className="text-xs font-semibold text-tf-cyan hover:underline"
            >
              {t('rules.simple.show_advanced_options')}
            </button>
          </>
        ) : (
          <>
            {experienceMode === 'simple' && !editingRequiresAdvanced && (
              <button
                type="button"
                onClick={() => setShowAdvancedFields(false)}
                className="text-xs font-semibold text-tf-cyan hover:underline"
              >
                {t('rules.simple.hide_advanced_options')}
              </button>
            )}
        {formError && (
          <p role="alert" className="text-xs font-semibold text-tf-red">
            {formError}
          </p>
        )}
        <div className="grid grid-cols-3 gap-3">
          <div className="col-span-2">
            <label htmlFor={`${formId}-f1`} className="block text-xs text-tf-secondary">
              {t('rules.modal.add.name_label')}
            </label>
            <input id={`${formId}-f1`}
              type="text"
              required
              value={ruleName}
              onChange={(e) => setRuleName(e.target.value)}
              className="tf-input mt-1 w-full px-3 py-1.5 text-sm"
            />
          </div>
          <div>
            <label htmlFor={`${formId}-f2`} className="block text-xs text-tf-secondary">
              {t('rules.modal.add.priority_label')}
            </label>
            <input id={`${formId}-f2`}
              type="number"
              required
              value={priority}
              onChange={(e) => setPriority(Number(e.target.value))}
              className="tf-input mt-1 w-full px-3 py-1.5 text-sm"
            />
          </div>
        </div>

        <div>
          <div className="flex items-center justify-between gap-2">
            <label
              htmlFor={`${formId}-processes`}
              className="block text-xs text-tf-secondary"
            >
              {t('rules.modal.add.processes_label')}
            </label>
            <button
              type="button"
              onClick={() => {
                void loadSystemApps();
              }}
              className="flex items-center gap-1 text-[11px] font-semibold text-tf-cyan hover:underline"
            >
              <FolderSearch className="h-3 w-3" />
              {t('rules.modal.add.pick_app')}
            </button>
          </div>
          <input
            id={`${formId}-processes`}
            type="text"
            value={processesText}
            onChange={(e) => setProcessesText(e.target.value)}
            className="tf-input mt-1 w-full px-3 py-1.5 text-sm"
          />
          {showAppPicker && (
            <div className="mt-2 max-h-40 overflow-y-auto rounded-tf-md border border-tf-border bg-tf-surface-alt p-2 text-xs">
              {loadingApps ? (
                <div className="py-2 text-center text-tf-secondary">
                  {t('rules.modal.add.pick_app_loading')}
                </div>
              ) : systemApps.length === 0 ? (
                <div className="py-2 text-center text-tf-secondary">
                  {t('rules.modal.add.pick_app_empty')}
                </div>
              ) : (
                <div className="space-y-1">
                  {systemApps.map((app) => (
                    <button
                      key={`${app.name}-${app.executablePath}`}
                      type="button"
                      onClick={() => appendProcessPattern(app.name, 'advanced')}
                      className="flex w-full items-center justify-between rounded px-2 py-1 text-left hover:bg-tf-surface"
                    >
                      <span className="truncate font-mono text-tf-primary">
                        {app.name}
                      </span>
                      <span
                        className={`ml-2 shrink-0 rounded px-1.5 py-0.5 text-[10px] font-bold ${
                          app.running
                            ? 'bg-tf-green/20 text-tf-green'
                            : 'bg-tf-surface text-tf-secondary'
                        }`}
                      >
                        {app.running
                          ? t('rules.modal.add.pick_app_running')
                          : t('rules.modal.add.pick_app_installed')}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label htmlFor={`${formId}-f3`} className="block text-xs text-tf-secondary">
              {t('rules.modal.add.domains_label')}
            </label>
            <input id={`${formId}-f3`}
              type="text"
              value={domainsText}
              onChange={(e) => setDomainsText(e.target.value)}
              className="tf-input mt-1 w-full px-3 py-1.5 text-sm"
            />
          </div>
          <div>
            <label htmlFor={`${formId}-f4`} className="block text-xs text-tf-secondary">
              {experienceMode === 'simple'
                ? t('rules.simple.addresses_label')
                : t('rules.modal.add.cidrs_label')}
            </label>
            <input id={`${formId}-f4`}
              type="text"
              value={cidrsText}
              onChange={(e) => setCidrsText(e.target.value)}
              className="tf-input mt-1 w-full px-3 py-1.5 text-sm"
            />
          </div>
        </div>
        <p className="text-[11px] text-tf-secondary">
          {t('rules.modal.add.negation_hint')}
        </p>

        <div className="grid grid-cols-3 gap-3">
          <div>
            <label htmlFor={`${formId}-f5`} className="block text-xs text-tf-secondary">
              {t('rules.modal.add.ports_label')}
            </label>
            <input id={`${formId}-f5`}
              type="text"
              value={portsText}
              onChange={(e) => setPortsText(e.target.value)}
              className="tf-input mt-1 w-full px-3 py-1.5 text-sm"
            />
          </div>
          <div>
            <label htmlFor={`${formId}-f6`} className="block text-xs text-tf-secondary">
              {t('rules.modal.add.protocol_label')}
            </label>
            <select id={`${formId}-f6`}
              value={protocol}
              onChange={(e) =>
                setProtocol(e.target.value as TransportProtocol)
              }
              className={`tf-input mt-1 w-full px-2 py-1.5 text-sm ${
                experienceMode === 'simple' ? '' : 'uppercase'
              }`}
            >
              <option value="any">
                {experienceMode === 'simple'
                  ? t('rules.simple.protocol_any')
                  : 'ANY'}
              </option>
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
            </select>
          </div>
          <div>
            <label htmlFor={`${formId}-f7`} className="block text-xs text-tf-secondary">
              {t('rules.modal.add.action_type_label')}
            </label>
            <select id={`${formId}-f7`}
              value={actionType}
              onChange={(e) => {
                const nextType = e.target.value as RuleAction['type'];
                setActionType(nextType);
                if (nextType === 'proxy') {
                  setActionTargetId(primaryEnabledProxyId);
                } else if (nextType === 'chain') {
                  setActionTargetId(enabledChains[0]?.id || '');
                }
              }}
              className={`tf-input mt-1 w-full px-2 py-1.5 text-sm ${
                experienceMode === 'simple' ? '' : 'uppercase'
              }`}
            >
              <option value="proxy" disabled={!hasEnabledProxy}>
                {experienceMode === 'simple'
                  ? t('connections.simple.route_proxy')
                  : 'PROXY'}
              </option>
              <option value="chain" disabled={enabledChains.length === 0}>
                {experienceMode === 'simple'
                  ? t('rules.simple.action_badge_chain')
                  : 'CHAIN'}
              </option>
              <option value="direct">
                {experienceMode === 'simple'
                  ? t('connections.simple.route_direct')
                  : 'DIRECT'}
              </option>
              <option value="block">
                {experienceMode === 'simple'
                  ? t('connections.simple.route_blocked')
                  : 'BLOCK'}
              </option>
            </select>
          </div>
        </div>

        {(actionType === 'proxy' || actionType === 'chain') && (
          <div>
            <label htmlFor={`${formId}-f8`} className="block text-xs text-tf-secondary">
              {t('rules.modal.add.action_target_label')}
            </label>
            <select id={`${formId}-f8`}
              value={actionTargetId}
              onChange={(e) => setActionTargetId(e.target.value)}
              className="tf-input mt-1 w-full px-3 py-1.5 text-sm"
            >
              {actionType === 'proxy'
                ? enabledProxies.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.host}:{p.port})
                    </option>
                  ))
                : enabledChains.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name} (
                      {t('proxies.section.chains.hops', {
                        count: c.proxyIds.length
                      })}
                      )
                    </option>
                  ))}
            </select>
          </div>
        )}
          </>
        )}

        <div className="flex justify-end gap-2 pt-3">
          <button
            type="button"
            onClick={closeRuleModal}
            className="tf-surface-alt px-4 py-1.5 text-xs text-tf-secondary"
          >
            {t('rules.modal.add.cancel')}
          </button>
          <button
            type="submit"
            className="tf-btn-accent px-4 py-1.5 text-xs"
          >
            {t('rules.modal.add.submit')}
          </button>
        </div>
      </form>
    </ModalContainer>
  );
};
