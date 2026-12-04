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

import React, { useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FileCode2, Plus, Sparkles, Upload } from 'lucide-react';
import { SYSTEM_CONSTANTS, UI_CONFIG } from '../config/constants';
import { generateClientId, routewardClient } from '../services/ipc';
import { isWindowsPlatform } from '../services/domain';
import {
  buildSimpleAppRule,
  resolveSimpleProxyAction
} from '../services/friendly';
import { useRuleEditor } from '../services/useRuleEditor';
import { useRuleTester } from '../services/useRuleTester';
import { useSystemAppsPicker } from '../services/useSystemAppsPicker';
import {
  ConnectionRequest,
  FoxyProxyImportResult,
  ProxyChain,
  ProxyNode,
  RoutingRule,
  RuleAction,
  RuleEvaluationResult,
  SystemApplicationEntry,
  TransportProtocol
} from '../types/routeward';
import type { ExperienceMode } from './QuickSetupWizardModal';
import { ModalContainer } from './ModalContainer';
import { RulePresetGallery } from './RulePresetGallery';
import { RuleEditorModal } from './RuleEditorModal';
import { RuleSimulatorForm } from './RuleSimulatorForm';
import { ExpertRulesTable, SimpleRulesList } from './RulesLists';
import { DetectedAppsCard, ProtectionPacksCard } from './RulesSimplePanels';
import { SiteRoutingTester } from './SiteRoutingTester';
import { VisualAppCards } from './VisualAppCards';

interface RulesViewProps {
  rules: RoutingRule[];
  proxies: ProxyNode[];
  chains: ProxyChain[];
  experienceMode: ExperienceMode;
  onEvaluateRule: (
    req: ConnectionRequest
  ) => Promise<RuleEvaluationResult | null>;
  onAddRule: (rule: RoutingRule) => void;
  onToggleRule: (ruleId: string) => void;
  onReorderRule: (ruleId: string, direction: 'up' | 'down') => void;
  onRemoveRule: (id: string) => void;
  onImportFoxyProxy?: (
    jsonText: string,
    processPatterns: string[]
  ) => Promise<FoxyProxyImportResult | null>;
  onListSystemApps?: () => Promise<SystemApplicationEntry[]>;
  onMissingProxy?: () => void;
  /** Operating system name reported by the daemon; the browser user agent is used when absent. */
  osName?: string;
}

export const RulesView: React.FC<RulesViewProps> = ({
  rules,
  proxies,
  chains,
  experienceMode,
  onEvaluateRule,
  onAddRule,
  onToggleRule,
  onReorderRule,
  onRemoveRule,
  onImportFoxyProxy,
  onListSystemApps,
  onMissingProxy,
  osName
}) => {
  const { t } = useTranslation();
  const addRuleModalTitleId = useId();
  const foxyModalTitleId = useId();
  const formId = useId();
  const foxyFileInputRef = useRef<HTMLInputElement | null>(null);

  const enabledProxies = proxies.filter((p) => p.enabled);
  const hasEnabledProxy = enabledProxies.length > 0;
  const enabledChains = hasEnabledProxy
    ? chains.filter(
        (c) =>
          c.enabled &&
          c.proxyIds.some((pid) => enabledProxies.some((p) => p.id === pid))
      )
    : [];
  const primaryEnabledProxyId = enabledProxies[0]?.id || '';

  const {
    simProc,
    setSimProc,
    simHost,
    setSimHost,
    simPort,
    setSimPort,
    simResult,
    simpleSiteQuery,
    setSimpleSiteQuery,
    simpleSiteResults,
    handleRunSimulator,
    handleRunSimpleSiteCheck
  } = useRuleTester({ onEvaluateRule });
  const windows = isWindowsPlatform(osName);

  // Presets gallery and rule deletion confirmation state
  const [showPresets, setShowPresets] = useState(false);
  const [armedDeleteRuleId, setArmedDeleteRuleId] = useState<string | null>(null);

  const picker = useSystemAppsPicker({ onListSystemApps });
  const {
    loadingApps,
    systemApps,
    detectedAppSearch,
    setDetectedAppSearch,
    detectedAppsLoaded,
    fetchSystemAppsList
  } = picker;
  const editor = useRuleEditor({
    t,
    experienceMode,
    rules,
    proxies,
    chains,
    enabledProxies,
    enabledChains,
    hasEnabledProxy,
    primaryEnabledProxyId,
    windows,
    onAddRule,
    onMissingProxy,
    setShowAppPicker: picker.setShowAppPicker
  });
  const { showModal, openCreateRuleModal, openEditRuleModal } = editor;

  // FoxyProxy import modal state
  const [showFoxyProxyModal, setShowFoxyProxyModal] = useState(false);
  const [foxyJsonText, setFoxyJsonText] = useState('');
  const [foxyProcessFilter, setFoxyProcessFilter] = useState('msedge.exe');
  const [foxySubmitting, setFoxySubmitting] = useState(false);

  const handleSetDetectedAppAction = (
    app: SystemApplicationEntry,
    chosenAction: 'proxy' | 'direct' | 'block'
  ) => {
    const simpleProxyAction = resolveSimpleProxyAction(proxies, chains);
    if (chosenAction === 'proxy' && !simpleProxyAction) {
      onMissingProxy?.();
      return;
    }
    onAddRule(
      buildSimpleAppRule({
        processName: app.name,
        existingRules: rules,
        action:
          chosenAction === 'proxy' && simpleProxyAction
            ? simpleProxyAction
            : { type: chosenAction === 'proxy' ? 'direct' : chosenAction }
      })
    );
  };

  const isPackActive = (pack: (typeof UI_CONFIG.SIMPLE_PROTECTION_PACKS)[number]) =>
    pack.rules.every((part) => rules.find((r) => r.id === part.id)?.enabled);

  const handleToggleProtectionPack = (
    pack: (typeof UI_CONFIG.SIMPLE_PROTECTION_PACKS)[number]
  ) => {
    if (isPackActive(pack)) {
      pack.rules.forEach((part) => onToggleRule(part.id));
      return;
    }
    for (const part of pack.rules) {
      const existing = rules.find((r) => r.id === part.id);
      // A rule saved by an older version combined programs and websites, which the engine ANDs:
      // it is replaced by the split rule instead of being switched back on as it was.
      const isLegacyCombined =
        Boolean(existing) &&
        (part.processPatterns.length === 0 || part.domainPatterns.length === 0) &&
        existing!.processPatterns.length > 0 &&
        existing!.domainPatterns.length > 0;
      if (existing && !isLegacyCombined) {
        if (!existing.enabled) {
          onToggleRule(existing.id);
        }
        continue;
      }
      onAddRule({
        id: part.id,
        name: t(part.nameKey),
        enabled: true,
        priority: pack.priority,
        processPatterns: [...part.processPatterns],
        domainPatterns: [...part.domainPatterns],
        ipCidrs: [...part.ipCidrs],
        portRanges: [],
        protocol: 'any',
        action: { type: pack.actionType }
      });
    }
  };

  const handleSubmitFoxyProxy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!foxyJsonText.trim() || foxySubmitting) return;
    setFoxySubmitting(true);
    try {
      const procs = foxyProcessFilter
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const importer =
        onImportFoxyProxy ??
        ((json: string, patterns: string[]) =>
          routewardClient.importFoxyProxyJson(json, patterns));
      const res = await importer(foxyJsonText, procs);
      if (res) {
        setFoxyJsonText('');
        setShowFoxyProxyModal(false);
      }
    } finally {
      setFoxySubmitting(false);
    }
  };

  const handleApplyPreset = (
    preset: (typeof SYSTEM_CONSTANTS.rulePresets)[number]
  ) => {
    let actType = preset.suggestedActionType as RuleAction['type'];
    let targetId: string | undefined;
    if (actType === 'proxy') {
      targetId = primaryEnabledProxyId || undefined;
    } else if (actType === 'chain') {
      if (enabledChains[0]?.id) {
        targetId = enabledChains[0].id;
      } else if (primaryEnabledProxyId) {
        actType = 'proxy';
        targetId = primaryEnabledProxyId;
      }
    }

    if ((actType === 'proxy' || actType === 'chain') && !targetId) {
      onMissingProxy?.();
      return;
    }

    onAddRule({
      id: `${generateClientId('rule')}-${preset.id}`,
      name: t(`${preset.i18nKey}.name`),
      enabled: true,
      priority: preset.priority,
      processPatterns: [...preset.processPatterns],
      domainPatterns: [...preset.domainPatterns],
      ipCidrs: [...preset.ipCidrs],
      portRanges: preset.portRanges.map((r) => ({
        start: r.start,
        end: r.end
      })),
      protocol: preset.protocol as TransportProtocol,
      action: targetId ? { type: actType, targetId } : { type: actType }
    });
    setShowPresets(false);
  };

  const handleSetVisualAppAction = (
    appCard: (typeof SYSTEM_CONSTANTS.visualAppCatalog)[number],
    chosenAction: 'proxy' | 'direct' | 'block'
  ) => {
    const simpleProxyAction = resolveSimpleProxyAction(proxies, chains);
    if (chosenAction === 'proxy' && !simpleProxyAction) {
      onMissingProxy?.();
      return;
    }
    onAddRule({
      id: `rule-visual-${appCard.id}`,
      name: t(`${appCard.i18nKey}.name`),
      enabled: true,
      priority: appCard.priority,
      processPatterns: [...appCard.processPatterns],
      domainPatterns: [],
      ipCidrs: [],
      portRanges: [],
      protocol: 'any',
      action:
        chosenAction === 'proxy' && simpleProxyAction
          ? simpleProxyAction
          : { type: chosenAction === 'proxy' ? 'direct' : chosenAction }
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-base font-bold text-tf-primary">
            {experienceMode === 'simple'
              ? t('rules.simple.title')
              : t('rules.header.title')}
          </h2>
          <p className="text-xs text-tf-secondary">
            {experienceMode === 'simple'
              ? t('rules.simple.subtitle')
              : t('rules.header.subtitle')}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {experienceMode === 'expert' && (
            <>
              <button
                type="button"
                onClick={() => setShowFoxyProxyModal(true)}
                className="tf-surface-alt flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-tf-cyan hover:border-tf-cyan"
              >
                <FileCode2 className="h-3.5 w-3.5" />
                {t('rules.header.import_foxyproxy')}
              </button>
              <button
                type="button"
                onClick={() => setShowPresets((prev) => !prev)}
                className="tf-surface-alt flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-tf-primary hover:border-tf-accent"
              >
                <Sparkles className="h-3.5 w-3.5" />
                {t('rules.header.presets_button')}
              </button>
            </>
          )}
          <button
            onClick={openCreateRuleModal}
            className="tf-btn-accent flex items-center gap-1.5 px-3.5 py-2 text-xs"
          >
            <Plus className="h-3.5 w-3.5" />
            {experienceMode === 'simple'
              ? t('rules.simple.add_button')
              : t('rules.header.add_button')}
          </button>
        </div>
      </div>

      {/* 1-Click Rule Templates Gallery (Expert mode) */}
      {experienceMode === 'expert' && showPresets && (
        <RulePresetGallery handleApplyPreset={handleApplyPreset} />
      )}

      {/* Visual App Routing Cards ("Mes Applications" - Always available, highlighted for beginners) */}
      <VisualAppCards
        rules={rules}
        hasEnabledProxy={hasEnabledProxy}
        handleSetVisualAppAction={handleSetVisualAppAction}
      />

      {/* 1-Click Protection Packs & Detected PC Apps (Simple mode) */}
      {experienceMode === 'simple' && (
        <>
          <ProtectionPacksCard
            formId={formId}
            isPackActive={isPackActive}
            handleToggleProtectionPack={handleToggleProtectionPack}
          />

          <DetectedAppsCard
            rules={rules}
            loadingApps={loadingApps}
            fetchSystemAppsList={fetchSystemAppsList}
            detectedAppsLoaded={detectedAppsLoaded}
            detectedAppSearch={detectedAppSearch}
            setDetectedAppSearch={setDetectedAppSearch}
            systemApps={systemApps}
            handleSetDetectedAppAction={handleSetDetectedAppAction}
          />
        </>
      )}

      {/* Live Rule Simulator (Expert Mode) */}
      {experienceMode === 'expert' && (
        <RuleSimulatorForm
          simProc={simProc}
          setSimProc={setSimProc}
          simHost={simHost}
          setSimHost={setSimHost}
          simPort={simPort}
          setSimPort={setSimPort}
          simResult={simResult}
          handleRunSimulator={handleRunSimulator}
        />
      )}

      {/* Simplified Custom Rules List (Simple) vs Full Priority Table (Expert) */}
      {experienceMode === 'simple' ? (
        <div className="space-y-4">
          {/* Plain-Language Site Routing Tester */}
          <SiteRoutingTester
            simpleSiteQuery={simpleSiteQuery}
            setSimpleSiteQuery={setSimpleSiteQuery}
            simpleSiteResults={simpleSiteResults}
            handleRunSimpleSiteCheck={handleRunSimpleSiteCheck}
          />

          <SimpleRulesList
            rules={rules}
            armedDeleteRuleId={armedDeleteRuleId}
            setArmedDeleteRuleId={setArmedDeleteRuleId}
            onToggleRule={onToggleRule}
            onAddRule={onAddRule}
            onRemoveRule={onRemoveRule}
            openEditRuleModal={openEditRuleModal}
          />
        </div>
      ) : (
        <ExpertRulesTable
          rules={rules}
          armedDeleteRuleId={armedDeleteRuleId}
          setArmedDeleteRuleId={setArmedDeleteRuleId}
          onToggleRule={onToggleRule}
          onReorderRule={onReorderRule}
          onRemoveRule={onRemoveRule}
          openEditRuleModal={openEditRuleModal}
        />
      )}

      {/* Add / Edit Rule Modal */}
      {showModal && (
        <RuleEditorModal
          addRuleModalTitleId={addRuleModalTitleId}
          formId={formId}
          experienceMode={experienceMode}
          windows={windows}
          hasEnabledProxy={hasEnabledProxy}
          primaryEnabledProxyId={primaryEnabledProxyId}
          enabledChains={enabledChains}
          enabledProxies={enabledProxies}
          onMissingProxy={onMissingProxy}
          editor={editor}
          picker={picker}
        />
      )}

      {/* Import FoxyProxy JSON Modal */}
      {showFoxyProxyModal && (
        <ModalContainer
          labelledBy={foxyModalTitleId}
          onClose={() => setShowFoxyProxyModal(false)}
          backdropClassName="bg-black/70 p-4"
        >
          <form
            onSubmit={(e) => {
              void handleSubmitFoxyProxy(e);
            }}
            className="tf-card w-full max-w-lg space-y-4 p-6"
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3
                  id={foxyModalTitleId}
                  className="text-base font-bold text-tf-primary"
                >
                  {t('rules.modal.foxyproxy.title')}
                </h3>
                <p className="mt-1 text-xs text-tf-secondary">
                  {t('rules.modal.foxyproxy.subtitle')}
                </p>
              </div>
              <input name="foxyproxy-file"
                ref={foxyFileInputRef}
                type="file"
                accept="application/json,.json"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0];
                  if (file) {
                    const reader = new FileReader();
                    reader.onload = () => {
                      if (typeof reader.result === 'string') {
                        setFoxyJsonText(reader.result);
                      }
                    };
                    reader.readAsText(file);
                  }
                  e.target.value = '';
                }}
              />
              <button
                type="button"
                onClick={() => foxyFileInputRef.current?.click()}
                className="tf-surface-alt flex shrink-0 items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-tf-cyan hover:border-tf-cyan"
              >
                <Upload className="h-3.5 w-3.5" />
                {t('rules.modal.foxyproxy.load_file')}
              </button>
            </div>

            <div>
              <label
                htmlFor="foxyproxy-process-filter"
                className="block text-xs text-tf-secondary"
              >
                {t('rules.modal.foxyproxy.process_label')}
              </label>
              <input
                id="foxyproxy-process-filter"
                type="text"
                value={foxyProcessFilter}
                onChange={(e) => setFoxyProcessFilter(e.target.value)}
                placeholder={t('rules.modal.foxyproxy.process_placeholder')}
                className="tf-input mt-1 w-full px-3 py-1.5 text-sm font-mono"
              />
            </div>

            <textarea name="foxyproxy-json"
              rows={6}
              required
              aria-label={t('rules.modal.foxyproxy.title')}
              value={foxyJsonText}
              onChange={(e) => setFoxyJsonText(e.target.value)}
              placeholder={t('rules.modal.foxyproxy.json_placeholder')}
              className="tf-input w-full p-3 font-mono text-xs"
            />

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowFoxyProxyModal(false)}
                className="tf-surface-alt px-4 py-1.5 text-xs text-tf-secondary"
              >
                {t('rules.modal.foxyproxy.cancel')}
              </button>
              <button
                type="submit"
                disabled={foxySubmitting}
                className="tf-btn-accent px-4 py-1.5 text-xs disabled:opacity-60"
              >
                {t('rules.modal.foxyproxy.submit')}
              </button>
            </div>
          </form>
        </ModalContainer>
      )}
    </div>
  );
};