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

import React, { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { FileCode2, Plus, Sparkles } from 'lucide-react';
import { SYSTEM_CONSTANTS, UI_CONFIG } from '../config/constants';
import {
  getUserRules,
  hasActiveLocalNetworkRule,
  isBuiltinRule
} from '../services/builtinRules';
import { generateClientId } from '../services/ipc';
import { isWindowsPlatform } from '../services/domain';
import {
  buildSimpleAppRule,
  resolveSimpleProxyAction
} from '../services/friendly';
import { useFoxyProxyImport } from '../services/useFoxyProxyImport';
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
import { FoxyProxyImportModal } from './FoxyProxyImportModal';
import { RulePresetGallery } from './RulePresetGallery';
import { RuleEditorModal } from './RuleEditorModal';
import { RuleSimulatorForm } from './RuleSimulatorForm';
import {
  BuiltinRulesGroup,
  ExpertRulesTable,
  SimpleRulesList
} from './RulesLists';
import { DetectedAppsCard, ProtectionPacksCard } from './RulesSimplePanels';
import { SiteRoutingTester } from './SiteRoutingTester';
import { VisualAppCards } from './VisualAppCards';

interface RulesViewProps {
  rules: RoutingRule[];
  proxies: ProxyNode[];
  chains: ProxyChain[];
  /** What applies to a program that no rule covers. */
  defaultAction?: RuleAction;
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
  defaultAction = { type: 'direct' },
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

  const enabledProxies = proxies.filter((p) => p.enabled);
  const hasEnabledProxy = enabledProxies.length > 0;
  const enabledChains = hasEnabledProxy
    ? chains.filter(
        (c) =>
          c.enabled &&
          c.proxyIds.some((pid) => enabledProxies.some((p) => p.id === pid))
      )
    : [];
  const userRules = getUserRules(rules);
  const builtinRules = rules.filter(isBuiltinRule);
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

  const {
    showFoxyProxyModal,
    setShowFoxyProxyModal,
    foxyJsonText,
    setFoxyJsonText,
    foxyProcessFilter,
    setFoxyProcessFilter,
    foxySubmitting,
    handleSubmitFoxyProxy
  } = useFoxyProxyImport({ onImportFoxyProxy });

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

      {/* The user's own content comes first. */}
      {experienceMode === 'simple' && userRules.length > 0 && (
        <SimpleRulesList
          rules={userRules}
          allRules={rules}
          armedDeleteRuleId={armedDeleteRuleId}
          setArmedDeleteRuleId={setArmedDeleteRuleId}
          onToggleRule={onToggleRule}
          onAddRule={onAddRule}
          onRemoveRule={onRemoveRule}
          openEditRuleModal={openEditRuleModal}
        />
      )}

      {/* Visual App Routing Cards ("Mes Applications" - Always available, highlighted for beginners) */}
      <VisualAppCards
        rules={rules}
        defaultAction={defaultAction}
        handleSetVisualAppAction={handleSetVisualAppAction}
      />

      {experienceMode === 'simple' ? (
        <>
          <DetectedAppsCard
            rules={rules}
            defaultAction={defaultAction}
            loadingApps={loadingApps}
            fetchSystemAppsList={fetchSystemAppsList}
            detectedAppsLoaded={detectedAppsLoaded}
            detectedAppSearch={detectedAppSearch}
            setDetectedAppSearch={setDetectedAppSearch}
            systemApps={systemApps}
            handleSetDetectedAppAction={handleSetDetectedAppAction}
          />

          <ProtectionPacksCard
            formId={formId}
            localRuleSupplied={hasActiveLocalNetworkRule(rules)}
            isPackActive={isPackActive}
            handleToggleProtectionPack={handleToggleProtectionPack}
          />

          {/* Plain-Language Site Routing Tester */}
          <SiteRoutingTester
            simpleSiteQuery={simpleSiteQuery}
            setSimpleSiteQuery={setSimpleSiteQuery}
            simpleSiteResults={simpleSiteResults}
            handleRunSimpleSiteCheck={handleRunSimpleSiteCheck}
          />

          {builtinRules.length > 0 && (
            <BuiltinRulesGroup
              rules={builtinRules}
              allRules={rules}
              onAddRule={onAddRule}
              onToggleRule={onToggleRule}
              openEditRuleModal={openEditRuleModal}
            />
          )}
        </>
      ) : (
        <>
          {/* Live Rule Simulator (Expert Mode) */}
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
          <ExpertRulesTable
            rules={rules}
            armedDeleteRuleId={armedDeleteRuleId}
            setArmedDeleteRuleId={setArmedDeleteRuleId}
            onToggleRule={onToggleRule}
            onReorderRule={onReorderRule}
            onRemoveRule={onRemoveRule}
            openEditRuleModal={openEditRuleModal}
          />
        </>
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
        <FoxyProxyImportModal
          foxyModalTitleId={foxyModalTitleId}
          setShowFoxyProxyModal={setShowFoxyProxyModal}
          foxyJsonText={foxyJsonText}
          setFoxyJsonText={setFoxyJsonText}
          foxyProcessFilter={foxyProcessFilter}
          setFoxyProcessFilter={setFoxyProcessFilter}
          foxySubmitting={foxySubmitting}
          handleSubmitFoxyProxy={handleSubmitFoxyProxy}
        />
      )}
    </div>
  );
};