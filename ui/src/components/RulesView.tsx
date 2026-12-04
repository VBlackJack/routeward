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
import { FileCode2, FolderSearch, Plus, Sparkles, Upload } from 'lucide-react';
import { SYSTEM_CONSTANTS, UI_CONFIG } from '../config/constants';
import { generateClientId, routewardClient } from '../services/ipc';
import {
  isWindowsPlatform,
  normalizeDomainPatterns,
  normalizeProcessList
} from '../services/domain';
import {
  buildSimpleAppRule,
  getFriendlyAppName,
  resolveSimpleProxyAction,
  resolveSimpleRuleId
} from '../services/friendly';
import {
  formatPortSpec,
  mergeCommaPattern,
  parsePortSpec,
  requiresAdvancedEditor,
  splitList
} from '../services/ruleForm';
import { useRuleTester } from '../services/useRuleTester';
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

  // Add / Edit Rule & Presets modal state
  const [showModal, setShowModal] = useState(false);
  const [showPresets, setShowPresets] = useState(false);
  const [armedDeleteRuleId, setArmedDeleteRuleId] = useState<string | null>(null);
  const [editingRuleId, setEditingRuleId] = useState<string | null>(null);
  const [editingRuleEnabled, setEditingRuleEnabled] = useState(true);
  const [editingRequiresAdvanced, setEditingRequiresAdvanced] = useState(false);
  const [ruleName, setRuleName] = useState('');
  const [priority, setPriority] = useState<number>(
    UI_CONFIG.DEFAULT_RULE_PRIORITY
  );
  const [processesText, setProcessesText] = useState('');
  const [domainsText, setDomainsText] = useState('');
  const [cidrsText, setCidrsText] = useState('');
  const [portsText, setPortsText] = useState('');
  const [protocol, setProtocol] = useState<TransportProtocol>('any');
  const [actionType, setActionType] = useState<RuleAction['type']>(
    hasEnabledProxy ? 'proxy' : 'direct'
  );
  const [actionTargetId, setActionTargetId] = useState(primaryEnabledProxyId);
  const [simpleTargetType, setSimpleTargetType] = useState<'app' | 'site'>('app');
  const [simpleTargetValue, setSimpleTargetValue] = useState('');
  const [simpleOptionalDomains, setSimpleOptionalDomains] = useState('');
  const [simpleOptionalApps, setSimpleOptionalApps] = useState('');
  const [showAdvancedFields, setShowAdvancedFields] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  // System apps picker state
  const [showAppPicker, setShowAppPicker] = useState(false);
  const [loadingApps, setLoadingApps] = useState(false);
  const [systemApps, setSystemApps] = useState<SystemApplicationEntry[]>([]);
  const [detectedAppSearch, setDetectedAppSearch] = useState('');
  const [detectedAppsLoaded, setDetectedAppsLoaded] = useState(false);

  // FoxyProxy import modal state
  const [showFoxyProxyModal, setShowFoxyProxyModal] = useState(false);
  const [foxyJsonText, setFoxyJsonText] = useState('');
  const [foxyProcessFilter, setFoxyProcessFilter] = useState('msedge.exe');
  const [foxySubmitting, setFoxySubmitting] = useState(false);

  const fetchSystemAppsList = async () => {
    if (loadingApps) return;
    setLoadingApps(true);
    try {
      const fetcher =
        onListSystemApps ?? (() => routewardClient.listSystemApplications());
      const apps = await fetcher();
      setSystemApps(apps);
      setDetectedAppsLoaded(true);
    } finally {
      setLoadingApps(false);
    }
  };

  const loadSystemApps = async () => {
    setShowAppPicker((prev) => !prev);
    if (systemApps.length > 0 || loadingApps) return;
    await fetchSystemAppsList();
  };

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

  const appendProcessPattern = (appName: string, mode: 'simple' | 'advanced') => {
    const current = mode === 'simple' ? simpleTargetValue : processesText;
    const next = mergeCommaPattern(current, appName);
    if (next !== current) {
      if (mode === 'simple') {
        setSimpleTargetValue(next);
      } else {
        setProcessesText(next);
      }
    }
    setShowAppPicker(false);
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

  const openCreateRuleModal = () => {
    setEditingRuleId(null);
    setEditingRuleEnabled(true);
    setEditingRequiresAdvanced(false);
    setRuleName('');
    setPriority(UI_CONFIG.DEFAULT_RULE_PRIORITY);
    setProcessesText('');
    setDomainsText('');
    setCidrsText('');
    setPortsText('');
    setProtocol('any');
    setActionType(hasEnabledProxy ? 'proxy' : 'direct');
    setActionTargetId(primaryEnabledProxyId);
    setSimpleTargetType('app');
    setSimpleTargetValue('');
    setSimpleOptionalDomains('');
    setSimpleOptionalApps('');
    setShowAdvancedFields(false);
    setFormError(null);
    setShowModal(true);
  };

  const openEditRuleModal = (rule: RoutingRule) => {
    const needsAdvanced = requiresAdvancedEditor(rule);
    const hasDomainsOnly =
      rule.domainPatterns.length > 0 && rule.processPatterns.length === 0;
    setEditingRuleId(rule.id);
    setEditingRuleEnabled(rule.enabled);
    setEditingRequiresAdvanced(needsAdvanced);
    setRuleName(rule.name);
    setPriority(rule.priority);
    setProcessesText(rule.processPatterns.join(', '));
    setDomainsText(rule.domainPatterns.join(', '));
    setCidrsText(rule.ipCidrs.join(', '));
    setPortsText(formatPortSpec(rule.portRanges));
    setProtocol(rule.protocol);
    setActionType(rule.action.type);
    setActionTargetId(
      rule.action.targetId ||
        (rule.action.type === 'chain'
          ? enabledChains[0]?.id || ''
          : primaryEnabledProxyId)
    );
    setSimpleTargetType(hasDomainsOnly ? 'site' : 'app');
    setSimpleTargetValue(
      hasDomainsOnly
        ? rule.domainPatterns.join(', ')
        : rule.processPatterns.join(', ')
    );
    setSimpleOptionalDomains(
      hasDomainsOnly ? '' : rule.domainPatterns.join(', ')
    );
    setSimpleOptionalApps(
      hasDomainsOnly ? rule.processPatterns.join(', ') : ''
    );
    setShowAdvancedFields(needsAdvanced);
    setFormError(null);
    setShowModal(true);
  };

  const closeRuleModal = () => {
    setEditingRuleId(null);
    setEditingRuleEnabled(true);
    setEditingRequiresAdvanced(false);
    setShowAdvancedFields(false);
    setShowAppPicker(false);
    setFormError(null);
    setShowModal(false);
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

  /** Application and website lists the Simple form currently describes, as they will be saved. */
  const readSimpleTargets = () => {
    const siteTarget = normalizeDomainPatterns(simpleTargetValue);
    const optionalSites = normalizeDomainPatterns(simpleOptionalDomains);
    return simpleTargetType === 'app'
      ? {
          processes: normalizeProcessList(simpleTargetValue, windows),
          domains: optionalSites.patterns,
          primaryDomain: optionalSites.primaryDomain
        }
      : {
          processes: normalizeProcessList(simpleOptionalApps, windows),
          domains: siteTarget.patterns,
          primaryDomain: siteTarget.primaryDomain
        };
  };

  const buildSimpleRuleName = (targets: {
    processes: string[];
    domains: string[];
    primaryDomain: string | null;
  }): string => {
    if (targets.processes.length > 0 && targets.domains.length > 0) {
      return t('rules.generated.app_on_sites', {
        app: getFriendlyAppName(targets.processes[0]).displayName,
        sites: targets.domains.join(', ')
      });
    }
    if (targets.processes.length > 0) {
      return targets.processes
        .map((proc) => getFriendlyAppName(proc).displayName)
        .join(', ');
    }
    if (targets.domains.length > 0) {
      return targets.primaryDomain ?? targets.domains.join(', ');
    }
    return '';
  };

  const handleShowAdvancedFields = () => {
    const targets = readSimpleTargets();
    setProcessesText(targets.processes.join(', '));
    setDomainsText(targets.domains.join(', '));
    if (!ruleName.trim()) {
      setRuleName(buildSimpleRuleName(targets));
    }
    setFormError(null);
    setShowAdvancedFields(true);
  };

  const handleCreateRule = (e: React.FormEvent) => {
    e.preventDefault();

    const isSimpleSubmit = experienceMode === 'simple' && !showAdvancedFields;
    const simpleTargets = readSimpleTargets();
    const effectiveProcesses = isSimpleSubmit
      ? simpleTargets.processes
      : normalizeProcessList(
          processesText,
          windows && experienceMode === 'simple'
        );
    const effectiveDomains = isSimpleSubmit
      ? simpleTargets.domains
      : splitList(domainsText);
    const effectiveCidrs = isSimpleSubmit ? [] : splitList(cidrsText);

    // A Simple rule without any app, site or address would match all traffic (and block everything
    // when its action is Block), so it is refused with a plain message.
    if (
      experienceMode === 'simple' &&
      effectiveProcesses.length === 0 &&
      effectiveDomains.length === 0 &&
      effectiveCidrs.length === 0
    ) {
      setFormError(t('rules.simple.error_no_criteria'));
      return;
    }

    const effectiveName = isSimpleSubmit
      ? ruleName.trim() || buildSimpleRuleName(simpleTargets)
      : ruleName.trim();
    if (!effectiveName) return;

    let resolvedAction: RuleAction;
    if (actionType === 'proxy') {
      if (isSimpleSubmit) {
        const simpleProxyAction = resolveSimpleProxyAction(proxies, chains);
        if (!simpleProxyAction) {
          onMissingProxy?.();
          return;
        }
        resolvedAction = simpleProxyAction;
      } else {
        const targetId = enabledProxies.some((p) => p.id === actionTargetId)
          ? actionTargetId
          : primaryEnabledProxyId;
        if (!targetId) {
          onMissingProxy?.();
          return;
        }
        resolvedAction = { type: 'proxy', targetId };
      }
    } else if (actionType === 'chain') {
      const targetId = enabledChains.some((c) => c.id === actionTargetId)
        ? actionTargetId
        : enabledChains[0]?.id || '';
      if (!targetId) {
        onMissingProxy?.();
        return;
      }
      resolvedAction = { type: 'chain', targetId };
    } else {
      resolvedAction = { type: actionType };
    }

    const ruleId =
      editingRuleId ??
      (isSimpleSubmit
        ? resolveSimpleRuleId(rules, effectiveProcesses, effectiveDomains)
        : generateClientId('rule'));

    onAddRule({
      id: ruleId,
      name: effectiveName,
      enabled: editingRuleId ? editingRuleEnabled : true,
      priority: isSimpleSubmit
        ? editingRuleId
          ? priority
          : effectiveDomains.length > 0
            ? UI_CONFIG.DEFAULT_SITE_RULE_PRIORITY
            : UI_CONFIG.SIMPLE_APP_RULE_PRIORITY
        : priority,
      processPatterns: effectiveProcesses,
      domainPatterns: effectiveDomains,
      ipCidrs: effectiveCidrs,
      portRanges: isSimpleSubmit ? [] : parsePortSpec(portsText),
      protocol: isSimpleSubmit ? 'any' : protocol,
      action: resolvedAction
    });
    setRuleName('');
    setSimpleTargetValue('');
    setSimpleOptionalDomains('');
    setSimpleOptionalApps('');
    closeRuleModal();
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