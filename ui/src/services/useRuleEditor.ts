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

import { useState } from 'react';
import type { Dispatch, FormEvent, SetStateAction } from 'react';
import type { ExperienceMode } from '../components/QuickSetupWizardModal';
import { UI_CONFIG } from '../config/constants';
import type {
  ProxyChain,
  ProxyNode,
  RoutingRule,
  RuleAction,
  TransportProtocol
} from '../types/routeward';
import type { AppTranslate } from './appTypes';
import { normalizeDomainPatterns, normalizeProcessList } from './domain';
import {
  getFriendlyAppName,
  resolveSimpleProxyAction,
  resolveSimpleRuleId
} from './friendly';
import { generateClientId } from './ipc';
import {
  formatPortSpec,
  mergeCommaPattern,
  parsePortSpec,
  requiresAdvancedEditor,
  splitList
} from './ruleForm';

interface UseRuleEditorParams {
  t: AppTranslate;
  experienceMode: ExperienceMode;
  rules: RoutingRule[];
  proxies: ProxyNode[];
  chains: ProxyChain[];
  enabledProxies: ProxyNode[];
  enabledChains: ProxyChain[];
  hasEnabledProxy: boolean;
  primaryEnabledProxyId: string;
  windows: boolean;
  onAddRule: (rule: RoutingRule) => void;
  onMissingProxy?: () => void;
  setShowAppPicker: Dispatch<SetStateAction<boolean>>;
}

/** Form state and handlers of the add/edit rule modal. */
export const useRuleEditor = (params: UseRuleEditorParams) => {
  const {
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
    setShowAppPicker
  } = params;

  // Add / Edit Rule modal state
  const [showModal, setShowModal] = useState(false);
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

  const handleCreateRule = (e: FormEvent) => {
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

  return {
    showModal,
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
    handleShowAdvancedFields,
    openCreateRuleModal,
    openEditRuleModal
  };
};
