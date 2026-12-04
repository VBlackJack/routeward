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

import { useEffect, useState } from 'react';
import { DEFAULT_PROFILE_DATA, UI_CONFIG } from '../config/constants';
import type { ProfileSummary } from '../types/routeward';
import type {
  AppTranslate,
  PushErrorToast,
  PushToast,
  RunMutation
} from './appTypes';
import { routewardClient } from './ipc';

interface UseProfilesParams {
  t: AppTranslate;
  daemonConnected: boolean;
  profileId: string;
  profileName: string;
  pushToast: PushToast;
  pushErrorToast: PushErrorToast;
  runMutation: RunMutation;
}

/** Named profiles plus backup, reset, export and import of the current profile. */
export const useProfiles = (params: UseProfilesParams) => {
  const {
    t,
    daemonConnected,
    profileId,
    profileName,
    pushToast,
    pushErrorToast,
    runMutation
  } = params;
  const [namedProfiles, setNamedProfiles] = useState<ProfileSummary[]>([]);

  useEffect(() => {
    if (!daemonConnected) {
      return;
    }
    let cancelled = false;
    void routewardClient.listNamedProfiles().then((list) => {
      if (cancelled) return;
      setNamedProfiles(list);
    });
    return () => {
      cancelled = true;
    };
  }, [daemonConnected, profileId, profileName]);

  const handleSaveNamedProfile = async (name: string) => {
    try {
      const list = await routewardClient.saveNamedProfile(undefined, name);
      setNamedProfiles(list);
      pushToast(t('app.toast.profile.saved_named', { name }), 'success');
    } catch (err) {
      pushErrorToast(err, 'app.toast.profile.error');
    }
  };

  const handleSwitchNamedProfile = async (profileId: string) => {
    try {
      const switched = await routewardClient.switchNamedProfile(profileId);
      const list = await routewardClient.listNamedProfiles();
      setNamedProfiles(list);
      pushToast(t('app.toast.profile.switched', { name: switched.name }), 'info');
    } catch (err) {
      pushErrorToast(err, 'app.toast.profile.error');
    }
  };

  const handleDeleteNamedProfile = async (profileId: string) => {
    try {
      const list = await routewardClient.deleteNamedProfile(profileId);
      setNamedProfiles(list);
      pushToast(t('app.toast.profile.deleted'), 'warning');
    } catch (err) {
      pushErrorToast(err, 'app.toast.profile.error');
    }
  };

  /**
   * Saves the current profile under a unique, localized backup name before it
   * is overwritten. Returns the backup (id when the daemon reports it) or null
   * after showing an error toast, in which case the caller must not overwrite.
   */
  const backupCurrentProfile = async (
    nameKey: string,
    failedKey: string
  ): Promise<{ name: string; profileId: string | null } | null> => {
    const now = new Date();
    const pad = (value: number) =>
      String(value).padStart(UI_CONFIG.RESET_BACKUP.STAMP_FIELD_PAD_WIDTH, '0');
    const stamp = `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
    const baseName = t(nameKey, { stamp });
    let takenNames = new Set<string>();
    try {
      const existingProfiles = await routewardClient.listNamedProfiles();
      takenNames = new Set(existingProfiles.map((p) => p.name.trim().toLowerCase()));
    } catch (err) {
      console.warn('RouteWard profile list before backup failed', err);
    }
    let backupName = baseName;
    for (
      let suffix = UI_CONFIG.RESET_BACKUP.FIRST_COLLISION_SUFFIX;
      takenNames.has(backupName.toLowerCase()) &&
      suffix <= UI_CONFIG.RESET_BACKUP.MAX_COLLISION_SUFFIX;
      suffix += 1
    ) {
      backupName = `${baseName} ${suffix}`;
    }
    // The backup must succeed before anything is overwritten.
    try {
      const list = await routewardClient.saveNamedProfile(undefined, backupName);
      const saved = Array.isArray(list)
        ? list.find((p) => p.name === backupName)
        : undefined;
      return { name: backupName, profileId: saved?.profileId ?? null };
    } catch (err) {
      console.warn('RouteWard backup before overwrite failed', err);
      pushToast(t(failedKey), 'error');
      return null;
    }
  };

  const handleResetToDefaults = async () => {
    if (!daemonConnected) {
      pushToast(t('app.toast.profile.reset_offline'), 'error');
      return;
    }
    const backup = await backupCurrentProfile(
      'app.toast.profile.reset_backup_name',
      'app.toast.profile.reset_backup_failed'
    );
    if (!backup) {
      return;
    }
    try {
      await routewardClient.importProfileJson(
        JSON.stringify(DEFAULT_PROFILE_DATA)
      );
      const list = await routewardClient.listNamedProfiles();
      setNamedProfiles(list);
      pushToast(
        t('app.toast.profile.reset_done', { name: backup.name }),
        'success'
      );
    } catch (err) {
      pushErrorToast(err, 'app.toast.profile.error');
    }
  };

  /**
   * Imports a RouteWard profile JSON after saving the current profile as a
   * named backup. The import is skipped when the backup fails; the success
   * toast stays on screen with an Undo that restores the backup.
   */
  const importProfileWithBackup = async (json: string): Promise<void> => {
    const backup = await backupCurrentProfile(
      'app.toast.profile.import_backup_name',
      'app.toast.profile.import_backup_failed'
    );
    if (!backup) {
      return;
    }
    try {
      await routewardClient.importProfileJson(json);
    } catch (err) {
      pushErrorToast(err, 'app.toast.profile.import_error');
      return;
    }
    const backupId = backup.profileId;
    pushToast(
      t('app.toast.profile.imported_with_backup', { name: backup.name }),
      'success',
      backupId
        ? {
            label: t('app.toast.undo'),
            onAction: () => {
              runMutation(
                () => routewardClient.switchNamedProfile(backupId),
                () => pushToast(t('app.toast.undo_applied'), 'info'),
                'app.toast.profile.error'
              );
            }
          }
        : undefined
    );
  };

  const handleExportProfile = () => {
    const json = routewardClient.exportProfileJson();
    const blob = new Blob([json], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${profileName.toLowerCase().replace(/\s+/g, '-')}.json`;
    a.click();
    URL.revokeObjectURL(url);
    pushToast(t('app.toast.profile.exported'), 'info');
  };

  const handleImportProfileFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        void importProfileWithBackup(reader.result);
      }
    };
    reader.onerror = () => {
      pushToast(t('app.toast.profile.import_error'), 'error');
    };
    reader.readAsText(file);
  };

  const handleDroppedFile = (file: File) => {
    const lowerName = file.name.toLowerCase();
    const isJson = lowerName.endsWith('.json') || file.type === 'application/json';
    const isText =
      lowerName.endsWith('.txt') ||
      lowerName.endsWith('.uri') ||
      file.type === 'text/plain';
    if (!isJson && !isText) {
      pushToast(t('app.dropzone.unsupported'), 'warning');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result !== 'string') return;
      const content = reader.result.trim();
      if (!content) return;
      if (isText) {
        runMutation(
          () => routewardClient.importProxyUris(content),
          (count) => {
            if (count > 0) {
              pushToast(t('app.toast.proxy.imported_uris', { count }));
            } else {
              pushToast(t('app.toast.proxy.clipboard_empty'), 'warning');
            }
          }
        );
        return;
      }
      try {
        const parsed = JSON.parse(content) as Record<string, unknown>;
        const isFoxyProxy =
          Array.isArray(parsed?.data) ||
          Boolean(parsed?.proxyPatterns) ||
          (typeof parsed?.mode === 'string' && !parsed?.profileId);
        if (isFoxyProxy) {
          void routewardClient
            .importFoxyProxyJson(content, [])
            .then((res) => {
              pushToast(
                t('app.toast.foxyproxy.imported', { count: res.rules.length }),
                'success'
              );
            })
            .catch((err: unknown) => {
              pushErrorToast(err, 'app.toast.foxyproxy.import_error');
            });
        } else {
          void importProfileWithBackup(content);
        }
      } catch {
        pushToast(t('app.toast.profile.import_error'), 'error');
      }
    };
    reader.onerror = () => {
      pushToast(t('app.toast.profile.import_error'), 'error');
    };
    reader.readAsText(file);
  };

  return {
    namedProfiles,
    handleSaveNamedProfile,
    handleSwitchNamedProfile,
    handleDeleteNamedProfile,
    handleResetToDefaults,
    handleExportProfile,
    handleImportProfileFile,
    handleDroppedFile
  };
};
