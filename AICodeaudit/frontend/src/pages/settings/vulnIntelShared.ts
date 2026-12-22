import type { VulnIntelStatus, VulnIntelSyncRun } from '../../contexts/VulnIntelSyncContext';

/**
 * 漏洞情报相关的纯函数与类型：「漏洞情报库」页和「SCA 设置」页（过期提示）共用。
 * 从原 ScaSettings.tsx 拆出，SCA 页拆分后两处都需要这些定义。
 */

export const SYNC_BUTTON_LABEL = '检查并同步';

export interface SyncHistoryPage {
  content: VulnIntelSyncRun[];
  totalElements: number;
  totalPages: number;
  currentPage: number;
  size: number;
}

export interface VulnIntelDownloadUrl {
  ecosystem: string;
  label: string;
  downloadUrl: string;
}

export interface VulnIntelSyncSettings {
  ignoreSystemProxy: boolean;
  proxyEnabled: boolean;
  proxyHost: string;
  proxyPort: number;
  proxyUsername: string;
  proxyPasswordConfigured: boolean;
  osvBucketBase: string;
  downloadUrls: VulnIntelDownloadUrl[];
}

export interface VulnIntelSyncSettingsForm {
  ignoreSystemProxy: boolean;
  proxyEnabled: boolean;
  proxyHost: string;
  proxyPort: number;
  proxyUsername: string;
  proxyPassword: string;
}

export const OPERATION_LABELS: Record<string, string> = {
  sync: '在线同步',
  import: '离线导入',
  import_batch: '批量离线导入',
  nvd_enrich: 'NVD 补强',
};

export const STATUS_TAG: Record<string, { color: string; text: string }> = {
  running: { color: 'processing', text: '进行中' },
  success: { color: 'success', text: '成功' },
  failed: { color: 'error', text: '失败' },
};

export const TRIGGER_LABELS: Record<string, string> = {
  manual: '手动',
  scheduled: '定时',
};

export const formatDuration = (seconds?: number | null) => {
  if (seconds == null || seconds <= 0) return '—';
  if (seconds < 60) return `${seconds} 秒`;
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  if (mins < 60) return secs > 0 ? `${mins} 分 ${secs} 秒` : `${mins} 分`;
  const hours = Math.floor(mins / 60);
  const remainMins = mins % 60;
  return remainMins > 0 ? `${hours} 小时 ${remainMins} 分` : `${hours} 小时`;
};

export const formatSyncTime = (iso?: string) => {
  if (!iso) return null;
  return iso.replace('T', ' ').slice(0, 16);
};

export const buildFreshnessAlert = (
  intelStatus: VulnIntelStatus,
  canSync: boolean
): { type: 'error' | 'warning'; message: string; description: string } | null => {
  if (!intelStatus || intelStatus.syncing) return null;

  const days = intelStatus.daysSinceLastSuccessSync;
  const threshold = intelStatus.staleThresholdDays ?? 7;
  const lastAt = formatSyncTime(intelStatus.lastSuccessSyncAt);
  const retryHint = canSync ? `请点击「${SYNC_BUTTON_LABEL}」立即重试。` : '请联系管理员执行同步。';

  if (intelStatus.lastSyncFailed) {
    const err = intelStatus.lastRun?.errorMessage;
    const stalePart =
      days != null
        ? `距上次成功更新已 ${days} 天（超过 ${threshold} 天将视为过期）。`
        : '本地漏洞库尚未有过成功更新记录。';
    return {
      type: 'error',
      message: '漏洞库更新失败',
      description: [err, stalePart, retryHint].filter(Boolean).join(' '),
    };
  }

  if (intelStatus.stale) {
    if (days == null) {
      return {
        type: 'warning',
        message: '漏洞库从未成功更新',
        description: `建议尽快完成首次同步。${retryHint}`,
      };
    }
    return {
      type: 'warning',
      message: `漏洞库已 ${days} 天未更新`,
      description: `已超过 ${threshold} 天的更新周期${
        lastAt ? `（上次成功：${lastAt}）` : ''
      }。${retryHint}`,
    };
  }

  return null;
};
