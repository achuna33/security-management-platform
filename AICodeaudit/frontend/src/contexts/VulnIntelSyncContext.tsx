import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from 'react';
import { message } from 'antd';
import { get, post, getToken } from '../utils/api';
import { getStoredUser } from '../utils/authz';

export interface VulnIntelSyncRun {
  id: number;
  operation?: string;
  ecosystem: string;
  status: string;
  filesProcessed?: number;
  entriesUpserted?: number;
  errorMessage?: string | null;
  currentEcosystem?: string;
  syncStage?: string;
  progressPercent?: number;
  expectedFiles?: number;
  currentEcosystemFilesProcessed?: number;
  triggerSource?: string;
  forceFullDownload?: boolean;
  workerPid?: number;
  durationSeconds?: number;
}

export interface VulnIntelStatus {
  enabled: boolean;
  syncing: boolean;
  totalEntries: number;
  cveMetadataCount: number;
  entriesByEcosystem: Record<string, number>;
  lastSuccessSync: Record<string, string>;
  progressPercent?: number;
  activeRun?: VulnIntelSyncRun;
  lastRun?: VulnIntelSyncRun;
  scheduledSyncEnabled?: boolean;
  lastSuccessSyncAt?: string;
  daysSinceLastSuccessSync?: number | null;
  stale?: boolean;
  staleThresholdDays?: number;
  lastSyncFailed?: boolean;
}

interface VulnIntelSyncContextValue {
  status: VulnIntelStatus | null;
  syncing: boolean;
  loading: boolean;
  canSync: boolean;
  refreshStatus: () => Promise<VulnIntelStatus | null>;
  startSync: (force?: boolean) => Promise<void>;
}

const VulnIntelSyncContext = createContext<VulnIntelSyncContextValue | null>(null);

const POLL_INTERVAL_MS = 3000;

const ecoFilesProcessed = (run?: VulnIntelSyncRun): number =>
  run?.currentEcosystemFilesProcessed ?? run?.filesProcessed ?? 0;

const stageLabel = (run?: VulnIntelSyncRun): string => {
  if (!run) return '正在同步漏洞库…';
  const eco = run.currentEcosystem || run.ecosystem;
  const stage = run.syncStage || '';
  if (stage === 'starting') return '正在启动同步任务…';
  if (stage === 'downloading') return `正在下载 ${eco} OSV 数据包…`;
  if (stage === 'importing') {
    const files = ecoFilesProcessed(run);
    const expected = run.expectedFiles;
    if (expected && expected > 0) {
      return `正在导入 ${eco}（${files.toLocaleString()} / ${expected.toLocaleString()} advisories）…`;
    }
    return `正在导入 ${eco}（已处理 ${files.toLocaleString()} 个 advisory）…`;
  }
  if (stage === 'enriching') return '正在拉取 NVD 元数据…';
  if (stage === 'skipped') return '远端数据未变化，已跳过下载';
  if (run.operation === 'import') return `正在导入离线包（${eco}）…`;
  if (run.operation === 'import_batch') return `正在批量导入离线包（${eco}）…`;
  return '正在同步 OSV 漏洞库（10 大生态）…';
};

/** 导入初期尚无计数时显示「处理中…」，避免长期停在 0% */
const vulnIntelProgressProps = (
  run: VulnIntelSyncRun,
  percent: number
): { percent: number | undefined; format: (p?: number) => string } => {
  const stage = run.syncStage || '';
  const isDownloading = stage === 'downloading';
  const isImporting = stage === 'importing';
  const ecoFiles = ecoFilesProcessed(run);
  const entries = run.entriesUpserted ?? 0;
  const showIndeterminate =
    (isDownloading && percent === 0)
    || (isImporting && percent === 0 && ecoFiles === 0 && entries === 0);
  return {
    percent: showIndeterminate ? undefined : percent,
    format: (p?: number) => {
      if (p != null) return `${p}%`;
      return isDownloading ? '下载中…' : '处理中…';
    },
  };
};

const taskDoneMessage = (status: VulnIntelStatus): string => {
  const run = status.lastRun;
  const staleHint =
    status.daysSinceLastSuccessSync != null
      ? `距上次成功更新已 ${status.daysSinceLastSuccessSync} 天`
      : '尚未有过成功更新';
  if (run?.errorMessage && run.status === 'failed') {
    return `漏洞库更新失败：${run.errorMessage}（${staleHint}）`;
  }
  if (run?.errorMessage) {
    return `同步完成（有提示）：${run.errorMessage}`;
  }
  return '漏洞库已全部同步完成';
};

export const VulnIntelSyncProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [status, setStatus] = useState<VulnIntelStatus | null>(null);
  const [loading, setLoading] = useState(false);
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const wasSyncingRef = useRef(false);
  const startInFlightRef = useRef(false);

  const role = (getStoredUser().role || '').toLowerCase();
  const canSync = role === 'super_admin' || role === 'admin';

  const refreshStatus = useCallback(async () => {
    if (!getToken()) return null;
    try {
      const data = await get<VulnIntelStatus>('/api/vuln-intel/status');
      setStatus(data);
      return data;
    } catch {
      return null;
    }
  }, []);

  const stopPolling = useCallback(() => {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }, []);

  const startPolling = useCallback(() => {
    stopPolling();
    pollRef.current = setInterval(() => {
      refreshStatus();
    }, POLL_INTERVAL_MS);
  }, [refreshStatus, stopPolling]);

  useEffect(() => {
    refreshStatus();
    return () => stopPolling();
  }, [refreshStatus, stopPolling]);

  useEffect(() => {
    const syncing = status?.syncing ?? false;
    if (syncing) {
      startPolling();
    } else {
      stopPolling();
      if (wasSyncingRef.current && status) {
        if (status.lastRun?.status === 'failed') {
          message.error(taskDoneMessage(status));
        } else if (status.lastRun?.errorMessage) {
          message.warning(taskDoneMessage(status));
        } else {
          message.success(taskDoneMessage(status));
        }
      }
    }
    wasSyncingRef.current = syncing;
  }, [status?.syncing, status, startPolling, stopPolling]);

  const startSync = useCallback(async (force = false) => {
    if (startInFlightRef.current || status?.syncing) {
      message.warning('已有漏洞库同步任务在后台运行，请等待完成');
      return;
    }
    startInFlightRef.current = true;
    setLoading(true);
    try {
      const url = force ? '/api/vuln-intel/sync?force=true' : '/api/vuln-intel/sync';
      const res = await post<{ message?: string }>(url, {});
      message.info(res?.message ?? (force ? '强制全量同步已启动' : '漏洞库同步已启动'));
      wasSyncingRef.current = true;
      await refreshStatus();
      startPolling();
    } catch (e: unknown) {
      message.error(e instanceof Error ? e.message : '同步启动失败');
    } finally {
      setLoading(false);
      startInFlightRef.current = false;
    }
  }, [refreshStatus, startPolling, status?.syncing]);

  const value: VulnIntelSyncContextValue = {
    status,
    syncing: (status?.syncing ?? false) || loading,
    loading,
    canSync,
    refreshStatus,
    startSync,
  };

  return (
    <VulnIntelSyncContext.Provider value={value}>
      {children}
    </VulnIntelSyncContext.Provider>
  );
};

export const useVulnIntelSync = (): VulnIntelSyncContextValue => {
  const ctx = useContext(VulnIntelSyncContext);
  if (!ctx) {
    throw new Error('useVulnIntelSync must be used within VulnIntelSyncProvider');
  }
  return ctx;
};

export { stageLabel, vulnIntelProgressProps, ecoFilesProcessed };
