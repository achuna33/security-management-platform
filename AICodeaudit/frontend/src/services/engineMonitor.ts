/**
 * 运维监控「扫描引擎」Tab API 服务层：安装命令（生成/记录/撤销）与离线实例记录治理。
 * 页面组件一律通过本模块访问后端，不再散落硬编码 URL（对齐 sastRuleService 约定）。
 */
import { get, post, del } from '../utils/api';

const INSTALL_BASE = '/api/system-monitor/engines/install-commands';
const INSTANCES_BASE = '/api/system-monitor/engines/instances';

// ---------------- 类型 ----------------

export type InstallStatus =
  | 'CREATED'
  | 'DOWNLOADING'
  | 'INSTALLING'
  | 'SUCCEEDED'
  | 'FAILED'
  | 'EXPIRED'
  | 'REVOKED';

export interface InstallableEngine {
  engineCode: string;
  engineName: string;
  defaultPort: number;
  runtimeLabel: string;
  runtimeCheck: string;
  packageReady: boolean;
  packageVersion: string | null;
  packageSizeBytes: number | null;
  workerTokenConfigured: boolean;
  dispatchEnabled: boolean;
}

export interface InstallSettings {
  enabled: boolean;
  advertisedBaseUrl: string;
  tokenTtlMinutes: number;
}

export interface InstallCommandView {
  id: number;
  token: string;
  tokenShort: string;
  engineCode: string;
  engineName: string;
  serverBaseUrl: string;
  status: InstallStatus;
  expiresAt: string | null;
  createdAt: string | null;
  createdBy: string | null;
  executedAt: string | null;
  executedHostname: string | null;
  executedIp: string | null;
  executedPort: number | null;
  boundInstanceKey: string | null;
  artifactAccessible: boolean | null;
  packageVersion: string | null;
  resultMessage: string | null;
  command?: string;
}

export interface CreateInstallCommandPayload {
  engineCode: string;
  serverBaseUrl?: string;
  ttlMinutes?: number;
  portOverride?: number | null;
}

export interface InstanceCleanupResult {
  matched: number;
  deleted: number;
  dryRun: boolean;
  byEngine: Record<string, number>;
}

export interface InstanceCleanupParams {
  engineCode?: string;
  offlineBeforeDays?: number;
  keepGraceful?: boolean;
}

// ---------------- 安装命令 ----------------

export const fetchInstallableEngines = (): Promise<InstallableEngine[]> =>
  get<InstallableEngine[]>(`${INSTALL_BASE}/installable-engines`);

export const fetchInstallSettings = (): Promise<InstallSettings> =>
  get<InstallSettings>(`${INSTALL_BASE}/settings`);

export const createInstallCommand = (
  payload: CreateInstallCommandPayload,
): Promise<InstallCommandView> => post<InstallCommandView>(INSTALL_BASE, payload);

export const fetchInstallCommands = (): Promise<InstallCommandView[]> =>
  get<InstallCommandView[]>(INSTALL_BASE);

export const revokeInstallCommand = (id: number): Promise<void> => del(`${INSTALL_BASE}/${id}`);

// ---------------- 离线实例记录治理 ----------------

export const previewInstanceCleanup = (params: InstanceCleanupParams): Promise<InstanceCleanupResult> => {
  const query = new URLSearchParams();
  if (params.engineCode) query.set('engineCode', params.engineCode);
  if (params.offlineBeforeDays != null) query.set('offlineBeforeDays', String(params.offlineBeforeDays));
  if (params.keepGraceful != null) query.set('keepGraceful', String(params.keepGraceful));
  return get<InstanceCleanupResult>(`${INSTANCES_BASE}/cleanup/preview?${query.toString()}`);
};

export const cleanupInstances = (params: InstanceCleanupParams): Promise<InstanceCleanupResult> =>
  post<InstanceCleanupResult>(`${INSTANCES_BASE}/cleanup`, params);
