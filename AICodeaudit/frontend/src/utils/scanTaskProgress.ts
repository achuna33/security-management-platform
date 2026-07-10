import { get, post } from './api';

export interface ScanTaskProgress {
  taskId: number;
  status: string;
  progressPercent: number;
  stage: string;
  errorMessage?: string | null;
}

export interface ScanTaskCreateResponse {
  id: number;
  status: string;
  progressPercent?: number;
  progressStage?: string;
  replayed?: boolean;
}

export type ScanUiStep = 1 | 2 | 3;

const TERMINAL_STATUSES = new Set(['success', 'failed', 'cancelled', 'timeout']);

export function isTerminalScanStatus(status: string): boolean {
  return TERMINAL_STATUSES.has(String(status || '').toLowerCase());
}

/** 将流水线 stage 映射为 Web UI 的 [1/3] / [2/3] / [3/3] 步骤 */
export function mapStageToScanStep(stage: string | undefined, isCodeQlEngine: boolean): ScanUiStep {
  const normalized = String(stage || '').toUpperCase();
  if (
    normalized === 'PARSE_CALLGRAPH'
    || normalized === 'PREPARE'
    || normalized === 'QUEUED'
    || normalized === 'PENDING'
  ) {
    return 1;
  }
  if (normalized === 'SAST_SCAN') {
    return 2;
  }
  if (
    normalized === 'COMPONENT_SCAN'
    || normalized === 'PERSIST'
    || normalized === 'COMPLETED'
  ) {
    return 3;
  }
  return isCodeQlEngine ? 2 : 2;
}

export function formatScanStatusLabel(
  stage: string | undefined,
  isCodeQlEngine: boolean,
  progressPercent: number
): string {
  const normalized = String(stage || '').toUpperCase();
  const pct = Math.round(progressPercent || 0);

  if (normalized === 'PARSE_CALLGRAPH') {
    return `[1/3] 构建调用图（${pct}%）`;
  }
  if (normalized === 'PREPARE' || normalized === 'QUEUED') {
    return isCodeQlEngine ? `[1/3] 准备扫描（${pct}%）` : `[1/3] 准备解析（${pct}%）`;
  }
  if (normalized === 'SAST_SCAN') {
    return isCodeQlEngine
      ? `[2/3] CodeQL 扫描中（${pct}%）`
      : `[2/3] SAST 规则扫描中（${pct}%）`;
  }
  if (normalized === 'COMPONENT_SCAN') {
    return `[3/3] 组件漏洞扫描中（${pct}%）`;
  }
  if (normalized === 'PERSIST') {
    return `[3/3] 汇总扫描结果（${pct}%）`;
  }
  if (normalized === 'COMPLETED') {
    return '扫描完成';
  }
  if (normalized === 'FAILED' || normalized === 'TIMEOUT' || normalized === 'CANCELLED') {
    return `扫描结束：${normalized}`;
  }
  return `[2/3] 扫描进行中（${pct}%）`;
}

export type ScanMode = 'full' | 'incremental';

export interface ScanTaskDefaults {
  defaultScanMode: ScanMode | 'auto';
  globalDefaultScanMode?: ScanMode | 'auto';
  effectiveScanMode?: ScanMode | 'auto';
  firstScan?: boolean;
}

export async function fetchScanTaskDefaults(projectId?: number): Promise<ScanTaskDefaults> {
  const query = projectId != null ? `?projectId=${projectId}` : '';
  return get<ScanTaskDefaults>(`/api/scan-tasks/defaults${query}`);
}

export async function createScanTask(payload: {
  projectId: number;
  revision?: string;
  overwrite?: boolean;
  skipCallGraph?: boolean;
  triggerSource?: string;
  force?: boolean;
  scanMode?: ScanMode;
  baseRevision?: string;
  baseTaskId?: number;
}): Promise<ScanTaskCreateResponse> {
  const force = payload.force ?? payload.overwrite ?? false;
  const query = force ? '?force=true' : '';
  return post<ScanTaskCreateResponse>(`/api/scan-tasks${query}`, {
    projectId: payload.projectId,
    revision: payload.revision ?? 'latest',
    overwrite: payload.overwrite ?? false,
    skipCallGraph: payload.skipCallGraph,
    triggerSource: payload.triggerSource ?? 'web-ui',
    force,
    scanMode: payload.scanMode,
    baseRevision: payload.baseRevision,
    baseTaskId: payload.baseTaskId,
  });
}

export async function fetchScanTaskProgress(taskId: number): Promise<ScanTaskProgress> {
  return get<ScanTaskProgress>(`/api/audit-tasks/${taskId}/progress`);
}

export async function pollScanTaskUntilDone(
  taskId: number,
  onProgress: (progress: ScanTaskProgress) => void,
  options?: { intervalMs?: number; maxWaitMs?: number }
): Promise<ScanTaskProgress> {
  const intervalMs = options?.intervalMs ?? 1000;
  const maxWaitMs = options?.maxWaitMs ?? 60 * 60 * 1000;
  const startedAt = Date.now();

  while (Date.now() - startedAt < maxWaitMs) {
    const progress = await fetchScanTaskProgress(taskId);
    onProgress(progress);
    if (isTerminalScanStatus(progress.status)) {
      return progress;
    }
    await new Promise<void>((resolve) => setTimeout(resolve, intervalMs));
  }

  throw new Error('扫描超时，请稍后在任务列表中查看进度');
}

/** 任务列表页展示用 */
export function formatStageForTaskList(stage: string | undefined): string {
  const normalized = String(stage || '').toUpperCase();
  switch (normalized) {
    case 'PREPARE':
      return '准备中';
    case 'PARSE_CALLGRAPH':
      return '构建调用图';
    case 'SAST_SCAN':
      return 'SAST 扫描';
    case 'COMPONENT_SCAN':
      return '组件漏洞扫描';
    case 'PERSIST':
      return '汇总结果';
    case 'COMPLETED':
      return '已完成';
    case 'FAILED':
      return '失败';
    case 'TIMEOUT':
      return '超时';
    case 'CANCELLED':
      return '已取消';
    default:
      return stage || '—';
  }
}

export function formatTaskStatusLabel(status: string): string {
  switch (String(status || '').toLowerCase()) {
    case 'pending':
      return '待执行';
    case 'running':
      return '执行中';
    case 'success':
      return '已完成';
    case 'failed':
      return '失败';
    case 'cancelled':
      return '已取消';
    case 'timeout':
      return '超时';
    default:
      return status || '—';
  }
}
