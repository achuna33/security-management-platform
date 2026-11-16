import { get, post, patch } from './api';
import { normalizeAnalysisEngine } from './analysisEngine';

export interface ScanTaskProgress {
  taskId: number;
  status: string;
  progressPercent: number;
  stage: string;
  engine?: string | null;
  message?: string | null;
  errorMessage?: string | null;
  /** 阶段时间线（/progress 端点透出；旧任务可能缺席）。 */
  stageEvents?: StageEvent[];
}

/** audit_task_stage_events 行：每阶段一行，started/ended/percent/detail（真实耗时口径）。 */
export interface StageEvent {
  stage: string;
  ordinal: number;
  percent?: number | null;
  detail?: string | null;
  startedAt?: string | null;
  endedAt?: string | null;
  terminal: boolean;
}

export interface TaskProgressWithEvents {
  status?: string;
  progressPercent?: number | null;
  stage?: string | null;
  message?: string | null;
  stageEvents?: StageEvent[];
}

/** 阶段事件耗时：已结束显示耗时；进行中（传 nowMs）显示"已 XmYs"；缺时间返回空串。 */
export function formatStageEventDuration(event: StageEvent, nowMs?: number): string {
  if (!event.startedAt) {
    return '';
  }
  const start = new Date(event.startedAt).getTime();
  if (!Number.isFinite(start)) {
    return '';
  }
  let end: number;
  if (event.endedAt) {
    end = new Date(event.endedAt).getTime();
  } else if (nowMs != null) {
    end = nowMs;
  } else {
    return '';
  }
  if (!Number.isFinite(end) || end < start) {
    return '';
  }
  const seconds = Math.round((end - start) / 1000);
  if (seconds < 60) {
    return `${seconds}s`;
  }
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) {
    return `${minutes}m${seconds % 60}s`;
  }
  return `${Math.floor(minutes / 60)}h${minutes % 60}m`;
}

export interface ScanTaskCreateResponse {
  id: number;
  status: string;
  progressPercent?: number;
  progressStage?: string;
  replayed?: boolean;
}

export type ScanUiStep = 1 | 2 | 3;
export type ScanEngineKind = 'sast' | 'codeql' | 'ai-mem';

const TERMINAL_STATUSES = new Set(['success', 'failed', 'cancelled', 'timeout']);

export function isTerminalScanStatus(status: string): boolean {
  return TERMINAL_STATUSES.has(String(status || '').toLowerCase());
}

export function resolveScanEngineKind(engine?: string | null): ScanEngineKind {
  const value = normalizeAnalysisEngine(engine);
  if (value === 'CODEQL') {
    return 'codeql';
  }
  if (value === 'AI_MEM') {
    return 'ai-mem';
  }
  return 'sast';
}

function isAiAuditStage(stage: string, engineKind: ScanEngineKind): boolean {
  return stage === 'AI_AUDIT' || engineKind === 'ai-mem';
}

export function scanStepCount(engineKind: ScanEngineKind): 2 | 3 {
  return engineKind === 'ai-mem' ? 2 : 3;
}

/** 将流水线 stage 映射为 Web UI 步骤 */
export function mapStageToScanStep(stage: string | undefined, engineKind: ScanEngineKind = 'sast'): ScanUiStep {
  const normalized = String(stage || '').toUpperCase();
  if (engineKind === 'ai-mem') {
    if (
      normalized === 'PREPARE'
      || normalized === 'QUEUED'
      || normalized === 'PENDING'
    ) {
      return 1;
    }
    return 2;
  }
  if (
    normalized === 'PARSE_CALLGRAPH'
    || normalized === 'PREPARE'
    || normalized === 'QUEUED'
    || normalized === 'PENDING'
  ) {
    return 1;
  }
  if (normalized === 'SAST_SCAN' || normalized === 'AI_AUDIT') {
    return 2;
  }
  if (
    normalized === 'COMPONENT_SCAN'
    || normalized === 'PERSIST'
    || normalized === 'COMPLETED'
  ) {
    return 3;
  }
  return 2;
}

export function formatScanStatusLabel(
  stage: string | undefined,
  engineKind: ScanEngineKind,
  progressPercent: number,
  detail?: string | null
): string {
  const normalized = String(stage || '').toUpperCase();
  const pct = Math.round(progressPercent || 0);
  const extra = String(detail || '').trim();

  if (engineKind === 'ai-mem') {
    if (normalized === 'PREPARE' || normalized === 'QUEUED' || normalized === 'PENDING') {
      return `[1/2] 准备审计（${pct}%）`;
    }
    if (normalized === 'PERSIST') {
      return `[2/2] 汇总审计结果（${pct}%）`;
    }
    if (normalized === 'COMPLETED') {
      return 'AI 巡检完成';
    }
    if (normalized === 'FAILED' || normalized === 'TIMEOUT' || normalized === 'CANCELLED') {
      return extra ? `审计结束：${extra}` : '审计失败';
    }
    const base = `[2/2] AI 巡检中（${pct}%）`;
    return extra ? `${base} · ${extra}` : base;
  }

  if (normalized === 'PARSE_CALLGRAPH') {
    return `[1/3] 构建调用图（${pct}%）`;
  }
  if (normalized === 'PREPARE' || normalized === 'QUEUED') {
    return engineKind === 'codeql' ? `[1/3] 准备扫描（${pct}%）` : `[1/3] 准备解析（${pct}%）`;
  }
  if (normalized === 'SAST_SCAN' || normalized === 'AI_AUDIT') {
    if (isAiAuditStage(normalized, engineKind)) {
      return `[2/3] AI 巡检中（${pct}%）`;
    }
    return engineKind === 'codeql'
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

export function formatScanButtonLabel(
  scanning: boolean,
  step: ScanUiStep,
  engineKind: ScanEngineKind
): string {
  if (!scanning) {
    return '发起扫描';
  }
  if (engineKind === 'ai-mem') {
    return step === 1 ? '[1/2] 准备中…' : '[2/2] AI 巡检中…';
  }
  if (step === 1) return '[1/3] 解析中…';
  if (step === 2) return '[2/3] 审计中…';
  return '[3/3] 组件扫描中…';
}

export function formatScanFlowCaption(step: ScanUiStep, engineKind: ScanEngineKind): string {
  const total = scanStepCount(engineKind);
  return engineKind === 'ai-mem'
    ? `AI 巡检 · 步骤 ${Math.min(step, total)}/${total}`
    : `一键流程 · 步骤 ${step}/${total}`;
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

/** 终止扫描中任务：置取消标记并中断流水线线程，任务通常数秒内转 cancelled。 */
export async function cancelScanTask(taskId: number): Promise<void> {
  await patch<void>(`/api/audit-tasks/${taskId}/cancel`, undefined);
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
export function formatStageForTaskList(stage: string | undefined, engine?: string | null): string {
  const normalized = String(stage || '').toUpperCase();
  const engineKind = resolveScanEngineKind(engine);
  switch (normalized) {
    case 'PREPARE':
      return engineKind === 'ai-mem' ? '准备 AI 巡检' : '准备中';
    case 'PARSE_CALLGRAPH':
      return '构建调用图';
    case 'AI_AUDIT':
      return 'AI 巡检';
    case 'SAST_SCAN':
      if (engineKind === 'ai-mem') return 'AI 巡检';
      if (engineKind === 'codeql') return 'CodeQL 扫描';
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

export function formatScanErrorMessage(raw?: string | null, engineKind: ScanEngineKind = 'sast'): string {
  let text = String(raw || '').trim();
  text = text.replace(/^(java\.util\.concurrent\.)?ExecutionException:\s*/g, '');
  text = text.replace(/^java\.lang\.\w+(Exception|Error):\s*/g, '');
  text = text.replace(/^Pi Agent 模型调用失败:\s*/i, '');
  text = text.replace(/^GLM 调用失败：\s*/i, '');
  text = text.replace(/^技能引擎模型调用失败：\s*/i, '');
  if (!text) {
    return engineKind === 'ai-mem' ? '巡检引擎模型调用失败' : '扫描失败';
  }
  if (/余额不足|无可用资源包|1113|insufficient_quota|quota/i.test(text)) {
    return '巡检引擎模型调用失败：模型供应商余额不足或无可用资源包，请充值或更换模型后重试。';
  }
  if (engineKind === 'ai-mem') {
    return text.startsWith('技能引擎') || text.startsWith('模型') ? text : `巡检引擎模型调用失败：${text}`;
  }
  return text;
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
