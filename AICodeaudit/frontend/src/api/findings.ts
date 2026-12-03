import { createAuthHeaders, get, patch, post } from '../utils/api';
import type {
  AiCalibration,
  AssignableUser,
  FindingActivity,
  FindingComment,
  FindingListResponse,
  FindingStatus,
  NextStepCounts,
  OpsMetrics,
  ProjectFindingRow,
  RetestSummary,
  UsageEventInput,
} from '../types/finding';

/**
 * 漏洞台账接口客户端（/api/projects/{projectId}/findings…）。
 *
 * 列表、队列、概览一律用 `view=light`：不带 AI 审计全文，行里只有判断所需的轻字段。
 * 需要全文时按 id 单独取（见 getFindingDetail）。
 */
const base = (projectId: number | string) => `/api/projects/${projectId}`;

export type FindingListParams = {
  view?: 'light';
  page?: number;
  size?: number;
  kind?: string;
  status?: string;
  severity?: string;
  /** 只取在该任务出现记录里的台账项（= 本次扫描检出）。 */
  seenInTaskId?: number | null;
  /** 指定台账 id（逗号分隔），用于处置后局部刷新。 */
  ids?: number[];
  aiConclusion?: string;
  assigneeUserId?: number | null;
  overdue?: boolean;
  keyword?: string;
  nextStep?: string;
  orderBy?: 'severity' | 'firstSeen' | 'lastSeen' | 'dueDate';
  /** 以下四项只有跨项目接口（listFindingsAcrossProjects）支持；单项目接口只收单值 severity / status。 */
  severities?: string[];
  statuses?: string[];
  projectIds?: number[];
  businessLineId?: number | null;
  systemId?: number | null;
};

const toQuery = (params: Record<string, unknown>): string => {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value == null || value === '') continue;
    search.set(key, Array.isArray(value) ? value.join(',') : String(value));
  }
  const text = search.toString();
  return text ? `?${text}` : '';
};

export const listFindings = async (
  projectId: number | string,
  params: FindingListParams = {}
): Promise<FindingListResponse> =>
  get<FindingListResponse>(`${base(projectId)}/findings${toQuery({ view: 'light', ...params })}`);

/** 单条台账（带 AI 审计全文）：详情页的处置流水、AI 结论卡用。 */
export const getFindingDetail = async (
  projectId: number | string,
  findingId: number
): Promise<ProjectFindingRow> => get<ProjectFindingRow>(`${base(projectId)}/findings/${findingId}`);

export const getNextStepCounts = async (
  projectId: number | string,
  taskId?: number | null
): Promise<NextStepCounts> =>
  get<NextStepCounts>(`${base(projectId)}/findings/next-step-counts${toQuery({ taskId })}`);

export type FixClusterSummary = {
  key: string;
  rule: string;
  file: string;
  count: number;
  severity: string;
  findingIds: number[];
  sampleFindingId?: number | null;
};

export const getFixClusters = async (
  projectId: number | string,
  taskId?: number | null
): Promise<FixClusterSummary[]> =>
  get<FixClusterSummary[]>(`${base(projectId)}/findings/fix-clusters${toQuery({ taskId })}`);

export const listPendingAutoClose = async (projectId: number | string): Promise<ProjectFindingRow[]> =>
  get<ProjectFindingRow[]>(`${base(projectId)}/findings/pending-auto-close?view=light`);

export const getAssignableUsers = async (projectId: number | string): Promise<AssignableUser[]> =>
  get<AssignableUser[]>(`${base(projectId)}/assignable-users`);

export const getOpsMetrics = async (
  projectId: number | string,
  params: { taskId?: number | null; engine?: string | null } = {}
): Promise<OpsMetrics> => get<OpsMetrics>(`${base(projectId)}/ops-metrics${toQuery(params)}`);

export const listActivity = async (
  projectId: number | string,
  findingId: number
): Promise<FindingActivity[]> =>
  get<FindingActivity[]>(`${base(projectId)}/findings/${findingId}/activity`);

export const listComments = async (
  projectId: number | string,
  findingId: number
): Promise<FindingComment[]> =>
  get<FindingComment[]>(`${base(projectId)}/findings/${findingId}/comments`);

export const updateFindingStatus = async (
  projectId: number | string,
  findingId: number,
  body: { status: FindingStatus; remark?: string; resolutionType?: string; statusExpiresAt?: string }
): Promise<ProjectFindingRow> =>
  patch<ProjectFindingRow>(`${base(projectId)}/findings/${findingId}/status`, body);

export const assignFinding = async (
  projectId: number | string,
  findingId: number,
  body: { assigneeUserId: number; dueDate?: string; remark?: string }
): Promise<ProjectFindingRow> =>
  patch<ProjectFindingRow>(`${base(projectId)}/findings/${findingId}/assign`, body);

export const addComment = async (
  projectId: number | string,
  findingId: number,
  content: string
): Promise<FindingComment> =>
  post<FindingComment>(`${base(projectId)}/findings/${findingId}/comments`, { content });

export const acceptAiSuggestion = async (
  projectId: number | string,
  findingId: number
): Promise<ProjectFindingRow> =>
  post<ProjectFindingRow>(`${base(projectId)}/findings/${findingId}/accept-ai-suggestion`, {});

export const dissentAi = async (
  projectId: number | string,
  findingId: number,
  reason: string
): Promise<FindingActivity> =>
  post<FindingActivity>(`${base(projectId)}/findings/${findingId}/ai-dissent`, { reason });

export const requestRetest = async (
  projectId: number | string,
  findingId: number,
  remark?: string
): Promise<FindingActivity> =>
  post<FindingActivity>(`${base(projectId)}/findings/${findingId}/retest-request`, remark ? { remark } : {});

export const confirmAutoClose = async (
  projectId: number | string,
  findingId: number
): Promise<ProjectFindingRow> =>
  post<ProjectFindingRow>(`${base(projectId)}/findings/${findingId}/confirm-auto-close`, {});

export const rejectAutoClose = async (
  projectId: number | string,
  findingId: number,
  reason?: string
): Promise<ProjectFindingRow> =>
  post<ProjectFindingRow>(`${base(projectId)}/findings/${findingId}/reject-auto-close`, reason ? { reason } : {});

export type BatchStatusResult = { updated?: number; failed?: number; failedIds?: number[] };

export const batchUpdateStatus = async (
  projectId: number | string,
  body: { findingIds: number[]; status: FindingStatus; remark?: string }
): Promise<BatchStatusResult> =>
  post<BatchStatusResult>(`${base(projectId)}/findings/batch-status`, body);

export type FindingDiffResponse = {
  projectId?: number;
  baseTaskId?: number;
  targetTaskId?: number;
  baselineAvailable?: boolean;
  summary?: { added?: number; fixed?: number; regressed?: number; unchanged?: number };
  comparisonSummary?: { added?: number; fixed?: number; unchanged?: number };
  lifecycleSummary?: Record<string, number>;
  added?: Array<Record<string, unknown>>;
  fixed?: Array<Record<string, unknown>>;
  regressed?: Array<Record<string, unknown>>;
};

export const getFindingDiff = async (
  projectId: number | string,
  baseTaskId: number,
  targetTaskId: number
): Promise<FindingDiffResponse> =>
  get<FindingDiffResponse>(
    `${base(projectId)}/findings/diff${toQuery({ baseTaskId, targetTaskId })}`
  );

/** 通报：把已确认漏洞推送到漏洞运营（已有接口，路径不在 /api/projects 下）。 */
export const syncToVulnOps = async (
  projectId: number | string
): Promise<{
  findingCount?: number;
  totalFindings?: number;
  skipped?: number;
  created?: number;
  updated?: number;
  partial?: number;
  failed?: number;
  error?: string;
}> => post(`/api/integrations/vuln-ops/finding-sync/projects/${projectId}`, {});

/* ───────────────────────── 结果体验 v2（TODO-240）新增接口 ───────────────────────── */

/**
 * 跨项目台账（全局「扫描漏洞」页）：行结构与单项目列表相同，另带所属项目 / 系统名称，
 * 以及逐行的 notifyApplicable / aiAuditEnabled（各项目不同，不能放在响应层）。
 */
export const listFindingsAcrossProjects = async (params: FindingListParams = {}): Promise<FindingListResponse> =>
  get<FindingListResponse>(`/api/finding-ledger${toQuery({ view: 'light', ...params })}`);

/** 跨项目的「下一步」计数；筛选参数与列表一致（nextStep 除外）。 */
export const getAcrossProjectsNextStepCounts = async (
  params: Omit<FindingListParams, 'nextStep' | 'page' | 'size' | 'view'> = {}
): Promise<NextStepCounts> =>
  get<NextStepCounts>(`/api/finding-ledger/next-step-counts${toQuery({ ...params })}`);

/** 复测结论单：一次扫描验证了哪些已发起复测的漏洞，三态之和等于名单条数。 */
export const getRetestSummary = async (
  projectId: number | string,
  taskId?: number | null
): Promise<RetestSummary> =>
  get<RetestSummary>(`${base(projectId)}/retests/summary${toQuery({ taskId })}`);

/** 一致率：AI 结论与人工结论的一致比例，带样本量与窗口；样本不足时 rate 为 null。 */
export const getAiCalibration = async (
  projectId: number | string,
  params: { windowDays?: number } = {}
): Promise<AiCalibration> => get<AiCalibration>(`${base(projectId)}/ai-calibration${toQuery(params)}`);

/** 批量发起复测：只对已确认的条目生效，返回成功数与失败 id。 */
export const batchRequestRetest = async (
  projectId: number | string,
  body: { findingIds: number[]; remark?: string }
): Promise<BatchStatusResult> => post<BatchStatusResult>(`${base(projectId)}/findings/batch-retest`, body);

/**
 * 埋点上报：fire-and-forget。不走通用 post——通用 post 遇到 401/403 会整页跳登录，
 * 一条埋点不该把人从当前页面带走；失败静默，绝不影响业务操作。
 * keepalive 让页面跳转（例如从概览点进工作队列）时已排队的上报仍然发得出去。
 */
export const trackUsageEvent = (event: UsageEventInput): void => {
  if (typeof window === 'undefined' || typeof fetch !== 'function') return;
  try {
    void fetch('/api/usage-events', {
      method: 'POST',
      headers: createAuthHeaders(),
      body: JSON.stringify(event),
      keepalive: true,
    }).catch(() => undefined);
  } catch {
    // 埋点失败不影响业务
  }
};
