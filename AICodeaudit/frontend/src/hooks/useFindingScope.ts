import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  getAcrossProjectsNextStepCounts,
  getNextStepCounts,
  listFindings,
  listFindingsAcrossProjects,
  type FindingListParams,
} from '../api/findings';
import type { FindingListResponse, NextStepCounts, ProjectFindingRow } from '../types/finding';
import { buildFixClusters, clusterSizeById, type FixCluster } from '../utils/fixCluster';
import { isOverdue, matrixCellKey, resolveNextStep, type NextStepResult } from '../utils/nextStep';

/**
 * 工作队列与扫描概览共用的范围数据。
 *
 * - 范围 `task`：本次扫描检出（在当前任务出现记录里的台账项）+ 待复核修复（项目内全部疑似已修复）。
 * - 范围 `all`：项目全部台账。
 * - 范围 `global`：跨项目台账（全局「扫描漏洞」页），行上逐行带所属项目与 notifyApplicable / aiAuditEnabled。
 * - 3000 条以内：每批 500 条渐进加载，筛选、排序、计数全在客户端（轻量行）。
 * - 超过 3000 条：切到服务端模式，计数与修复点走聚合唱接口，表格走分页与筛选参数。
 *
 * 概览的分组计数和队列的分组计数读的是同一份数据，所以永远相等。
 */
export type ScopeRow = ProjectFindingRow & {
  step: NextStepResult;
  overdue: boolean;
  clusterSize: number;
  /**
   * 行的来源：`task` = 在当前任务的出现记录里（本次扫描检出，含已处置的）；
   * `pending` = 项目内的疑似已修复、本次扫描没有报出。范围是 all / global 时全部为 `task`。
   */
  source: 'task' | 'pending';
};

export type FindingScopeOptions = {
  projectId?: number | string | null;
  taskId?: number | null;
  scope?: 'task' | 'all' | 'global';
  /** 为 false 时不加载（页签未激活）。 */
  active?: boolean;
  clientLimit?: number;
  /**
   * 跨项目范围的计数筛选（项目集合等）：只在服务端计数模式下下传；
   * 客户端模式下计数从行派生，筛选天然同口径。
   */
  countsParams?: Omit<FindingListParams, 'page' | 'size' | 'view' | 'nextStep'>;
};

const PAGE_SIZE = 500;
const DEFAULT_CLIENT_LIMIT = 3000;

const mergeById = (base: Map<number, ProjectFindingRow>, rows: ProjectFindingRow[] | undefined) => {
  for (const row of rows ?? []) {
    if (row?.id != null) base.set(row.id, row);
  }
};

type PageFetch = (params: FindingListParams) => Promise<FindingListResponse>;

/** 渐进取全量（每批 500）：超过 clientLimit 或取完为止。 */
const fetchAllPagesWith = async (
  fetchPage: PageFetch,
  params: FindingListParams,
  limit: number,
  onProgress?: (loaded: number, total: number) => void
): Promise<{ rows: Map<number, ProjectFindingRow>; total: number; truncated: boolean; aiAuditEnabled: boolean; notifyApplicable: boolean }> => {
  const rows = new Map<number, ProjectFindingRow>();
  let page = 0;
  let total = 0;
  let truncated = false;
  let aiAuditEnabled = true;
  let notifyApplicable = false;
  for (;;) {
    const res: FindingListResponse = await fetchPage({ ...params, page, size: PAGE_SIZE });
    aiAuditEnabled = res?.aiAuditEnabled !== false;
    notifyApplicable = res?.notifyApplicable === true;
    total = Number(res?.total ?? 0);
    mergeById(rows, res?.items);
    onProgress?.(rows.size, total);
    if ((res?.items?.length ?? 0) < PAGE_SIZE) break;
    if (rows.size >= limit || rows.size >= total) {
      truncated = rows.size < total;
      break;
    }
    page += 1;
  }
  return { rows, total, truncated, aiAuditEnabled, notifyApplicable };
};

export type FindingScope = {
  rows: ScopeRow[];
  byId: Map<number, ScopeRow>;
  total: number;
  mode: 'client' | 'server';
  loading: boolean;
  progress: { loaded: number; total: number } | null;
  error: string | null;
  aiAuditEnabled: boolean;
  /** 本项目能否通报到漏洞运营（逐行的 notifyApplicable 缺省时用它兜底）。 */
  notifyApplicable: boolean;
  /** 各「下一步」的条数（不含已处置以外的口径差异：已处置只在 all / global 范围出现）。 */
  counts: Record<string, number>;
  /** 「需人工判断」按复核原因再分。 */
  reasonCounts: Record<string, number>;
  /** 判定矩阵：`ai|engine` → 条数。 */
  matrix: Record<string, number>;
  severityCounts: Record<string, number>;
  overdueCount: number;
  clusters: FixCluster<ScopeRow>[];
  /** 服务端模式的计数与修复点（client 模式下为 null，用派生值即可）。 */
  serverCounts: NextStepCounts | null;
  reload: () => Promise<void>;
  /** 单条处置后用接口返回的行就地更新。 */
  patchRow: (row: ProjectFindingRow) => void;
  /** 批量处置后按 id 局部刷新。 */
  refreshRows: (ids: number[]) => Promise<void>;
};

const EMPTY: FindingScope = {
  rows: [],
  byId: new Map(),
  total: 0,
  mode: 'client',
  loading: false,
  progress: null,
  error: null,
  aiAuditEnabled: true,
  notifyApplicable: false,
  counts: {},
  reasonCounts: {},
  matrix: {},
  severityCounts: {},
  overdueCount: 0,
  clusters: [],
  serverCounts: null,
  reload: async () => {},
  patchRow: () => {},
  refreshRows: async () => {},
};

export const useFindingScope = (options: FindingScopeOptions = {}): FindingScope => {
  const { projectId, taskId, scope = 'task', active = true, clientLimit = DEFAULT_CLIENT_LIMIT, countsParams } = options;
  const [rowsMap, setRowsMap] = useState<Map<number, ProjectFindingRow>>(new Map());
  /** 仅在 pending 补取里出现、不在任务检出的台账 id。 */
  const pendingOnlyRef = useRef<Set<number>>(new Set());
  const [total, setTotal] = useState(0);
  const [mode, setMode] = useState<'client' | 'server'>('client');
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState<{ loaded: number; total: number } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [aiAuditEnabled, setAiAuditEnabled] = useState(true);
  const [notifyApplicable, setNotifyApplicable] = useState(false);
  const [serverCounts, setServerCounts] = useState<NextStepCounts | null>(null);
  const generationRef = useRef(0);

  const reload = useCallback(async () => {
    const pid = projectId;
    if (!active) return;
    // 跨项目范围不依赖单个项目；单项目范围没有 projectId 时无从加载
    if (scope !== 'global' && (pid == null || pid === '')) return;
    const generation = generationRef.current + 1;
    generationRef.current = generation;
    setLoading(true);
    setError(null);
    setProgress(null);
    try {
      const fetchPage: PageFetch =
        scope === 'global' ? (params) => listFindingsAcrossProjects(params) : (params) => listFindings(pid, params);
      const taskParams: FindingListParams =
        scope === 'task' && taskId != null ? { seenInTaskId: taskId } : {};
      const first = await fetchAllPagesWith(fetchPage, taskParams, clientLimit, (loaded, size) => {
        if (generationRef.current === generation) setProgress({ loaded, total: size });
      });
      if (generationRef.current !== generation) return;
      let merged = first.rows;
      let mergedTotal = first.total;
      pendingOnlyRef.current = new Set();
      if (scope === 'task' && !first.truncated) {
        // 待复核修复的台账在本次扫描里没有快照行，单独取项目内全部疑似已修复
        const pending = await fetchAllPagesWith(fetchPage, { status: 'fixed_candidate' }, clientLimit);
        if (generationRef.current !== generation) return;
        merged = new Map(first.rows);
        const pendingOnly = new Set<number>();
        for (const [id, row] of pending.rows) {
          if (!first.rows.has(id)) pendingOnly.add(id);
          merged.set(id, row);
        }
        pendingOnlyRef.current = pendingOnly;
        mergedTotal = merged.size;
      }
      if (first.truncated || merged.size > clientLimit) {
        setMode('server');
        setRowsMap(merged);
        setTotal(Math.max(first.total, merged.size));
        const counts =
          scope === 'global'
            ? await getAcrossProjectsNextStepCounts(countsParams ?? {})
            : await getNextStepCounts(pid, scope === 'task' ? taskId : null);
        if (generationRef.current === generation) {
          setServerCounts(counts);
          if (counts?.notifyApplicable === true) setNotifyApplicable(true);
        }
      } else {
        setMode('client');
        setServerCounts(null);
        setRowsMap(merged);
        setTotal(mergedTotal);
      }
      setAiAuditEnabled(first.aiAuditEnabled);
      // 列表响应层的 notifyApplicable 与计数响应的取或：任一口说是「能通报」就按能通报
      if (first.notifyApplicable) setNotifyApplicable(true);
    } catch (err) {
      if (generationRef.current !== generation) return;
      setError(err instanceof Error ? err.message : '加载漏洞台账失败');
    } finally {
      if (generationRef.current === generation) {
        setLoading(false);
        setProgress(null);
      }
    }
  }, [projectId, taskId, scope, active, clientLimit, countsParams]);

  useEffect(() => {
    void reload();
  }, [reload]);

  const patchRow = useCallback((row: ProjectFindingRow) => {
    if (row?.id == null) return;
    setRowsMap((prev) => new Map(prev).set(row.id, row));
  }, []);

  const refreshRows = useCallback(
    async (ids: number[]) => {
      const unique = [...new Set(ids.filter((id) => id != null))];
      if (unique.length === 0) return;
      // 单项目范围按固定 projectId 刷新；跨项目范围按行上的 projectId 分组逐项目刷新
      const byProject = new Map<number | string, number[]>();
      for (const id of unique) {
        const pid = scope === 'global' ? rowsMap.get(id)?.projectId : projectId;
        if (pid == null || pid === '') continue;
        const bucket = byProject.get(pid);
        if (bucket) bucket.push(id);
        else byProject.set(pid, [id]);
      }
      if (byProject.size === 0) return;
      const results = await Promise.allSettled(
        [...byProject].map(async ([pid, projectIds]) => listFindings(pid, { ids: projectIds, size: PAGE_SIZE }))
      );
      setRowsMap((prev) => {
        const next = new Map(prev);
        for (const result of results) {
          if (result.status !== 'fulfilled') continue;
          for (const row of result.value?.items ?? []) {
            if (row?.id != null) next.set(row.id, row);
          }
        }
        return next;
      });
    },
    [projectId, scope, rowsMap]
  );

  const derived = useMemo(() => {
    const list = [...rowsMap.values()];
    const rows: ScopeRow[] = list.map((row) => ({
      ...row,
      source: pendingOnlyRef.current.has(row.id) ? 'pending' : 'task',
      step: resolveNextStep({
        status: row.status,
        resolutionType: row.resolutionType,
        aiAuditConclusion: row.aiAuditConclusion,
        reviewReasonCode: row.reviewReasonCode,
        proofStatus: row.engineVerdict,
        requiresLlmScreening: row.requiresLlmScreening,
        vulnOpsSyncStatus: row.vulnOpsSyncStatus,
        notifyApplicable: row.notifyApplicable ?? notifyApplicable,
        retestPending: row.retestPending === true,
        aiAuditEnabled: row.aiAuditEnabled ?? aiAuditEnabled,
      }),
      overdue: isOverdue(row),
      clusterSize: 1,
    }));
    // 修复点归组：同一规则同一文件为一组，组内条数回填到行上供排序
    const clusters = buildFixClusters(rows);
    const sizes = clusterSizeById(clusters);
    for (const row of rows) {
      row.clusterSize = sizes.get(row.id) ?? 1;
    }
    const counts: Record<string, number> = {};
    const reasonCounts: Record<string, number> = {};
    const matrix: Record<string, number> = {};
    const severityCounts: Record<string, number> = {};
    let overdueCount = 0;
    const byId = new Map<number, ScopeRow>();
    for (const row of rows) {
      counts[row.step.step] = (counts[row.step.step] ?? 0) + 1;
      if (row.step.step === 'needs_human') {
        reasonCounts[row.step.reasonBucket] = (reasonCounts[row.step.reasonBucket] ?? 0) + 1;
      }
      const key = matrixCellKey(row.step.ai, row.step.engine);
      matrix[key] = (matrix[key] ?? 0) + 1;
      const severity = (row.severity || '').toUpperCase();
      severityCounts[severity] = (severityCounts[severity] ?? 0) + 1;
      if (row.overdue) overdueCount += 1;
      byId.set(row.id, row);
    }
    return { rows, byId, counts, reasonCounts, matrix, severityCounts, overdueCount, clusters };
  }, [rowsMap, aiAuditEnabled, notifyApplicable]);

  // 跨项目范围不依赖单个项目；单项目范围没有 projectId 时无从加载
  if (scope !== 'global' && (projectId == null || projectId === '')) return { ...EMPTY, reload, patchRow, refreshRows };

  return {
    rows: derived.rows,
    byId: derived.byId,
    total,
    mode,
    loading,
    progress,
    error,
    aiAuditEnabled,
    notifyApplicable,
    counts: mode === 'server' && serverCounts?.groups ? serverCounts.groups : derived.counts,
    reasonCounts: mode === 'server' && serverCounts?.reasonBuckets ? serverCounts.reasonBuckets : derived.reasonCounts,
    matrix: derived.matrix,
    severityCounts: derived.severityCounts,
    overdueCount: derived.overdueCount,
    clusters: derived.clusters,
    serverCounts,
    reload,
    patchRow,
    refreshRows,
  };
};
