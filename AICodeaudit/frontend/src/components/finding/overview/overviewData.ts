import { useCallback, useEffect, useState } from 'react';
import {
  getFindingDiff,
  getOpsMetrics,
  getRetestSummary,
  listFindings,
  listPendingAutoClose,
  type FindingDiffResponse,
} from '../../../api/findings';
import type { OpsMetrics, ProjectFindingRow, RetestSummary } from '../../../types/finding';
import type { PatrolJobBrief } from '../../entryPatrol/types';
import { getScanTask, listProjectScanTasks, listRecentPatrolJobs } from './overviewApi';
import { describeErrorReason, describeLoadError, resolveLatestScanTask, type ScanTaskRecord } from './overviewModel';

/**
 * 扫描概览与版本对比的数据 hook。每个来源各自加载、各自出错、各自重试；
 * loading / error 在渲染期由 key 派生，取不到就如实写"取不到及原因"，绝不用假数据顶替。
 */

export type LoaderState<T> = {
  data: T | null;
  loading: boolean;
  error: unknown;
  /** 失败的用户语言（"什么取不到：原因"）；没有失败为 null。 */
  errorText: string | null;
  /** 失败原因本身，供已自带标题的错误提示使用。 */
  errorReason: string | null;
  reload: () => void;
};

type LoadEntry<T> = { key: string; resource: string; data: T | null; error: unknown };
/** 本项目 tsconfig 非严格模式：布尔字面量判别联合不做收窄，所以用可选字段而不是判别联合。 */
type Settled<T> = { ok: boolean; data?: T; error?: unknown };

const settle = <T>(promise: Promise<T>): Promise<Settled<T>> =>
  promise.then(
    (data): Settled<T> => ({ ok: true, data }),
    (error: unknown): Settled<T> => ({ ok: false, error })
  );

/**
 * 资源加载状态的公共部分。key = 资源标识 + 重试次数；同一资源重试时保留上一次成功的数据。
 * `finish` 只在异步回调里调用——effect 内不同步 setState。
 */
const useLoadState = <T>(resource: string) => {
  const [tick, setTick] = useState(0);
  const key = `${resource}|${tick}`;
  const [entry, setEntry] = useState<LoadEntry<T> | null>(null);

  const finish = useCallback((k: string, r: string, result: Settled<T>) => {
    setEntry((prev) =>
      result.ok
        ? { key: k, resource: r, data: result.data ?? null, error: null }
        : { key: k, resource: r, data: prev && prev.resource === r ? prev.data : null, error: result.error }
    );
  }, []);
  const reload = useCallback(() => setTick((value) => value + 1), []);

  const view = (active: boolean, what: string): LoaderState<T> => {
    const fresh = entry != null && entry.key === key;
    const error = fresh && entry != null ? entry.error : null;
    return {
      data: entry != null && entry.resource === resource ? entry.data : null,
      loading: active && !fresh,
      error,
      errorText: error != null ? describeLoadError(error, what) : null,
      errorReason: error != null ? describeErrorReason(error) : null,
      reload,
    };
  };

  return { key, resource, finish, view };
};

export type ScanTasksData = {
  tasks: ScanTaskRecord[];
  task: ScanTaskRecord | null;
  /** 任务列表取不到：此时无法判断有没有可比的上一次扫描。 */
  listError: unknown;
  taskError: unknown;
};

/**
 * 任务列表 + 当前任务详情。没有传 taskId 时，从列表里取最近一次成功完成的正式扫描。
 * 两个请求并行；列表失败不影响详情，详情失败也不影响列表。
 */
export function useScanTasks(options: {
  projectId: number;
  taskId?: number | null;
  engine?: string | null;
  active: boolean;
}): LoaderState<ScanTasksData> {
  const { projectId, taskId = null, engine = null, active } = options;
  const { key: loadKey, resource: loadResource, finish, view } = useLoadState<ScanTasksData>(`scanTasks:${projectId}:${taskId ?? 'auto'}:${engine ?? ''}`);

  useEffect(() => {
    if (!active) return;
    let alive = true;
    void (async () => {
      const listPromise = settle(listProjectScanTasks(projectId));
      const detailPromise = taskId != null ? settle(getScanTask(taskId)) : null;
      const list = await listPromise;
      let targetId: number | null = taskId;
      if (targetId == null && list.ok) {
        targetId = resolveLatestScanTask(list.data ?? [], engine)?.id ?? null;
      }
      const detail = detailPromise ? await detailPromise : targetId != null ? await settle(getScanTask(targetId)) : null;
      if (!alive) return;
      finish(loadKey, loadResource, {
        ok: true,
        data: {
          tasks: list.ok ? list.data ?? [] : [],
          listError: list.ok ? null : list.error,
          task: detail && detail.ok ? detail.data ?? null : null,
          taskError: detail && !detail.ok ? detail.error : null,
        },
      });
    })();
    return () => {
      alive = false;
    };
  }, [loadKey, loadResource, finish, projectId, taskId, engine, active]);

  return view(active, '扫描任务');
}

/** 运营指标：台账一行与"较上次"的变化。 */
export function useOpsMetrics(options: { projectId: number; taskId: number | null; active: boolean }): LoaderState<OpsMetrics> {
  const { projectId, taskId, active } = options;
  const { key: loadKey, resource: loadResource, finish, view } = useLoadState<OpsMetrics>(`opsMetrics:${projectId}:${taskId ?? 'latest'}`);

  useEffect(() => {
    if (!active) return;
    let alive = true;
    void settle(getOpsMetrics(projectId, { taskId })).then((result) => {
      if (alive) finish(loadKey, loadResource, result);
    });
    return () => {
      alive = false;
    };
  }, [loadKey, loadResource, finish, projectId, taskId, active]);

  return view(active, '台账指标');
}

/** 最近几批入口巡检：确认数与"未纳入"的入口数。 */
export function usePatrolJobs(options: { projectId: number; active: boolean }): LoaderState<PatrolJobBrief[]> {
  const { projectId, active } = options;
  const { key: loadKey, resource: loadResource, finish, view } = useLoadState<PatrolJobBrief[]>(`patrolJobs:${projectId}`);

  useEffect(() => {
    if (!active) return;
    let alive = true;
    void settle(listRecentPatrolJobs(projectId)).then((result) => {
      if (alive) finish(loadKey, loadResource, result);
    });
    return () => {
      alive = false;
    };
  }, [loadKey, loadResource, finish, projectId, active]);

  return view(active, '入口巡检批次');
}

/** 复测结论单：本次扫描验证了哪些已发起复测的漏洞；没有名单（total = 0）时区块不出现。 */
export function useRetestSummary(options: { projectId: number; taskId: number | null; active: boolean }): LoaderState<RetestSummary> {
  const { projectId, taskId, active } = options;
  const { key: loadKey, resource: loadResource, finish, view } = useLoadState<RetestSummary>(`retestSummary:${projectId}:${taskId ?? 'latest'}`);

  useEffect(() => {
    if (!active) return;
    let alive = true;
    void settle(getRetestSummary(projectId, taskId)).then((result) => {
      if (alive) finish(loadKey, loadResource, result);
    });
    return () => {
      alive = false;
    };
  }, [loadKey, loadResource, finish, projectId, taskId, active]);

  return view(active, '复测结论');
}

/** 项目内全部疑似已修复（待复核修复）。 */
export function usePendingAutoClose(options: { projectId: number; active: boolean }): LoaderState<ProjectFindingRow[]> {
  const { projectId, active } = options;
  const { key: loadKey, resource: loadResource, finish, view } = useLoadState<ProjectFindingRow[]>(`pendingAutoClose:${projectId}`);

  useEffect(() => {
    if (!active) return;
    let alive = true;
    void settle(listPendingAutoClose(projectId)).then((result) => {
      if (alive) finish(loadKey, loadResource, result);
    });
    return () => {
      alive = false;
    };
  }, [loadKey, loadResource, finish, projectId, active]);

  return view(active, '待复核修复列表');
}

/** 两次扫描之间的差异。 */
export function useFindingDiff(options: {
  projectId: number;
  baseTaskId: number | null;
  targetTaskId: number | null;
  active: boolean;
}): LoaderState<FindingDiffResponse> {
  const { projectId, baseTaskId, targetTaskId, active } = options;
  const ready = active && baseTaskId != null && targetTaskId != null;
  const { key: loadKey, resource: loadResource, finish, view } = useLoadState<FindingDiffResponse>(`findingDiff:${projectId}:${baseTaskId ?? ''}:${targetTaskId ?? ''}`);

  useEffect(() => {
    if (!ready || baseTaskId == null || targetTaskId == null) return;
    let alive = true;
    void settle(getFindingDiff(projectId, baseTaskId, targetTaskId)).then((result) => {
      if (alive) finish(loadKey, loadResource, result);
    });
    return () => {
      alive = false;
    };
  }, [loadKey, loadResource, finish, projectId, baseTaskId, targetTaskId, ready]);

  return view(ready, '版本对比');
}

const LEDGER_CHUNK = 100;

/**
 * 按台账 id 批量取轻量行（每次 100 条），用于给对比行补统一编号、标题与代表快照行。
 * 入参是排序后的 id 串而不是数组：数组每次渲染都是新引用，用串做 key 才能稳定。
 */
export function useLedgerRows(options: { projectId: number; idsKey: string; active: boolean }): LoaderState<Map<number, ProjectFindingRow>> {
  const { projectId, idsKey, active } = options;
  const { key: loadKey, resource: loadResource, finish, view } = useLoadState<Map<number, ProjectFindingRow>>(`ledgerRows:${projectId}:${idsKey}`);

  useEffect(() => {
    if (!active || !idsKey) return;
    let alive = true;
    const ids = idsKey.split(',').map(Number).filter((id) => Number.isFinite(id));
    void (async () => {
      const rows = new Map<number, ProjectFindingRow>();
      for (let start = 0; start < ids.length; start += LEDGER_CHUNK) {
        const chunk = ids.slice(start, start + LEDGER_CHUNK);
        const page = await settle(listFindings(projectId, { ids: chunk, size: LEDGER_CHUNK }));
        if (!page.ok) {
          if (alive) finish(loadKey, loadResource, { ok: false, error: page.error });
          return;
        }
        for (const row of page.data?.items ?? []) {
          if (row?.id != null) rows.set(row.id, row);
        }
      }
      if (alive) finish(loadKey, loadResource, { ok: true, data: rows });
    })();
    return () => {
      alive = false;
    };
  }, [loadKey, loadResource, finish, projectId, idsKey, active]);

  return view(active && Boolean(idsKey), '台账行');
}

export type StartScanMode = 'full' | 'incremental';

/**
 * 页头"发起扫描"：对外契约是无入参回调，全量 / 增量两项都只触发一次调用；
 * 集成方若愿意接收模式（声明一个可选入参），会拿到 `mode`，否则由扫描发起页自行选择。
 */
export const callStartScan = (onStartScan: (() => void) | undefined, mode: StartScanMode): void => {
  (onStartScan as ((mode?: StartScanMode) => void) | undefined)?.(mode);
};
