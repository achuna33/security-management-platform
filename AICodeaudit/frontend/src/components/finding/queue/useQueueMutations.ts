/**
 * 工作队列的变更钩子：所有处置请求从这里发出。
 *
 * - 每个入口先过权限（`vulnerability:update_status`），后端 403 也翻译成「没有处置权限」；
 * - 单条确认走乐观更新，失败回滚；
 * - 批量结果统一为「已更新 N 条，M 条失败」，失败的 id 回传给界面保留勾选；
 * - `projectId` 可选：单项目队列固定传它（行为不变）；跨项目台账页不传，按行上的
 *   `row.projectId` 逐行/逐项目发请求，绝不把 A 项目的 id 发给 B 项目的接口。
 */
import { useCallback, useMemo, useState } from 'react';
import { message } from 'antd';
import {
  acceptAiSuggestion,
  addComment,
  assignFinding,
  batchRequestRetest,
  batchUpdateStatus,
  dissentAi,
  requestRetest as requestRetestApi,
  updateFindingStatus,
} from '../../../api/findings';
import type { FindingScope, ScopeRow } from '../../../hooks/useFindingScope';
import type { FindingStatus } from '../../../types/finding';
import { batchStatusAllowed } from './queueModel';
import { describeActionError, MAX_BATCH, NO_PERMISSION_TEXT, UNDO_REMARK } from './queueVocabulary';

export type BatchOutcome = { ok: number; failed: number; failedIds: number[]; error?: string };
export type SingleOutcome = { ok: boolean; error?: string };
export type ConfirmOutcome = SingleOutcome & { undo?: () => Promise<void> };

export type StatusBody = { status: FindingStatus; remark?: string; resolutionType?: string; statusExpiresAt?: string };
export type AssignInput = { assigneeUserId: number; dueDate?: string; remark?: string };

export type QueueMutations = {
  /** 行内一键确认：乐观更新，返回撤销函数 */
  confirmRow: (row: ScopeRow) => Promise<ConfirmOutcome>;
  setStatus: (row: ScopeRow, body: StatusBody) => Promise<SingleOutcome>;
  /** 批量改处理状态；「已修复」永远不能批量标记；跨项目按项目分组逐个发 */
  batchStatus: (rows: ScopeRow[], status: FindingStatus, remark?: string) => Promise<BatchOutcome>;
  assignRows: (rows: ScopeRow[], input: AssignInput) => Promise<BatchOutcome>;
  requestRetest: (row: ScopeRow, remark?: string) => Promise<SingleOutcome>;
  /** 批量发起复测：只对已确认的条目生效；跨项目按项目分组逐个发 */
  batchRequestRetest: (rows: ScopeRow[], remark?: string) => Promise<BatchOutcome>;
  acceptSuggestion: (row: ScopeRow) => Promise<SingleOutcome>;
  dissentAi: (row: ScopeRow, reason: string) => Promise<SingleOutcome>;
  addComment: (projectId: number | null | undefined, findingId: number, content: string) => Promise<SingleOutcome>;
  /** 正在提交确认的台账 id */
  confirmingIds: ReadonlySet<number>;
};

const idsOf = (rows: ScopeRow[]): number[] => rows.map((row) => row.id);

const allFailed = (rows: ScopeRow[], error?: string): BatchOutcome => ({
  ok: 0,
  failed: rows.length,
  failedIds: idsOf(rows),
  error,
});

/** 行所属项目：钩子上的固定 projectId 优先（单项目队列），否则用行上的（跨项目台账）。 */
const projectOf = (fixed: number | null | undefined, row: { projectId?: number | null }): number | null =>
  fixed != null ? Number(fixed) : row.projectId != null ? Number(row.projectId) : null;

/** 按所属项目把行分组：跨项目批量必须逐项目发请求，不能把不同项目的 id 混在一个请求里。 */
const groupByProject = (rows: ScopeRow[], fixed: number | null | undefined): Array<{ projectId: number; rows: ScopeRow[] }> => {
  const groups = new Map<number, ScopeRow[]>();
  for (const row of rows) {
    const projectId = projectOf(fixed, row);
    if (projectId == null) continue;
    const bucket = groups.get(projectId);
    if (bucket) bucket.push(row);
    else groups.set(projectId, [row]);
  }
  return [...groups].map(([projectId, groupRows]) => ({ projectId, rows: groupRows }));
};

/** 合并逐项目请求的结果：ok / failed 相加，failedIds 汇总，任一项目整体报错时带上原因。 */
const mergeOutcomes = (outcomes: BatchOutcome[]): BatchOutcome =>
  outcomes.reduce<BatchOutcome>(
    (merged, outcome) => ({
      ok: merged.ok + outcome.ok,
      failed: merged.failed + outcome.failed,
      failedIds: [...merged.failedIds, ...outcome.failedIds],
      error: merged.error ?? outcome.error,
    }),
    { ok: 0, failed: 0, failedIds: [] }
  );

export const useQueueMutations = (
  scope: FindingScope,
  options: { canDispose: boolean; projectId?: number | null }
): QueueMutations => {
  const { projectId: fixedProjectId, canDispose } = options;
  const patchRow = scope.patchRow;
  const refreshRows = scope.refreshRows;
  const reload = scope.reload;
  const [confirmingIds, setConfirmingIds] = useState<ReadonlySet<number>>(new Set());

  const allow = useCallback((): boolean => {
    if (!canDispose) {
      message.warning(NO_PERMISSION_TEXT);
      return false;
    }
    return true;
  }, [canDispose]);

  const confirmRow = useCallback(
    async (row: ScopeRow): Promise<ConfirmOutcome> => {
      if (!allow()) return { ok: false, error: NO_PERMISSION_TEXT };
      const projectId = projectOf(fixedProjectId, row);
      if (projectId == null) return { ok: false, error: '这条漏洞没有所属项目，无法处置' };
      const previous = row;
      const optimistic = { ...row, status: 'confirmed' };
      // 乐观更新：界面立刻按「已确认」归组，失败时整行回滚
      patchRow(optimistic);
      setConfirmingIds((prev) => new Set(prev).add(row.id));
      try {
        const updated = await updateFindingStatus(projectId, row.id, { status: 'confirmed' });
        patchRow(updated ?? optimistic);
        const undo = async (): Promise<void> => {
          try {
            const reverted = await updateFindingStatus(projectId, row.id, {
              status: (previous.status || 'open') as FindingStatus,
              remark: UNDO_REMARK,
            });
            patchRow(reverted ?? { ...previous });
          } catch (err) {
            message.error(describeActionError(err, '撤销失败'));
            void reload();
          }
        };
        return { ok: true, undo };
      } catch (err) {
        patchRow(previous);
        return { ok: false, error: describeActionError(err) };
      } finally {
        setConfirmingIds((prev) => {
          const next = new Set(prev);
          next.delete(row.id);
          return next;
        });
      }
    },
    [allow, patchRow, fixedProjectId, reload]
  );

  const setStatus = useCallback(
    async (row: ScopeRow, body: StatusBody): Promise<SingleOutcome> => {
      if (!allow()) return { ok: false, error: NO_PERMISSION_TEXT };
      const projectId = projectOf(fixedProjectId, row);
      if (projectId == null) return { ok: false, error: '这条漏洞没有所属项目，无法处置' };
      try {
        const updated = await updateFindingStatus(projectId, row.id, body);
        patchRow(updated ?? { ...row, ...body });
        return { ok: true };
      } catch (err) {
        return { ok: false, error: describeActionError(err) };
      }
    },
    [allow, patchRow, fixedProjectId]
  );

  const batchStatus = useCallback(
    async (rows: ScopeRow[], status: FindingStatus, remark?: string): Promise<BatchOutcome> => {
      if (!allow()) return allFailed(rows, NO_PERMISSION_TEXT);
      if (!batchStatusAllowed(status)) return allFailed(rows, '「已修复」不能批量标记，只能经复测得出');
      if (rows.length > MAX_BATCH) return allFailed(rows, `单次最多处理 ${MAX_BATCH} 条，请分批`);
      const ids = idsOf(rows);
      const groups = groupByProject(rows, fixedProjectId);
      if (groups.length === 0) return allFailed(rows, '所选条目没有所属项目，无法处置');
      const outcomes: BatchOutcome[] = await Promise.all(
        groups.map(async ({ projectId, rows: groupRows }) => {
          const groupIds = idsOf(groupRows);
          try {
            const result = await batchUpdateStatus(projectId, { findingIds: groupIds, status, remark });
            const failed = result?.failed ?? 0;
            // 失败明细缺失但有失败数时，无法知道是哪几条：全部保留勾选，让人自己核对
            const failedIds = result?.failedIds ?? (failed > 0 ? groupIds : []);
            return { ok: result?.updated ?? groupIds.length - failed, failed, failedIds };
          } catch (err) {
            return allFailed(groupRows, describeActionError(err));
          }
        })
      );
      const merged = mergeOutcomes(outcomes);
      await refreshRows(ids);
      return { ...merged };
    },
    [allow, fixedProjectId, refreshRows]
  );

  const assignRows = useCallback(
    async (rows: ScopeRow[], input: AssignInput): Promise<BatchOutcome> => {
      if (!allow()) return allFailed(rows, NO_PERMISSION_TEXT);
      if (rows.length > MAX_BATCH) return allFailed(rows, `单次最多处理 ${MAX_BATCH} 条，请分批`);
      const results = await Promise.allSettled(
        rows.map(async (row) => {
          const projectId = projectOf(fixedProjectId, row);
          if (projectId == null) throw new Error('没有所属项目');
          const updated = await assignFinding(projectId, row.id, input);
          patchRow(updated ?? { ...row, assigneeUserId: input.assigneeUserId, dueDate: input.dueDate ?? null });
        })
      );
      const failedIds = rows.filter((_, index) => results[index].status === 'rejected').map((row) => row.id);
      return { ok: rows.length - failedIds.length, failed: failedIds.length, failedIds };
    },
    [allow, patchRow, fixedProjectId]
  );

  const requestRetest = useCallback(
    async (row: ScopeRow, remark?: string): Promise<SingleOutcome> => {
      if (!allow()) return { ok: false, error: NO_PERMISSION_TEXT };
      const projectId = projectOf(fixedProjectId, row);
      if (projectId == null) return { ok: false, error: '这条漏洞没有所属项目，无法发起复测' };
      try {
        await requestRetestApi(projectId, row.id, remark);
        return { ok: true };
      } catch (err) {
        return { ok: false, error: describeActionError(err) };
      }
    },
    [allow, fixedProjectId]
  );

  const batchRetest = useCallback(
    async (rows: ScopeRow[], remark?: string): Promise<BatchOutcome> => {
      if (!allow()) return allFailed(rows, NO_PERMISSION_TEXT);
      if (rows.length > MAX_BATCH) return allFailed(rows, `单次最多处理 ${MAX_BATCH} 条，请分批`);
      const ids = idsOf(rows);
      const groups = groupByProject(rows, fixedProjectId);
      if (groups.length === 0) return allFailed(rows, '所选条目没有所属项目，无法发起复测');
      const outcomes: BatchOutcome[] = await Promise.all(
        groups.map(async ({ projectId, rows: groupRows }) => {
          const groupIds = idsOf(groupRows);
          try {
            const result = await batchRequestRetest(projectId, { findingIds: groupIds, remark });
            const failed = result?.failed ?? 0;
            const failedIds = result?.failedIds ?? (failed > 0 ? groupIds : []);
            return { ok: result?.updated ?? groupIds.length - failed, failed, failedIds };
          } catch (err) {
            return allFailed(groupRows, describeActionError(err));
          }
        })
      );
      const merged = mergeOutcomes(outcomes);
      await refreshRows(ids);
      return { ...merged };
    },
    [allow, fixedProjectId, refreshRows]
  );

  const acceptSuggestion = useCallback(
    async (row: ScopeRow): Promise<SingleOutcome> => {
      if (!allow()) return { ok: false, error: NO_PERMISSION_TEXT };
      const projectId = projectOf(fixedProjectId, row);
      if (projectId == null) return { ok: false, error: '这条漏洞没有所属项目，无法采纳建议' };
      try {
        const updated = await acceptAiSuggestion(projectId, row.id);
        patchRow(updated ?? { ...row, status: row.aiSuggestedStatus ?? row.status });
        return { ok: true };
      } catch (err) {
        return { ok: false, error: describeActionError(err) };
      }
    },
    [allow, patchRow, fixedProjectId]
  );

  const dissentAiRow = useCallback(
    async (row: ScopeRow, reason: string): Promise<SingleOutcome> => {
      if (!allow()) return { ok: false, error: NO_PERMISSION_TEXT };
      const projectId = projectOf(fixedProjectId, row);
      if (projectId == null) return { ok: false, error: '这条漏洞没有所属项目，无法记录' };
      try {
        await dissentAi(projectId, row.id, reason);
        return { ok: true };
      } catch (err) {
        return { ok: false, error: describeActionError(err) };
      }
    },
    [allow, fixedProjectId]
  );

  const appendComment = useCallback(
    async (commentProjectId: number | null | undefined, findingId: number, content: string): Promise<SingleOutcome> => {
      if (!allow()) return { ok: false, error: NO_PERMISSION_TEXT };
      const projectId = projectOf(fixedProjectId, { projectId: commentProjectId ?? null });
      if (projectId == null) return { ok: false, error: '这条漏洞没有所属项目，无法评论' };
      try {
        await addComment(projectId, findingId, content);
        return { ok: true };
      } catch (err) {
        return { ok: false, error: describeActionError(err) };
      }
    },
    [allow, fixedProjectId]
  );

  return useMemo(
    () => ({
      confirmRow,
      setStatus,
      batchStatus,
      assignRows,
      requestRetest,
      batchRequestRetest: batchRetest,
      acceptSuggestion,
      dissentAi: dissentAiRow,
      addComment: appendComment,
      confirmingIds,
    }),
    [confirmRow, setStatus, batchStatus, assignRows, requestRetest, batchRetest, acceptSuggestion, dissentAiRow, appendComment, confirmingIds]
  );
};
