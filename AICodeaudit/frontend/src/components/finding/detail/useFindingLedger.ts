import { useCallback, useEffect, useState } from 'react';
import { getFindingDetail, listActivity } from '../../../api/findings';
import type { FindingActivity, ProjectFindingRow } from '../../../types/finding';
import { describeSubmitError } from './submitError';

/**
 * 详情面板的台账数据：单条台账（带 AI 审计全文）与处置流水。
 *
 * 全部按 projectId + findingId 取；findingId 为空时不请求（未关联台账）。
 * 状态里带着本次请求的 key：key 变了而新数据未到时视为加载中，不拿上一条的数据顶替。
 * 接口暂时 404 时给明确的错误态，不用假数据顶替。
 */

export type LedgerStatus = 'idle' | 'loading' | 'ready' | 'error';

export type FindingLedgerState = {
  /** idle = 未关联台账，不请求 */
  status: LedgerStatus;
  detail: ProjectFindingRow | null;
  error: string | null;
};

export type ActivityState = {
  status: LedgerStatus;
  activities: FindingActivity[];
  error: string | null;
};

const IDLE_LEDGER: FindingLedgerState = { status: 'idle', detail: null, error: null };
const IDLE_ACTIVITY: ActivityState = { status: 'idle', activities: [], error: null };

const errorOf = (error: unknown): string => describeSubmitError(error, '台账数据加载失败');

export const useFindingLedger = (
  projectId: string | null | undefined,
  findingId: number | null | undefined,
  options: { revision?: number } = {}
): {
  ledger: FindingLedgerState;
  activity: ActivityState;
  /** 处置成功后调用：重新取台账与流水 */
  reload: () => void;
} => {
  const { revision = 0 } = options;
  const [reloadTick, setReloadTick] = useState(0);
  const [ledger, setLedger] = useState<FindingLedgerState & { key: string }>({ ...IDLE_LEDGER, key: '' });
  const [activity, setActivity] = useState<ActivityState & { key: string }>({ ...IDLE_ACTIVITY, key: '' });

  const linked = typeof findingId === 'number' && findingId > 0 && !!projectId;
  // reloadTick 参与 key：处置成功后递增，即重新取数
  const key = linked ? `${projectId}|${findingId}|${revision}|${reloadTick}` : '';
  const reload = useCallback(() => setReloadTick((tick) => tick + 1), []);

  useEffect(() => {
    if (!key) return;
    let cancelled = false;
    void getFindingDetail(projectId as string, findingId as number)
      .then((row) => {
        if (!cancelled) setLedger({ status: 'ready', detail: row ?? null, error: null, key });
      })
      .catch((error: unknown) => {
        if (!cancelled) setLedger({ status: 'error', detail: null, error: errorOf(error), key });
      });
    return () => {
      cancelled = true;
    };
  }, [key, projectId, findingId]);

  useEffect(() => {
    if (!key) return;
    let cancelled = false;
    void listActivity(projectId as string, findingId as number)
      .then((rows) => {
        if (!cancelled) setActivity({ status: 'ready', activities: rows ?? [], error: null, key });
      })
      .catch((error: unknown) => {
        if (!cancelled) setActivity({ status: 'error', activities: [], error: errorOf(error), key });
      });
    return () => {
      cancelled = true;
    };
  }, [key, projectId, findingId]);

  return {
    ledger: linked ? (ledger.key === key ? ledger : { ...IDLE_LEDGER, status: 'loading' }) : IDLE_LEDGER,
    activity: linked ? (activity.key === key ? activity : { ...IDLE_ACTIVITY, status: 'loading' }) : IDLE_ACTIVITY,
    reload,
  };
};
