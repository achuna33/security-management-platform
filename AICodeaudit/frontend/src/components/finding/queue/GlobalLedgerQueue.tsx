import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { Alert, Button, ConfigProvider, Select, Tag, Tooltip, Typography, message } from 'antd';
import type { TablePaginationConfig } from 'antd';
import { ReloadOutlined } from '@ant-design/icons';
import type { Dayjs } from 'dayjs';
import { get } from '../../../utils/api';
import { getAssignableUsers, listFindingsAcrossProjects, syncToVulnOps, trackUsageEvent } from '../../../api/findings';
import type { AssignableUser } from '../../../types/finding';
import { useFindingScope } from '../../../hooks/useFindingScope';
import type { ScopeRow } from '../../../hooks/useFindingScope';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { useHitDefectsAudit } from '../../../hooks/useHitDefectsAudit';
import type { HitDefectsDonePayload } from '../../../hooks/useHitDefectsAudit';
import { hasMenu, hasPermission } from '../../../utils/authz';
import { UPDATE_STATUS_PERMISSION_NAME } from '../../../utils/permissionDisplay';
import { applyAiRunEvent, describeAiRunSettle, type AiRunEventKind } from '../../../utils/aiAuditSettleNotice';
import { QUEUE_SORT_LABELS } from './queueVocabulary';
import DispositionModal, { type DispositionValues, type SubmitResult } from './DispositionModal';
import FindingDrawer, { type DrawerPager } from './FindingDrawer';
import { QueueActionContext, type ActionKind, type ActionRequest, type QueueActionContextValue } from './queueActionContext';
import QueueFilterBar, { type AssigneeOption } from './QueueFilterBar';
import QueueFooter, { type AiRunState, type BatchActionKind } from './QueueFooter';
import GroupMenu from './GroupMenu';
import {
  buildCsv,
  buildDisplayItems,
  buildServerParams,
  clearFilters,
  clusterSizeById,
  defaultGroupKey,
  groupKeyOf,
  isFilterActive,
  matchesFilters,
  nextGroupWithCount,
  parseGroupKey,
  queueGroupOptions,
  rowsOfGroup,
  selectableRows,
  sortQueueRows,
  stepGroup,
  toScopeRow,
  toggleSelection,
  type GroupOption,
} from './queueModel';
import { QueueEmpty, QueueError, QueueLoading } from './QueueStates';
import QueueTable from './QueueTable';
import { describeActionError, describeLoadError, NO_PERMISSION_TEXT, NO_SNAPSHOT_AI_TOOLTIP, NO_SNAPSHOT_TOOLTIP } from './queueVocabulary';
import { numericStyle } from './queueStyles';
import { useFillHeight } from './useFillHeight';
import { useQueueMutations } from './useQueueMutations';
import {
  buildLedgerCountsParams,
  defectAuditDeepLink,
  globalHeadlineFromRows,
  globalHeadlineNumbers,
  initialLedgerFilters,
  truncationNotice,
} from './globalLedgerModel';
import type { QueueFilters, QueueGroup, QueueSortKey } from './queueTypes';

const PERMISSION = 'vulnerability:update_status';
const SERVER_PAGE_SIZE = 100;
const HEADER_HEIGHT = 37;
const EMPTY_IDS: ReadonlySet<number> = new Set<number>();
const NO_CLUSTERS: ReadonlySet<string> = new Set<string>();
const noop = (): void => {};

type ServerListState = { key: string; rows: ScopeRow[]; total: number; loading: boolean; error: string | null };
/** skippedInFlight：被跳过的里面「正在被另一审计任务处理」的条数（收尾提示据此说明原因）。 */
type AiRun = {
  findingIds: number[];
  snapshotIds: number[];
  total: number;
  done: number;
  failed: number;
  skipped: number;
  skippedInFlight: number;
};
type DrawerState = { id: number; zIndex?: number; sampleIndex?: number };
type ProjectOption = { id: number; name: string };

const isSortKey = (value: string | null): value is QueueSortKey => value != null && value in QUEUE_SORT_LABELS;

const startOfToday = (): Date => {
  const date = new Date();
  date.setHours(0, 0, 0, 0);
  return date;
};

const toDate = (value?: Dayjs | null): string | undefined => (value ? value.format('YYYY-MM-DD') : undefined);

/** 分组键是否成立。 */
const groupKeyIsValid = (key: string | null | undefined): boolean => parseGroupKey(key) != null;

/** 指派类动作需要可指派用户列表。 */
const needsAssign = (kind: ActionKind): boolean => kind === 'assign' || kind === 'confirm_assign' || kind === 'batch_confirm';

/** 五个头数的一项：数字 + 口径说明；取不到显示「—」而不是 0。 */
const HeadlineNumber: React.FC<{
  label: string;
  tip: string;
  value: number | null;
  onClick?: () => void;
}> = ({ label, tip, value, onClick }) => {
  const tokens = useThemeTokens();
  return (
    <Tooltip title={tip}>
      <div style={{ minWidth: 96 }}>
        <div style={{ fontSize: 12, color: tokens.color.text.secondary, marginBottom: 2 }}>
          {label}
          {onClick && value != null && value > 0 && (
            <Button type="link" size="small" style={{ height: 20, padding: '0 4px', marginLeft: 4 }} onClick={onClick}>
              →
            </Button>
          )}
        </div>
        <span style={{ fontSize: 24, fontWeight: 600, lineHeight: 1.2, color: tokens.color.text.primary, ...numericStyle }}>
          {value == null ? '—' : value.toLocaleString()}
        </span>
      </div>
    </Tooltip>
  );
};

/**
 * 跨项目台账队列（全局「扫描漏洞」页的默认视图，设计 v2 §6.1 P0-1 收口）。
 *
 * - 数据走 `listFindingsAcrossProjects` / `getAcrossProjectsNextStepCounts`（3000 条以内客户端派生，超过切服务端分页）；
 * - 表格、行动作、筛选、批量、弹窗复用队列组件，通过自备的 `QueueActionContext` 接线；
 * - 所有写接口按行上的 `projectId` 调用（useQueueMutations 不传固定项目）；
 * - 跨项目多选不允许批量指派；AI 审计只在所选条目同属一个项目时允许。
 */
const GlobalLedgerQueue: React.FC = () => {
  const tokens = useThemeTokens();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const severityParam = searchParams.get('severity');

  // ---------------- 权限 ----------------
  const [canDispose, setCanDispose] = useState<boolean>(() => hasPermission(PERMISSION));
  useEffect(() => {
    const sync = (): void => setCanDispose(hasPermission(PERMISSION));
    window.addEventListener('authz-updated', sync);
    return () => window.removeEventListener('authz-updated', sync);
  }, []);
  const canViewDefectAudit = hasMenu('defect_audit');

  // ---------------- 筛选 / 分组 / 排序 ----------------
  const [filters, setFilters] = useState<QueueFilters>(() => initialLedgerFilters(severityParam));
  // 仪表盘深链在页面已挂载时变化（?severity=high）：渲染期按「上次见到的值」重新应用一次
  const [seenSeverityParam, setSeenSeverityParam] = useState<string | null>(severityParam);
  if (severityParam !== seenSeverityParam) {
    setSeenSeverityParam(severityParam);
    setFilters((prev) => ({ ...prev, ...initialLedgerFilters(severityParam), keyword: prev.keyword, projectIds: prev.projectIds }));
  }
  const [groupKey, setGroupKey] = useState<string>('');
  const [sort, setSort] = useState<QueueSortKey>(() => (isSortKey(searchParams.get('sort')) ? (searchParams.get('sort') as QueueSortKey) : 'suggested'));
  const [today] = useState<Date>(startOfToday);

  // ---------------- 数据（跨项目台账） ----------------
  // 计数参数序列化后再传，避免对象身份变化导致 useFindingScope 反复重载
  const countsParamsKey = JSON.stringify(buildLedgerCountsParams(filters));
  const countsParams = useMemo(() => JSON.parse(countsParamsKey), [countsParamsKey]);
  const scope = useFindingScope({ scope: 'global', active: true, countsParams });
  const serverMode = scope.mode === 'server';
  const mutations = useQueueMutations(scope, { canDispose });

  // 默认分组：第一次加载完成后落在第一个非空组；之后不跟着计数跳
  const [autoGroup, setAutoGroup] = useState<{ started: boolean; key: string | null }>({ started: false, key: null });
  if (autoGroup.key == null) {
    if (!autoGroup.started && scope.loading) {
      setAutoGroup({ started: true, key: null });
    } else if (autoGroup.started && !scope.loading) {
      setAutoGroup({ started: true, key: defaultGroupKey(scope.counts, scope.aiAuditEnabled) });
    }
  }
  const resolvedGroupKey = groupKeyIsValid(groupKey) ? groupKey : (autoGroup.key ?? '');
  const group = useMemo<QueueGroup>(() => parseGroupKey(resolvedGroupKey) ?? stepGroup('priority_confirm'), [resolvedGroupKey]);

  // ---------------- 项目列表（筛选与通报归属用） ----------------
  const [projects, setProjects] = useState<ProjectOption[]>([]);
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const list = await get<ProjectOption[]>('/api/projects');
        if (!cancelled) setProjects(Array.isArray(list) ? list : []);
      } catch {
        // 项目列表失败不阻断：筛选退化为无项目选项，通报按行上的 projectId 兜底
        if (!cancelled) setProjects([]);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);
  const projectNameById = useMemo(() => new Map(projects.map((project) => [project.id, project.name])), [projects]);
  const projectOptions = useMemo(
    () => projects.map((project) => ({ value: project.id, label: project.name })).sort((a, b) => a.label.localeCompare(b.label, 'zh-CN')),
    [projects]
  );

  // ---------------- 客户端模式：分组 → 筛选 → 排序 ----------------
  const groupRows = useMemo(() => (serverMode ? [] : rowsOfGroup(scope.rows, group)), [scope.rows, group, serverMode]);
  const filteredRows = useMemo(() => groupRows.filter((row) => matchesFilters(row, filters)), [groupRows, filters]);
  const sortedRows = useMemo(
    () => sortQueueRows(filteredRows, sort, { clusterSizeById: clusterSizeById(filteredRows), today }),
    [filteredRows, sort, today]
  );

  // ---------------- 服务端模式：分页列表 ----------------
  const pageIdentity = `${resolvedGroupKey}|${sort}|${JSON.stringify(filters)}`;
  const [pageState, setPageState] = useState<{ key: string; page: number }>({ key: '', page: 0 });
  const page = pageState.key === pageIdentity ? pageState.page : 0;
  const [reloadToken, setReloadToken] = useState(0);
  const reloadAfterChange = useCallback((): void => setReloadToken((token) => token + 1), []);

  const serverParams = useMemo(() => {
    if (!serverMode) return null;
    return buildServerParams({ scope: 'all', taskId: null, group, filters, sort, page, size: SERVER_PAGE_SIZE });
  }, [serverMode, group, filters, sort, page]);
  const serverParamsKey = serverParams ? JSON.stringify(serverParams) : '';

  const [serverList, setServerList] = useState<ServerListState>({ key: '', rows: [], total: 0, loading: false, error: null });
  const serverState: ServerListState =
    serverList.key === serverParamsKey
      ? serverList
      : { key: serverParamsKey, rows: [], total: 0, loading: Boolean(serverParams), error: null };
  const serverRows = serverState.rows;

  useEffect(() => {
    if (!serverParams) return;
    let cancelled = false;
    const key = serverParamsKey;
    const run = async (): Promise<void> => {
      setServerList({ key, rows: [], total: 0, loading: true, error: null });
      try {
        const res = await listFindingsAcrossProjects(serverParams);
        if (cancelled) return;
        const rows = (res?.items ?? []).map((row) => toScopeRow(row, { aiAuditEnabled: row.aiAuditEnabled ?? true }));
        setServerList({
          key,
          rows: sort === 'suggested' ? sortQueueRows(rows, 'suggested', { today }) : rows,
          total: Number(res?.total ?? rows.length),
          loading: false,
          error: null,
        });
      } catch (err) {
        if (!cancelled) setServerList({ key, rows: [], total: 0, loading: false, error: describeLoadError(err) });
      }
    };
    void run();
    return () => {
      cancelled = true;
    };
  }, [serverParams, serverParamsKey, sort, today, reloadToken]);

  // ---------------- 展示项与计数 ----------------
  const tableRows = useMemo<ScopeRow[]>(() => (serverMode ? serverRows : sortedRows), [serverMode, serverRows, sortedRows]);
  const items = useMemo(() => buildDisplayItems(tableRows, { foldClusters: false, expandedClusterKeys: NO_CLUSTERS }), [tableRows]);
  const groupTotal: number | null = serverMode
    ? group.kind === 'step'
      ? scope.counts[group.step] ?? null
      : serverState.total
    : groupRows.length;
  const filteredCount: number | null = serverMode ? (isFilterActive(filters) ? serverState.total : null) : filteredRows.length;
  const nextGroup = useMemo(() => nextGroupWithCount(scope.counts, group, scope.aiAuditEnabled), [scope.counts, group, scope.aiAuditEnabled]);
  const groupOptions = useMemo(() => queueGroupOptions(scope.counts, 'all', scope.aiAuditEnabled), [scope.counts, scope.aiAuditEnabled]);
  const headlines = useMemo(
    () => (scope.serverCounts ? globalHeadlineNumbers(scope.serverCounts) : globalHeadlineFromRows(scope.counts, scope.rows)),
    [scope.serverCounts, scope.counts, scope.rows]
  );
  // 「未展示」统一句式：客户端截断时如实说明；服务端模式分页自带计数
  const notice = useMemo(() => (!serverMode ? truncationNotice(scope.rows.length, scope.total) : null), [serverMode, scope.rows.length, scope.total]);

  // 负责人筛选项：从已加载的行里取（服务端模式只有当前页的行，如实给这些选项）
  const assigneeOptions = useMemo<AssigneeOption[]>(() => {
    const labels = new Map<number, string>();
    for (const row of scope.rows) {
      if (row.assigneeUserId && !labels.has(row.assigneeUserId)) {
        labels.set(row.assigneeUserId, row.assigneeName || `用户 #${row.assigneeUserId}`);
      }
    }
    if (labels.size === 0) {
      for (const row of serverRows) {
        if (row.assigneeUserId && !labels.has(row.assigneeUserId)) {
          labels.set(row.assigneeUserId, row.assigneeName || `用户 #${row.assigneeUserId}`);
        }
      }
    }
    return [...labels]
      .map(([value, label]) => ({ value, label }))
      .sort((a, b) => a.label.localeCompare(b.label, 'zh-CN'));
  }, [scope.rows, serverRows]);

  // ---------------- 选择 ----------------
  const selectionKey = resolvedGroupKey;
  const [selection, setSelection] = useState<{ key: string; ids: Set<number> }>({ key: '', ids: new Set<number>() });
  const selectedIds: ReadonlySet<number> = selection.key === selectionKey ? selection.ids : EMPTY_IDS;
  const mutateSelection = useCallback(
    (make: (prev: Set<number>) => Set<number>): void => {
      setSelection((prev) => ({ key: selectionKey, ids: make(prev.key === selectionKey ? prev.ids : new Set<number>()) }));
    },
    [selectionKey]
  );
  const toggleIds = useCallback((ids: number[], next: boolean): void => mutateSelection((prev) => toggleSelection(prev, ids, next)), [mutateSelection]);
  const selectable = useMemo(() => selectableRows(tableRows, group), [tableRows, group]);
  const allSelected = selectable.length > 0 && selectable.every((row) => selectedIds.has(row.id));
  const someSelected = !allSelected && selectable.some((row) => selectedIds.has(row.id));

  const rowIndex = useMemo(() => {
    const map = new Map<number, ScopeRow>(scope.byId);
    for (const row of serverRows) if (!map.has(row.id)) map.set(row.id, row);
    return map;
  }, [scope.byId, serverRows]);
  const selectedRows = useMemo(
    () => [...selectedIds].map((id) => rowIndex.get(id)).filter((row): row is ScopeRow => Boolean(row)),
    [selectedIds, rowIndex]
  );

  // ---------------- 批量 AI 审计（单项目口径） ----------------
  const [aiRun, setAiRun] = useState<AiRun | null>(null);
  const [aiRunning, setAiRunning] = useState(false);
  const aiRunRef = useRef<AiRun | null>(null);
  const [activityVersion, setActivityVersion] = useState(0);
  const bumpActivity = useCallback((): void => setActivityVersion((version) => version + 1), []);

  const settleAiRun = useCallback(
    (payload?: HitDefectsDonePayload | null): void => {
      const run = aiRunRef.current;
      aiRunRef.current = null;
      setAiRunning(false);
      setAiRun(null);
      if (!run) return;
      // 提示按真实终态给：批次 failed（如门禁未过）时目标可能全部审成功，只看失败数会报「完成」
      const notice = describeAiRunSettle(run, payload);
      if (notice.level === 'success') message.success(notice.text);
      else if (notice.level === 'warning') message.warning(notice.text);
      else message.info(notice.text);
      if (run.findingIds.length > 0) {
        void scope.refreshRows(run.findingIds);
        reloadAfterChange();
      }
    },
    [scope, reloadAfterChange]
  );

  /**
   * 终态事件累计：写回 aiRunRef（收尾结算读它）并同步到 state（底栏展示）。
   * 此前只更新 state，结算时从 ref 读到的一直是发起时的 0——旧后端把整批互斥跳过报成 0/0 时，
   * 页面数到的跳过事件等于没数（2026-12-21 页面点击实测）。
   */
  const bumpAiRun = useCallback(
    (defectId: number | undefined, kind: AiRunEventKind, code?: string): void => {
      const run = aiRunRef.current;
      if (!run) return;
      const next = applyAiRunEvent(run, defectId, kind, code);
      if (next === run) return;
      aiRunRef.current = next;
      setAiRun(next);
    },
    []
  );

  const { start: startHitDefectsAudit, stop: stopHitDefectsAudit } = useHitDefectsAudit({
    useLayoutPanel: false,
    onSaved: (payload) => bumpAiRun(payload.defectId, 'done'),
    onFailedEvent: ({ defectId }) => bumpAiRun(defectId, 'failed'),
    onSkippedEvent: ({ defectId, code }) => bumpAiRun(defectId, 'skipped', code),
    onComplete: (payload?: HitDefectsDonePayload) => settleAiRun(payload),
    onError: (msg) => {
      message.error(msg || 'AI 审计失败');
      settleAiRun(null);
    },
  });

  const startAiAudit = useCallback(
    (rows: ScopeRow[]): void => {
      if (aiRunRef.current) {
        message.warning('已有 AI 审计任务进行中，请稍后再试');
        return;
      }
      const targets = rows.filter((row) => row.snapshotId != null);
      const skipped = rows.length - targets.length;
      if (targets.length === 0) {
        message.warning(NO_SNAPSHOT_AI_TOOLTIP);
        return;
      }
      const projectIds = new Set(targets.map((row) => row.projectId).filter((id): id is number => id != null));
      if (projectIds.size > 1) {
        message.warning('所选条目来自多个项目，无法一次发起 AI 审计；请按项目分开勾选后再发起');
        return;
      }
      const projectId = [...projectIds][0];
      const snapshotIds = [...new Set(targets.map((row) => row.snapshotId as number))];
      const run: AiRun = {
        findingIds: targets.map((row) => row.id),
        snapshotIds,
        total: snapshotIds.length,
        done: 0,
        failed: 0,
        skipped: 0,
        skippedInFlight: 0,
      };
      aiRunRef.current = run;
      setAiRun(run);
      setAiRunning(true);
      if (skipped > 0) message.info(`其中 ${skipped} 条没有快照行，不会发起 AI 审计`);
      void startHitDefectsAudit({
        projectId: String(projectId),
        defectIds: snapshotIds,
        force: true,
        skipAudited: false,
        concurrency: 1,
        scene: 'defect_audit',
        useLayoutPanel: false,
      });
    },
    [startHitDefectsAudit]
  );

  const stopAiAudit = useCallback((): void => {
    if (!aiRunRef.current) return;
    stopHitDefectsAudit();
    message.info('已停止 AI 审计');
    settleAiRun(null);
  }, [stopHitDefectsAudit, settleAiRun]);

  const aiSelection = useMemo(() => {
    const targets = selectedRows.filter((row) => row.snapshotId != null);
    return { targets, skipped: selectedRows.length - targets.length };
  }, [selectedRows]);

  // ---------------- 处置 ----------------
  const [action, setAction] = useState<ActionRequest | null>(null);
  const [drawer, setDrawer] = useState<DrawerState | null>(null);
  const [sample, setSample] = useState<ScopeRow[] | null>(null);

  /** 可指派用户按动作第一行所属项目取：负责人按项目隔离，不通用。 */
  const [assignable, setAssignable] = useState<AssignableUser[] | null>(null);
  useEffect(() => {
    if (!action || !needsAssign(action.kind)) {
      setAssignable(null);
      return;
    }
    const pid = action.rows[0]?.projectId;
    if (pid == null) {
      setAssignable(null);
      return;
    }
    let cancelled = false;
    void (async () => {
      try {
        const list = await getAssignableUsers(pid);
        if (!cancelled) setAssignable(list ?? []);
      } catch {
        if (!cancelled) setAssignable(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [action]);

  const openDrawer = useCallback(
    (findingId: number): void => {
      setSample(null);
      setDrawer({ id: findingId });
      trackUsageEvent({ type: 'row_open', projectId: rowIndex.get(findingId)?.projectId ?? null, findingId });
    },
    [rowIndex]
  );

  const gotoGroup = useCallback((option: GroupOption): void => {
    setGroupKey(groupKeyOf(option.group));
    trackUsageEvent({ type: 'group_open', projectId: null, props: { group: option.key, scope: 'global' } });
  }, []);

  /** 跨项目多选不允许批量指派；其余动作按行上的 projectId 提交。 */
  const requestAction = useCallback(
    (kind: ActionKind, rows: ScopeRow[]): void => {
      if (!canDispose) {
        message.warning(NO_PERMISSION_TEXT);
        return;
      }
      if (rows.length === 0) {
        message.warning('没有可处置的条目');
        return;
      }
      if (needsAssign(kind) && rows.length > 1) {
        const projectIds = new Set(rows.map((row) => row.projectId ?? null));
        if (projectIds.size > 1) {
          message.warning('跨项目不能批量指派：负责人按项目隔离，请按项目分开操作');
          return;
        }
      }
      setAction({ kind, rows });
    },
    [canDispose]
  );

  const openAudit = useCallback(
    (row: ScopeRow): void => {
      const url = defectAuditDeepLink(row);
      if (!url) return;
      navigate(url);
    },
    [navigate]
  );

  const canOpenAudit = useCallback(
    (row: ScopeRow): { ok: boolean; reason?: string } => {
      if (!canViewDefectAudit) return { ok: false, reason: '没有漏洞审计页的权限' };
      if (row.projectId == null) return { ok: false, reason: '这条记录没有所属项目，无法定位证据' };
      if (row.snapshotId == null) return { ok: false, reason: NO_SNAPSHOT_TOOLTIP };
      return { ok: true };
    },
    [canViewDefectAudit]
  );

  // ---------------- 通报（跨项目按项目分组逐个通报） ----------------
  const runNotify = useCallback(
    async (rows: ScopeRow[]): Promise<SubmitResult> => {
      const byProject = new Map<number, ScopeRow[]>();
      for (const row of rows) {
        if (row.projectId == null) continue;
        const bucket = byProject.get(row.projectId);
        if (bucket) bucket.push(row);
        else byProject.set(row.projectId, [row]);
      }
      if (byProject.size === 0) return { ok: false, text: '所选条目没有所属项目，无法通报' };
      try {
        const projectIds = [...byProject.keys()];
        const results = await Promise.allSettled(projectIds.map((projectId) => syncToVulnOps(projectId)));
        let notified = 0;
        let failed = 0;
        let skipped = 0;
        const projectErrors: string[] = [];
        results.forEach((result, index) => {
          const projectId = projectIds[index];
          const name = projectNameById.get(projectId) ?? `项目 #${projectId}`;
          if (result.status === 'rejected') {
            projectErrors.push(`${name}：${describeActionError(result.reason, '通报失败')}`);
            failed += byProject.get(projectId)?.length ?? 0;
            return;
          }
          const value = result.value;
          notified += value?.findingCount ?? 0;
          failed += value?.failed ?? 0;
          skipped += value?.skipped ?? 0;
          if (value?.error) projectErrors.push(`${name}：${value.error}`);
        });
        const parts: string[] = [`已通报 ${notified} 条`];
        if (failed > 0) parts.push(`失败 ${failed} 条`);
        if (skipped > 0) parts.push(`跳过 ${skipped} 条`);
        if (notified === 0 && projectErrors.length > 0) {
          return { ok: false, text: `通报失败：${projectErrors.join('；')}。请检查漏洞运营的集成配置后重试` };
        }
        if (failed > 0 || projectErrors.length > 0) {
          message.warning(
            `${parts.join('，')}。失败原因：${projectErrors.join('；') || '部分条目通报未成功'}；可检查集成配置后重新通报，已成功的不会重复新建`
          );
        } else {
          message.success(`${parts.join('，')}`);
        }
        trackUsageEvent({ type: 'batch_action', projectId: null, props: { action: 'notify', count: notified } });
        bumpActivity();
        reloadAfterChange();
        void scope.reload();
        return { ok: true, text: parts.join('，') };
      } finally {
        // 通报进度由处置弹窗的 submitting 状态承载，这里无需额外 loading
      }
    },
    [projectNameById, bumpActivity, reloadAfterChange, scope]
  );

  // ---------------- 处置提交 ----------------
  const keepFailedSelected = useCallback(
    (failedIds: number[]): void => setSelection({ key: selectionKey, ids: new Set(failedIds) }),
    [selectionKey]
  );

  const submitAction = useCallback(
    async (request: ActionRequest, values: DispositionValues): Promise<SubmitResult> => {
      const rows = request.rows;
      const ids = rows.map((row) => row.id);
      const first = rows[0];
      if (!first) return { ok: false, text: '没有可处置的条目' };
      const remark = values.remark?.trim();
      const reason = (values.reason ?? '').trim();
      const fail = (text?: string): SubmitResult => ({ ok: false, text: text ?? '操作失败，请稍后重试' });
      const afterSuccess = (): void => {
        mutateSelection((prev) => toggleSelection(prev, ids, false));
        bumpActivity();
        reloadAfterChange();
      };
      const settleBatch = (outcome: { ok: number; failed: number; failedIds: number[] }, doneText: string): SubmitResult => {
        if (outcome.failed > 0) {
          keepFailedSelected(outcome.failedIds);
          message.warning(`已更新 ${outcome.ok} 条，${outcome.failed} 条失败`);
        } else {
          afterSuccess();
          message.success(outcome.ok === 1 ? doneText : `已更新 ${outcome.ok} 条`);
        }
        return { ok: true, text: doneText };
      };
      const trackDetail = (kind: ActionKind): void =>
        trackUsageEvent({ type: 'detail_action', projectId: first.projectId ?? null, findingId: first.id, props: { action: kind } });
      const trackBatch = (kind: ActionKind, count: number): void =>
        trackUsageEvent({ type: 'batch_action', projectId: first.projectId ?? null, props: { action: kind, count } });
      const assignIfNeeded = async (): Promise<SubmitResult | null> => {
        if (!values.assigneeUserId) return null;
        const outcome = await mutations.assignRows(rows, { assigneeUserId: values.assigneeUserId, remark });
        if (outcome.failed > 0) message.warning(`已确认，但指派失败 ${outcome.failed} 条`);
        return null;
      };

      switch (request.kind) {
        case 'confirm_assign': {
          const outcome = await mutations.setStatus(first, { status: 'confirmed', remark });
          if (!outcome.ok) return fail(outcome.error);
          await assignIfNeeded();
          afterSuccess();
          trackDetail('confirm_assign');
          message.success('已确认');
          return { ok: true, text: '已确认' };
        }
        case 'batch_confirm': {
          const outcome = await mutations.batchStatus(rows, 'confirmed');
          if (outcome.error) return fail(outcome.error);
          const result = settleBatch(outcome, '已确认');
          if (outcome.failed === 0) await assignIfNeeded();
          trackBatch('batch_confirm', outcome.ok);
          return result;
        }
        case 'false_positive': {
          if (rows.length === 1) {
            const outcome = await mutations.setStatus(first, { status: 'false_positive', remark: reason });
            if (!outcome.ok) return fail(outcome.error);
            afterSuccess();
            trackDetail('false_positive');
            message.success('已标为误报');
            return { ok: true, text: '已标为误报' };
          }
          const outcome = await mutations.batchStatus(rows, 'false_positive', reason);
          if (outcome.error) return fail(outcome.error);
          trackBatch('batch_false_positive', outcome.ok);
          return settleBatch(outcome, '已标为误报');
        }
        case 'batch_false_positive': {
          const outcome = await mutations.batchStatus(rows, 'false_positive', reason);
          if (outcome.error) return fail(outcome.error);
          trackBatch('batch_false_positive', outcome.ok);
          return settleBatch(outcome, '已标为误报');
        }
        case 'assign': {
          if (!values.assigneeUserId) return fail('请选择负责人');
          const outcome = await mutations.assignRows(rows, { assigneeUserId: values.assigneeUserId, remark });
          if (outcome.failed === rows.length) return fail('指派失败');
          trackDetail('assign');
          return settleBatch(outcome, '已指派');
        }
        case 'ignore': {
          const outcome = await mutations.setStatus(first, { status: 'ignored', remark });
          if (!outcome.ok) return fail(outcome.error);
          afterSuccess();
          trackDetail('ignore');
          message.success('已标为已忽略');
          return { ok: true, text: '已标为已忽略' };
        }
        case 'batch_ignore': {
          if (!reason) return fail('请填写理由');
          const outcome = await mutations.batchStatus(rows, 'ignored', reason);
          if (outcome.error) return fail(outcome.error);
          trackBatch('batch_ignore', outcome.ok);
          return settleBatch(outcome, '已标为已忽略');
        }
        case 'risk_accept': {
          const expiresAt = toDate(values.expiresAt);
          if (!expiresAt) return fail('请选择到期日');
          const outcome = await mutations.setStatus(first, {
            status: 'risk_accepted',
            remark: (values.justification ?? '').trim(),
            statusExpiresAt: expiresAt,
          });
          if (!outcome.ok) return fail(outcome.error);
          afterSuccess();
          trackDetail('risk_accept');
          message.success('已标为风险接受');
          return { ok: true, text: '已标为风险接受' };
        }
        case 'retest': {
          const outcome = await mutations.requestRetest(first, remark);
          if (!outcome.ok) return fail(outcome.error);
          bumpActivity();
          reloadAfterChange();
          trackDetail('retest');
          message.success('已记录发起复测，请上传修复后的代码包并发起扫描');
          return { ok: true, text: '已记录发起复测' };
        }
        case 'batch_retest': {
          const outcome = await mutations.batchRequestRetest(rows, remark);
          if (outcome.error && outcome.ok === 0) return fail(outcome.error);
          trackBatch('batch_retest', outcome.ok);
          if (outcome.failed > 0) {
            keepFailedSelected(outcome.failedIds);
            message.warning(`已为 ${outcome.ok} 条记入复测名单，${outcome.failed} 条失败`);
          } else {
            afterSuccess();
            message.success(`已把 ${outcome.ok} 条记入复测名单；请上传修复后的代码包并发起扫描`);
          }
          return { ok: true, text: '已记入复测名单' };
        }
        case 'notify': {
          return await runNotify(rows);
        }
        default:
          return fail('该动作请在具体项目的工作队列里执行');
      }
    },
    [mutations, mutateSelection, bumpActivity, reloadAfterChange, keepFailedSelected, runNotify]
  );

  const acceptSuggestion = useCallback(
    (row: ScopeRow): void => {
      void (async () => {
        const outcome = await mutations.acceptSuggestion(row);
        if (outcome.ok) message.success('已采纳 AI 建议');
        else message.error(outcome.error ?? '采纳失败');
        bumpActivity();
        reloadAfterChange();
      })();
    },
    [mutations, bumpActivity, reloadAfterChange]
  );

  const auditingIds = useMemo<ReadonlySet<number>>(() => new Set(aiRun?.snapshotIds ?? []), [aiRun]);

  const confirmRow = useCallback(
    (row: ScopeRow): void => {
      void (async () => {
        const result = await mutations.confirmRow(row);
        if (!result.ok) {
          if (result.error) message.error(result.error);
          return;
        }
        mutateSelection((prev) => toggleSelection(prev, [row.id], false));
        bumpActivity();
        reloadAfterChange();
        message.success('已确认');
      })();
    },
    [mutations, mutateSelection, bumpActivity, reloadAfterChange]
  );

  const contextValue = useMemo<QueueActionContextValue>(
    () => ({
      canDispose,
      requestAction,
      openDrawer,
      openAudit,
      canOpenAudit,
      startAiAudit,
      auditingIds,
      confirmingIds: mutations.confirmingIds,
      confirmRow,
      acceptSuggestion,
      addComment: (commentProjectId, findingId, content) => mutations.addComment(commentProjectId, findingId, content),
      showRankReason: sort === 'suggested',
      requestScan: null,
    }),
    [
      canDispose,
      requestAction,
      openDrawer,
      openAudit,
      canOpenAudit,
      startAiAudit,
      auditingIds,
      mutations,
      confirmRow,
      acceptSuggestion,
      sort,
    ]
  );

  // ---------------- 导出所选（CSV） ----------------
  const exportCsv = useCallback(
    (rows: ScopeRow[]): void => {
      if (rows.length === 0) {
        message.info('没有可导出的条目');
        return;
      }
      const blob = new Blob([`\ufeff${buildCsv(rows)}`], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `扫描漏洞-${today.toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    },
    [today]
  );

  // ---------------- 抽样核对与抽屉 ----------------
  const openSample = useCallback((rows: ScopeRow[]): void => {
    if (rows.length === 0) return;
    setSample(rows);
    setDrawer({ id: rows[0].id, zIndex: 1100, sampleIndex: 0 });
  }, []);
  const closeDrawer = useCallback((): void => {
    setDrawer(null);
    setSample(null);
  }, []);
  const drawerPager: DrawerPager | null =
    sample && drawer?.sampleIndex != null
      ? {
          index: drawer.sampleIndex,
          total: sample.length,
          onPrev: () =>
            setDrawer({ id: sample[Math.max(0, drawer.sampleIndex - 1)].id, zIndex: 1100, sampleIndex: Math.max(0, drawer.sampleIndex - 1) }),
          onNext: () => {
            const nextIndex = Math.min(sample.length - 1, drawer.sampleIndex + 1);
            setDrawer({ id: sample[nextIndex].id, zIndex: 1100, sampleIndex: nextIndex });
          },
        }
      : null;
  const drawerRow = drawer ? rowIndex.get(drawer.id) ?? null : null;
  const drawerProjectId = drawerRow?.projectId ?? null;

  // ---------------- 布局 ----------------
  const [fillRef, fillHeight] = useFillHeight<HTMLDivElement>({
    reserve: 120,
    min: 320,
    remeasureKey: `${items.length > 0}|${scope.loading}|${serverState.loading}|${notice != null}`,
  });
  const variant = isFilterActive(filters) ? 'filtered' : scope.total === 0 ? 'scope' : 'group';
  const renderEmpty = (): React.ReactNode => (
    <QueueEmpty
      variant={variant}
      nextGroup={nextGroup}
      onGotoGroup={gotoGroup}
      onClearFilters={variant === 'filtered' ? () => setFilters(clearFilters()) : undefined}
      unfilteredCount={serverMode ? null : groupRows.length}
      titleOverride={variant === 'scope' ? '全部项目范围内没有台账' : undefined}
      descriptionOverride={variant === 'scope' ? '未发现不代表不存在，请核对各系统扫描完整性。' : undefined}
    />
  );

  const aiFooterRun: AiRunState | null = aiRun
    ? { running: aiRunning, total: aiRun.total, done: aiRun.done, failed: aiRun.failed, skipped: aiRun.skipped }
    : null;

  const tablePagination: false | TablePaginationConfig = serverMode
    ? {
        current: page + 1,
        pageSize: SERVER_PAGE_SIZE,
        total: serverState.total,
        size: 'small',
        showSizeChanger: false,
        showTotal: (total: number) => `共 ${total} 条`,
      }
    : false;

  const renderBody = (): React.ReactNode => {
    if (scope.error) return <QueueError message={describeLoadError(scope.error)} onRetry={() => void scope.reload()} />;
    if (serverMode) {
      if (serverState.error) return <QueueError message={serverState.error} onRetry={reloadAfterChange} />;
      if (serverState.loading && serverRows.length === 0) return <QueueLoading progress={null} />;
      if (serverState.total === 0) return renderEmpty();
      return (
        <div ref={fillRef} style={{ height: fillHeight, minHeight: 320 }}>
          <QueueTable
            items={items}
            group={group}
            selectedIds={selectedIds}
            onToggle={toggleIds}
            onSelectAll={() => toggleIds(selectable.map((row) => row.id), !allSelected)}
            allSelected={allSelected}
            someSelected={someSelected}
            expandedClusterKeys={NO_CLUSTERS}
            onToggleCluster={noop}
            bodyHeight={Math.max(fillHeight - HEADER_HEIGHT, 160)}
            today={today}
            showProject
            pagination={tablePagination}
            onChangePage={(next) => setPageState({ key: pageIdentity, page: next - 1 })}
          />
        </div>
      );
    }
    if (scope.loading && scope.rows.length === 0) return <QueueLoading progress={scope.progress} />;
    if (items.length === 0) return renderEmpty();
    return (
      <div ref={fillRef} style={{ height: fillHeight, minHeight: 320 }}>
        <QueueTable
          items={items}
          group={group}
          selectedIds={selectedIds}
          onToggle={toggleIds}
          onSelectAll={() => toggleIds(selectable.map((row) => row.id), !allSelected)}
          allSelected={allSelected}
          someSelected={someSelected}
          expandedClusterKeys={NO_CLUSTERS}
          onToggleCluster={noop}
          bodyHeight={Math.max(fillHeight - HEADER_HEIGHT, 160)}
          today={today}
          showProject
        />
      </div>
    );
  };

  return (
    <ConfigProvider
      theme={{
        token: { controlHeight: 34 },
        components: {
          Table: { cellPaddingBlock: 4, cellPaddingInline: 10 },
        },
      }}
    >
      <QueueActionContext.Provider value={contextValue}>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {!canDispose && (
            <Alert
              type="warning"
              showIcon
              title={NO_PERMISSION_TEXT}
              description={`当前为只读：可以查看、筛选、导出与看证据；确认、误报、指派等处置动作需要「${UPDATE_STATUS_PERMISSION_NAME}」权限。`}
            />
          )}
          {serverMode && (
            <Alert
              type="info"
              showIcon
              title="当前范围较大，已切换为分页模式"
              description="范围超过 3000 条：筛选、排序与计数由服务端完成，每页 100 条；批量操作只作用于已勾选的行。"
            />
          )}

          {/* 五个头数（台账口径）：未关闭 / 高危及以上未关闭 / 逾期 / 待通报 / 待复测 */}
          <div
            style={{
              display: 'flex',
              gap: 32,
              flexWrap: 'wrap',
              padding: '14px 16px',
              border: `1px solid ${tokens.color.border.subtle}`,
              borderRadius: tokens.radius.md,
              background: tokens.color.bg.surface,
            }}
          >
            <HeadlineNumber label="未关闭" tip="处理状态为待处理 / 已确认 / 疑似已修复的台账条数（全部项目）" value={headlines.unclosed} />
            <HeadlineNumber
              label="高危及以上未关闭"
              tip="未关闭里严重与高危的条数；点击按下严重程度筛选"
              value={headlines.highAndAboveUnclosed}
              onClick={() => setFilters((prev) => ({ ...prev, severities: ['CRITICAL', 'HIGH'] }))}
            />
            <HeadlineNumber
              label="逾期"
              tip="有截止日期且早于今天的待处理 / 已确认条数；点击只看逾期"
              value={headlines.overdue}
              onClick={() => setFilters((prev) => ({ ...prev, overdue: true }))}
            />
            <HeadlineNumber
              label="待通报"
              tip="已确认但还没有通报到漏洞运营的条数；点击切到该分组"
              value={headlines.pendingNotify}
              onClick={() => setGroupKey('pending_notify')}
            />
            <HeadlineNumber
              label="待复测"
              tip="已确认并发起过复测、还没有等到复测扫描的条数；点击切到该分组"
              value={headlines.pendingRetest}
              onClick={() => setGroupKey('pending_retest')}
            />
          </div>

          {/* 工具条：分组 / 排序 / 刷新 */}
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <Typography.Text style={{ color: tokens.color.text.secondary }}>跨项目台账</Typography.Text>
            <GroupMenu options={groupOptions} selectedKey={resolvedGroupKey} onSelect={gotoGroup} />
            <Select<QueueSortKey>
              aria-label="排序"
              value={sort}
              onChange={setSort}
              style={{ width: 148 }}
              popupMatchSelectWidth={false}
              options={(Object.keys(QUEUE_SORT_LABELS) as QueueSortKey[]).map((value) => ({ value, label: QUEUE_SORT_LABELS[value] }))}
              suffixIcon={<span style={{ color: tokens.color.text.tertiary, fontSize: 12, marginRight: 2 }}>排序</span>}
            />
            {serverMode && (
              <Tooltip title="范围超过 3000 条，筛选、排序与计数改由服务端完成，每页 100 条">
                <Tag color="warning" style={{ margin: 0, fontVariantNumeric: 'tabular-nums' }}>
                  分页模式
                </Tag>
              </Tooltip>
            )}
            <span style={{ flex: 1 }} />
            <Tooltip title="重新加载跨项目台账">
              <Button icon={<ReloadOutlined />} loading={scope.loading} onClick={() => void scope.reload()} aria-label="刷新" />
            </Tooltip>
          </div>

          <QueueFilterBar
            filters={filters}
            onChange={setFilters}
            assigneeOptions={assigneeOptions}
            serverMode={serverMode}
            resultCount={filteredCount}
            totalCount={groupTotal ?? 0}
            onClear={() => setFilters(clearFilters())}
            projectOptions={projectOptions}
          />

          {notice && (
            <Typography.Text type="secondary" style={{ fontSize: 12, ...numericStyle }}>
              {notice}
            </Typography.Text>
          )}
          {renderBody()}
          <QueueFooter
            selectedIds={selectedIds}
            canDispose={canDispose}
            group={group}
            onBatch={(kind) => requestAction(kind as BatchActionKind, selectedRows)}
            aiRun={aiFooterRun}
            aiEligible={aiSelection.targets.length}
            aiSkippedNoSnapshot={aiSelection.skipped}
            onStartAiAudit={() => startAiAudit(selectedRows)}
            onStopAiAudit={stopAiAudit}
            onExport={() => exportCsv(selectedRows)}
            onSelectAll={() => toggleIds(selectable.map((row) => row.id), !allSelected)}
            onClear={() => mutateSelection(() => new Set<number>())}
            allSelected={allSelected}
            groupTotal={groupTotal}
            filteredCount={filteredCount}
            nextGroup={nextGroup}
            onGotoGroup={gotoGroup}
            hiddenOpen={null}
            onShowAllLedger={noop}
          />
        </div>
        <DispositionModal
          request={action}
          assignableUsers={assignable ?? []}
          assignableUnavailable={action != null && needsAssign(action.kind) && assignable == null}
          onSample={openSample}
          onSubmit={submitAction}
          onClose={() => setAction(null)}
        />
        {drawerProjectId != null && (
          <FindingDrawer
            projectId={drawerProjectId}
            findingId={drawer?.id ?? null}
            row={drawerRow}
            aiAuditEnabled={drawerRow?.aiAuditEnabled ?? true}
            today={today}
            version={activityVersion}
            zIndex={drawer?.zIndex}
            pager={drawerPager}
            onClose={closeDrawer}
          />
        )}
      </QueueActionContext.Provider>
    </ConfigProvider>
  );
};

export default GlobalLedgerQueue;
