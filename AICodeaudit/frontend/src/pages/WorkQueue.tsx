import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useLiveSearchParams } from '../hooks/useLiveSearchParams';
import { Alert, Button, ConfigProvider, Pagination, Space, Typography, message } from 'antd';
import type { TablePaginationConfig } from 'antd';
import { SyncOutlined } from '@ant-design/icons';
import type { Dayjs } from 'dayjs';
import PendingReverifyPanel from '../components/finding/overview/PendingReverifyPanel';
import DispositionModal, { type DispositionValues, type SubmitResult } from '../components/finding/queue/DispositionModal';
import FindingDrawer, { type DrawerPager } from '../components/finding/queue/FindingDrawer';
import {
  QueueActionContext,
  type ActionKind,
  type ActionRequest,
  type QueueActionContextValue,
} from '../components/finding/queue/queueActionContext';
import QueueFilterBar, { type AssigneeOption } from '../components/finding/queue/QueueFilterBar';
import QueueFooter, { type AiRunState } from '../components/finding/queue/QueueFooter';
import {
  aiAuditTargets,
  buildCsv,
  buildDisplayItems,
  buildServerParams,
  clearFilters,
  clusterSizeById,
  defaultGroupKey,
  groupKeyOf,
  groupLabel,
  hiddenOpenCount,
  initialQueueScope,
  isFilterActive,
  matchesFilters,
  nextGroupWithCount,
  normalizeQueueSort,
  openCountInScope,
  parseGroupKey,
  queueGroupOptions,
  rowsOfGroup,
  selectableRows,
  sortQueueRows,
  statusGroup,
  stepGroup,
  toScopeRow,
  toggleSelection,
  type GroupOption,
} from '../components/finding/queue/queueModel';
import { trackUsageEvent } from '../api/findings';
import { QueueEmpty, QueueError, QueueLoading } from '../components/finding/queue/QueueStates';
import QueueTable from '../components/finding/queue/QueueTable';
import QueueToolbar from '../components/finding/queue/QueueToolbar';
import { numericStyle } from '../components/finding/queue/queueStyles';
import {
  describeActionError,
  describeLoadError,
  NO_PERMISSION_TEXT,
  NO_SNAPSHOT_AI_TOOLTIP,
  NO_SNAPSHOT_TOOLTIP,
  QUEUE_SCOPE_LABELS,
  REVERT_DISPOSITION_REMARK,
} from '../components/finding/queue/queueVocabulary';
import { UPDATE_STATUS_PERMISSION_NAME } from '../utils/permissionDisplay';
import { SIMPLE_QUEUE_SORT_KEYS, type QueueFilters, type QueueGroup, type QueueScopeKind, type QueueSortKey } from '../components/finding/queue/queueTypes';
import type { EvidenceNav } from '../utils/evidenceNav';
import { useFillHeight } from '../components/finding/queue/useFillHeight';
import { useQueueMutations } from '../components/finding/queue/useQueueMutations';
import { useVulnOpsIntegration } from '../contexts/VulnOpsIntegrationContext';
import { VULN_OPS_INTEGRATION_REQUIRED_TIP, isVulnOpsIntegrationReady } from '../config/vulnOps';
import { useFindingScope } from '../hooks/useFindingScope';
import type { ScopeRow } from '../hooks/useFindingScope';
import { useHitDefectsAudit } from '../hooks/useHitDefectsAudit';
import type { HitDefectsDonePayload } from '../hooks/useHitDefectsAudit';
import { useThemeTokens } from '../hooks/useThemeTokens';
import {
  getAssignableUsers,
  getFixClusters,
  getOpsMetrics,
  listFindings,
  syncToVulnOps,
  type FixClusterSummary,
} from '../api/findings';
import type { AssignableUser, OpsMetrics } from '../types/finding';
import { hasMenu, hasPermission } from '../utils/authz';
import { applyAiRunEvent, describeAiRunSettle, type AiRunEventKind } from '../utils/aiAuditSettleNotice';
import type { WorkQueueProps } from '../components/finding/queue/queueTypes';

export type { WorkQueueProps } from '../components/finding/queue/queueTypes';

const PERMISSION = 'vulnerability:update_status';
const SERVER_PAGE_SIZE = 100;
const HEADER_HEIGHT = 37;
const UNASSIGNED = 0;
const EMPTY_IDS: ReadonlySet<number> = new Set<number>();
const CLUSTER_PREVIEW = 8;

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
type EmptyVariant = 'first_scan' | 'scope' | 'group' | 'filtered';

/** 分组键是否成立（项目未开启 AI 审计时没有「待 AI 审计」组）。 */
const groupKeyIsValid = (key: string | null | undefined, aiAuditEnabled: boolean): boolean => {
  const parsed = parseGroupKey(key);
  return parsed != null && !(parsed.kind === 'step' && parsed.step === 'pending_ai' && !aiAuditEnabled);
};

const startOfToday = (): Date => {
  const date = new Date();
  date.setHours(0, 0, 0, 0);
  return date;
};

const toDate = (value?: Dayjs | null): string | undefined => (value ? value.format('YYYY-MM-DD') : undefined);

/**
 * 工作队列：一次会话清空一组「下一步」，30 秒判断一条并就地处置。
 *
 * - 范围默认「本次扫描检出 + 待复核修复」（没有当前任务时默认全部台账），回答「今天处理什么」；
 *   切到全部台账后回答「查全量、筛选、导出、批量」。
 * - 3000 条以内客户端筛选排序 + 虚拟滚动；超过切服务端分页。
 * - 所有处置动作走 `vulnerability:update_status` 门控；行里只有台账轻量字段。
 */
const WorkQueue: React.FC<WorkQueueProps> = ({
  projectId,
  taskId,
  engine,
  active = true,
  initialGroup,
  initialScope,
  initialFilters,
  initialOpenFinding,
  onOpenAudit,
  onEvidenceNavReady,
  onOpenOverview,
  onRequestScan,
  refreshToken,
}) => {
  const tokens = useThemeTokens();
  const [searchParams, setSearchParams] = useLiveSearchParams();
  const taskIdValue = taskId ?? null;
  const systemId = searchParams.get('systemId') ?? undefined;

  // ---------------- 权限 ----------------
  const [canDispose, setCanDispose] = useState<boolean>(() => hasPermission(PERMISSION));
  useEffect(() => {
    const sync = (): void => setCanDispose(hasPermission(PERMISSION));
    window.addEventListener('authz-updated', sync);
    return () => window.removeEventListener('authz-updated', sync);
  }, []);

  // ---------------- 范围 / 分组 / 排序 / 视图（props 的 initial* 优先于 URL） ----------------
  // 默认「本次扫描检出」：当前任务号是异步加载来的，挂载时多半还没到，不能拿它定默认范围
  // （否则直接用地址进来的都落到了全部台账）；没有任务时由下面的 effectiveScope 退回全部台账
  const [scopeKind, setScopeKind] = useState<QueueScopeKind>(
    () => initialQueueScope(initialScope, searchParams.get('scope'))
  );
  const [groupKey, setGroupKey] = useState<string>(() => {
    const fromProps = groupKeyIsValid(initialGroup, true) ? String(initialGroup) : null;
    if (fromProps) return fromProps;
    const fromUrl = searchParams.get('group');
    return groupKeyIsValid(fromUrl, true) ? String(fromUrl) : '';
  });
  // 排序只有「建议顺序」「严重程度」；旧地址里的其它排序方式落到「严重程度」，选择写回地址（见 URL 同步）
  const [sort, setSort] = useState<QueueSortKey>(() => normalizeQueueSort(searchParams.get('sort')));

  // 没有当前扫描任务时「本次扫描检出」无从谈起，退回全部台账
  const effectiveScope: QueueScopeKind = taskIdValue == null && scopeKind === 'task' ? 'all' : scopeKind;

  const [filters, setFilters] = useState<QueueFilters>(() => {
    // URL keyword（别的页面按编号定位到队列）合入初始筛选；props 的 initialFilters 优先级更高
    const urlKeyword = (searchParams.get('keyword') ?? '').trim();
    return { ...clearFilters(), ...(initialFilters ?? {}), ...(urlKeyword ? { keyword: urlKeyword } : {}) };
  });
  const [today] = useState<Date>(startOfToday);

  // 页签保持挂载时 props 变化要同步进来：渲染期按「上次见到的值」比较后更新，不用副作用
  const [seenProps, setSeenProps] = useState({ initialGroup, initialScope });
  if (seenProps.initialGroup !== initialGroup || seenProps.initialScope !== initialScope) {
    const nextGroup = groupKeyIsValid(initialGroup, true) ? String(initialGroup) : null;
    setSeenProps({ initialGroup, initialScope });
    if (nextGroup) setGroupKey(nextGroup);
    if (initialScope) setScopeKind(initialScope);
    // initialFilters 与 initial* 同源（同一个 queuePreset）：preset 变化时重新应用一次
    if (initialFilters) setFilters(() => ({ ...clearFilters(), ...initialFilters }));
  }

  // initialFilters 按内容比较：只应用一次；内容变化（例如概览再次点「重审过期结论」）时重新应用
  const [seenFilters, setSeenFilters] = useState<string>(() => JSON.stringify(initialFilters ?? null));
  const nextFiltersJson = JSON.stringify(initialFilters ?? null);
  if (nextFiltersJson !== seenFilters) {
    setSeenFilters(nextFiltersJson);
    if (initialFilters) setFilters(() => ({ ...clearFilters(), ...initialFilters }));
  }

  // ---------------- 数据 ----------------
  const scope = useFindingScope({ projectId, taskId: taskIdValue, scope: effectiveScope, active });
  const serverMode = scope.mode === 'server';
  const mutations = useQueueMutations(scope, { canDispose, projectId });

  // 服务端（分页）模式不支持「结论可能过期」筛选：切进来时如实清掉，不让筛选名存实亡
  if (serverMode && filters.stale) {
    setFilters((prev) => (prev.stale ? { ...prev, stale: false } : prev));
  }

  // 默认分组：第一次加载完成后落在第一个非空组；之后不再跟着计数跳——清空一组时让人看到「这一组已清空」
  const [autoGroup, setAutoGroup] = useState<{ started: boolean; key: string | null }>({ started: false, key: null });
  if (autoGroup.key == null) {
    if (!autoGroup.started && scope.loading) {
      setAutoGroup({ started: true, key: null });
    } else if (autoGroup.started && !scope.loading) {
      setAutoGroup({ started: true, key: defaultGroupKey(scope.counts, scope.aiAuditEnabled) });
    }
  }
  const resolvedGroupKey = groupKeyIsValid(groupKey, scope.aiAuditEnabled)
    ? groupKey
    : groupKeyIsValid(autoGroup.key, scope.aiAuditEnabled)
      ? (autoGroup.key as string)
      : defaultGroupKey(scope.counts, scope.aiAuditEnabled);
  const group = useMemo<QueueGroup>(() => parseGroupKey(resolvedGroupKey) ?? stepGroup('priority_confirm'), [resolvedGroupKey]);
  const isPendingGroup = group.kind === 'status' ? group.status === 'fixed_candidate' : group.step === 'pending_reverify';
  const foldClusters = group.kind === 'step' && group.step === 'priority_confirm' && !serverMode;

  // ---------------- URL 同步（group / scope / sort）：刷新或把地址发给别人都能回到原状 ----------------
  useEffect(() => {
    if (!active) return;
    // 用函数式更新拿「当前」的地址：刚切到「漏洞」页时页签壳也在写 tab 参数，
    // 拿闭包里的旧地址回写会把它刚写上的 tab=queue 冲掉（刷新后落回概览）
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      const target: Array<[string, string]> = [
        ['group', resolvedGroupKey],
        ['scope', effectiveScope],
        ['sort', sort],
      ];
      for (const [key, value] of target) next.set(key, value);
      // 队列只有列表一种视图：旧地址里的 ?view=board 摘掉，落到列表
      next.delete('view');
      return next;
    }, { replace: true });
    // 地址变了（页签壳写 tab、浏览器前进后退）也跟着对齐一次；值没变时不会再次触发
  }, [active, resolvedGroupKey, effectiveScope, sort, searchParams, setSearchParams]);

  // 深链 keyword（别的页面按漏洞编号定位到队列）：地址没指定分组时落在默认分组；该分组下没有匹配，
  // 就切到第一个有匹配的分组（本范围都没有时切到「全部台账」）并说明——只在进入时判断一次，
  // 之后用户自己换分组 / 改关键字不再自动跳。服务端分页模式没有全量行，不做这个判断。
  // 等第一次加载完成后再判断（autoGroup.started 表示见过加载过程）：首帧 rows 还是空的，不能拿来当「没有匹配」
  const keywordLandingDoneRef = useRef(false);
  // 地址里的分组是否是用户指定的：只在进入时看一次（URL 同步 effect 稍后会把当前分组写进地址，不能拿实时值判断）
  const [enteredWithGroupParam] = useState<boolean>(() => Boolean(searchParams.get('group')));
  useEffect(() => {
    if (!active || keywordLandingDoneRef.current || serverMode || !autoGroup.started || scope.loading) return;
    const urlKeyword = (searchParams.get('keyword') ?? '').trim();
    if (!urlKeyword) return;
    keywordLandingDoneRef.current = true;
    if (enteredWithGroupParam) return;
    const matchesKeyword = (row: ScopeRow): boolean => matchesFilters(row, filters);
    if (rowsOfGroup(scope.rows, group).some(matchesKeyword)) return;
    const landed = queueGroupOptions(scope.counts, effectiveScope, scope.aiAuditEnabled)
      .map((option) => option.group)
      .find((candidate) => rowsOfGroup(scope.rows, candidate).some(matchesKeyword));
    if (landed) {
      setGroupKey(groupKeyOf(landed));
      message.info(`「${groupLabel(group)}」分组下没有匹配「${urlKeyword}」的漏洞，已切到「${groupLabel(landed)}」`);
      return;
    }
    if (effectiveScope !== 'all') {
      setScopeKind('all');
      message.info(`「${QUEUE_SCOPE_LABELS[effectiveScope]}」范围的各分组里都没有匹配「${urlKeyword}」的漏洞，已切到「${QUEUE_SCOPE_LABELS.all}」`);
    }
  }, [active, serverMode, autoGroup.started, scope.loading, scope.rows, scope.counts, scope.aiAuditEnabled, searchParams, filters, group, effectiveScope, enteredWithGroupParam]);

  // ---------------- 客户端模式：分组 → 筛选 → 排序 → 折叠 ----------------
  const groupRows = useMemo(() => (serverMode ? [] : rowsOfGroup(scope.rows, group)), [scope.rows, group, serverMode]);
  const filteredRows = useMemo(() => groupRows.filter((row) => matchesFilters(row, filters)), [groupRows, filters]);
  const sortedRows = useMemo(
    () => sortQueueRows(filteredRows, sort, { clusterSizeById: clusterSizeById(filteredRows), today }),
    [filteredRows, sort, today]
  );

  const [expandedClusters, setExpandedClusters] = useState<ReadonlySet<string>>(() => new Set());
  const toggleCluster = useCallback((clusterKey: string): void => {
    setExpandedClusters((prev) => {
      const next = new Set(prev);
      if (next.has(clusterKey)) next.delete(clusterKey);
      else next.add(clusterKey);
      return next;
    });
  }, []);

  // ---------------- 服务端模式：分页列表与修复点 ----------------
  // 筛选、分组、排序一变页码就回到第 1 页：用「键」派生，不用副作用去改状态
  const pageIdentity = `${effectiveScope}|${resolvedGroupKey}|${sort}|${JSON.stringify(filters)}`;
  const [pageState, setPageState] = useState<{ key: string; page: number }>({ key: '', page: 0 });
  const page = pageState.key === pageIdentity ? pageState.page : 0;
  const [reloadToken, setReloadToken] = useState(0);

  const serverParams = useMemo(() => {
    if (!serverMode || !active) return null;
    // 待复核修复的行不在本次扫描的检出里：按处理状态取项目内全部疑似已修复
    if (isPendingGroup) {
      return buildServerParams({ scope: 'all', taskId: null, group: statusGroup('fixed_candidate'), filters, sort, page, size: SERVER_PAGE_SIZE });
    }
    return buildServerParams({ scope: effectiveScope, taskId: taskIdValue, group, filters, sort, page, size: SERVER_PAGE_SIZE });
  }, [serverMode, active, isPendingGroup, group, filters, sort, page, effectiveScope, taskIdValue]);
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
        const res = await listFindings(projectId, serverParams);
        if (cancelled) return;
        const rows = (res?.items ?? []).map((row) =>
          toScopeRow(row, {
            aiAuditEnabled: scope.aiAuditEnabled,
            notifyApplicable: scope.notifyApplicable,
            source:
              effectiveScope === 'task' && (row.status || '') === 'fixed_candidate' ? 'pending' : 'task',
          })
        );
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
  }, [serverParams, serverParamsKey, projectId, sort, today, reloadToken, scope.aiAuditEnabled, scope.notifyApplicable, effectiveScope]);

  const showServerClusters = serverMode && group.kind === 'step' && group.step === 'priority_confirm';
  const [serverClusters, setServerClusters] = useState<{ list: FixClusterSummary[]; error: string | null }>({ list: [], error: null });
  useEffect(() => {
    if (!showServerClusters || !active) return;
    let cancelled = false;
    const run = async (): Promise<void> => {
      try {
        const list = await getFixClusters(projectId, effectiveScope === 'task' ? taskIdValue : null);
        if (!cancelled) setServerClusters({ list: list ?? [], error: null });
      } catch (err) {
        if (!cancelled) setServerClusters({ list: [], error: describeLoadError(err) });
      }
    };
    void run();
    return () => {
      cancelled = true;
    };
  }, [showServerClusters, active, projectId, effectiveScope, taskIdValue, reloadToken]);

  // 分页模式下的修复点：只报组数与条数，点开某一组才按 id 取成员
  const [clusterPeek, setClusterPeek] = useState<{ key: string; count: number; rows: ScopeRow[] | null; error: string | null } | null>(null);
  const openClusterPeek = useCallback(
    async (cluster: FixClusterSummary): Promise<void> => {
      const key = cluster.key;
      setClusterPeek({ key, count: cluster.count, rows: null, error: null });
      try {
        const res = await listFindings(projectId, { ids: cluster.findingIds, size: Math.max(cluster.findingIds.length, 1) });
        const rows = (res?.items ?? []).map((row) =>
          toScopeRow(row, { aiAuditEnabled: scope.aiAuditEnabled, notifyApplicable: scope.notifyApplicable, clusterSize: cluster.count })
        );
        setClusterPeek({ key, count: cluster.count, rows, error: null });
      } catch (err) {
        setClusterPeek({ key, count: cluster.count, rows: null, error: describeLoadError(err) });
      }
    },
    [projectId, scope.aiAuditEnabled, scope.notifyApplicable]
  );

  // ---------------- 台账里另有 N 条待处理不在本次检出中 ----------------
  const [metrics, setMetrics] = useState<OpsMetrics | null>(null);
  useEffect(() => {
    if (effectiveScope !== 'task' || !active || taskIdValue == null) return;
    let cancelled = false;
    const run = async (): Promise<void> => {
      try {
        const data = await getOpsMetrics(projectId, { taskId: taskIdValue, engine: engine ?? null });
        if (!cancelled) setMetrics(data ?? null);
      } catch {
        if (!cancelled) setMetrics(null);
      }
    };
    void run();
    return () => {
      cancelled = true;
    };
  }, [effectiveScope, active, taskIdValue, projectId, engine, reloadToken]);

  const triageOpen = metrics?.triage?.open;
  const hiddenOpen =
    effectiveScope === 'task' && typeof triageOpen === 'number' && !scope.loading
      ? hiddenOpenCount(triageOpen, openCountInScope(scope))
      : null;

  // ---------------- 可指派用户 ----------------
  const [assignable, setAssignable] = useState<AssignableUser[] | null>(null);
  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    const run = async (): Promise<void> => {
      try {
        const list = await getAssignableUsers(projectId);
        if (!cancelled) setAssignable(list ?? []);
      } catch {
        if (!cancelled) setAssignable(null);
      }
    };
    void run();
    return () => {
      cancelled = true;
    };
  }, [projectId, active]);

  const assigneeOptions = useMemo<AssigneeOption[]>(() => {
    const labels = new Map<number, string>();
    if (!serverMode) {
      for (const row of scope.rows) {
        if (row.assigneeUserId && !labels.has(row.assigneeUserId)) {
          labels.set(row.assigneeUserId, row.assigneeName || `用户 #${row.assigneeUserId}`);
        }
      }
    }
    for (const user of assignable ?? []) {
      labels.set(user.id, user.displayName ? `${user.displayName}（${user.username}）` : user.username);
    }
    const options = [...labels].map(([value, label]) => ({ value, label })).sort((a, b) => a.label.localeCompare(b.label, 'zh-CN'));
    return serverMode ? options : [{ value: UNASSIGNED, label: '未指派' }, ...options];
  }, [scope.rows, assignable, serverMode]);

  // ---------------- 展示项 ----------------
  const tableRows = useMemo<ScopeRow[]>(
    () => (serverMode ? (clusterPeek ? clusterPeek.rows ?? [] : serverRows) : sortedRows),
    [serverMode, clusterPeek, serverRows, sortedRows]
  );
  const items = useMemo(
    () => buildDisplayItems(tableRows, { foldClusters, expandedClusterKeys: expandedClusters }),
    [tableRows, foldClusters, expandedClusters]
  );
  const pendingListRows = useMemo(() => (isPendingGroup && !serverMode ? sortedRows : []), [isPendingGroup, serverMode, sortedRows]);

  const groupTotal: number | null = serverMode ? (group.kind === 'step' ? scope.counts[group.step] ?? 0 : serverState.total) : groupRows.length;
  const filteredCount: number | null = serverMode ? (isFilterActive(filters) ? serverState.total : null) : filteredRows.length;
  const nextGroup = useMemo(() => nextGroupWithCount(scope.counts, group, scope.aiAuditEnabled), [scope.counts, group, scope.aiAuditEnabled]);
  const groupOptions = useMemo(
    () => queueGroupOptions(scope.counts, effectiveScope, scope.aiAuditEnabled),
    [scope.counts, effectiveScope, scope.aiAuditEnabled]
  );

  // ---------------- 选择（换分组即失效，用「键」派生） ----------------
  const selectionKey = `${effectiveScope}|${resolvedGroupKey}`;
  const [selection, setSelection] = useState<{ key: string; ids: Set<number> }>({ key: '', ids: new Set<number>() });
  const selectedIds: ReadonlySet<number> = selection.key === selectionKey ? selection.ids : EMPTY_IDS;
  const mutateSelection = useCallback(
    (make: (prev: Set<number>) => Set<number>): void => {
      setSelection((prev) => ({ key: selectionKey, ids: make(prev.key === selectionKey ? prev.ids : new Set<number>()) }));
    },
    [selectionKey]
  );
  const toggleIds = useCallback(
    (ids: number[], next: boolean): void => mutateSelection((prev) => toggleSelection(prev, ids, next)),
    [mutateSelection]
  );
  const selectable = useMemo(() => selectableRows(tableRows, group), [tableRows, group]);
  /** 「结论可能过期」横幅用的可勾选行：当前分组里筛后能发起 AI 审计的行。 */
  const staleSelectable = useMemo(() => selectableRows(filteredRows, group), [filteredRows, group]);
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

  // ---------------- 批量 AI 审计 ----------------
  const [aiRun, setAiRun] = useState<AiRun | null>(null);
  const [aiRunning, setAiRunning] = useState(false);
  const aiRunRef = useRef<AiRun | null>(null);
  const [activityVersion, setActivityVersion] = useState(0);
  const bumpActivity = useCallback((): void => setActivityVersion((version) => version + 1), []);
  const reloadAfterChange = useCallback((): void => setReloadToken((token) => token + 1), []);
  // 证据面板里处置成功（refreshToken 变化）：范围数据重新拉取，流水与评论跟着刷新
  const seenRefreshTokenRef = useRef(refreshToken);
  const reloadScope = scope.reload;
  useEffect(() => {
    if (seenRefreshTokenRef.current === refreshToken) return;
    seenRefreshTokenRef.current = refreshToken;
    void reloadScope();
    bumpActivity();
    reloadAfterChange();
  }, [refreshToken, reloadScope, bumpActivity, reloadAfterChange]);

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
      const { targets, skipped } = aiAuditTargets(rows);
      if (targets.length === 0) {
        message.warning(NO_SNAPSHOT_AI_TOOLTIP);
        return;
      }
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
      if (skipped.length > 0) message.info(`其中 ${skipped.length} 条没有快照行，不会发起 AI 审计`);
      void startHitDefectsAudit({
        projectId: String(projectId),
        systemId,
        defectIds: snapshotIds,
        force: true,
        skipAudited: false,
        concurrency: 1,
        scene: 'defect_audit',
        useLayoutPanel: false,
      });
    },
    [projectId, systemId, startHitDefectsAudit]
  );

  const stopAiAudit = useCallback((): void => {
    if (!aiRunRef.current) return;
    stopHitDefectsAudit();
    message.info('已停止 AI 审计');
    settleAiRun(null);
  }, [stopHitDefectsAudit, settleAiRun]);

  const aiSelection = useMemo(() => aiAuditTargets(selectedRows), [selectedRows]);

  // ---------------- 通报到漏洞运营（全部台账范围 / 待通报组） ----------------
  const { configured: vulnOpsConfigured, loading: vulnOpsLoading } = useVulnOpsIntegration();
  const hasVulnOpsMenu = hasMenu('vuln_ops') || hasMenu('vuln_ops_vulnerabilities');
  const canOpenVulnOps = hasVulnOpsMenu && isVulnOpsIntegrationReady(vulnOpsLoading, vulnOpsConfigured);
  const [syncing, setSyncing] = useState(false);
  /** 项目级通报：返回处置弹窗需要的 SubmitResult（成功/失败文案给人能采取行动的原因）。 */
  const runVulnOpsSync = useCallback(async (): Promise<SubmitResult> => {
    if (!canOpenVulnOps) {
      return { ok: false, text: VULN_OPS_INTEGRATION_REQUIRED_TIP };
    }
    setSyncing(true);
    try {
      const result = await syncToVulnOps(projectId);
      const created = result?.created ?? 0;
      const updated = result?.updated ?? 0;
      const failed = result?.failed ?? 0;
      const partial = result?.partial ?? 0;
      const skipped = result?.skipped ?? 0;
      if ((result?.findingCount ?? 0) === 0) {
        message.info(`无已确认漏洞可通报（台账 ${result?.totalFindings ?? 0} 条，已跳过 ${skipped} 条未确认项）`);
      } else if (partial > 0) {
        message.warning(`通报完成，但有 ${partial} 条需人工复核（新建 ${created}，更新 ${updated}，失败 ${failed}）`);
      } else if (failed > 0) {
        message.warning(
          `已通报 ${result?.findingCount ?? 0} 条，失败 ${failed} 条${result?.error ? `（${result.error}）` : ''}；失败的条目下次通报会自动重试，也可检查漏洞运营的集成配置后重试`
        );
      } else {
        message.success(`已通报 ${result?.findingCount ?? 0} 条已确认漏洞（新建 ${created}，更新 ${updated}，跳过 ${skipped} 条）`);
      }
      trackUsageEvent({
        type: 'batch_action',
        projectId,
        taskId: taskIdValue,
        props: { action: 'notify', count: result?.findingCount ?? 0 },
      });
      reloadAfterChange();
      void scope.reload();
      return { ok: true, text: '已通报' };
    } catch (err) {
      return { ok: false, text: describeActionError(err, '通报到漏洞运营失败') };
    } finally {
      setSyncing(false);
    }
  }, [canOpenVulnOps, projectId, taskIdValue, reloadAfterChange, scope]);

  // ---------------- 处置 ----------------
  const [action, setAction] = useState<ActionRequest | null>(null);
  const [drawer, setDrawer] = useState<DrawerState | null>(null);
  // 外部入口带着目标漏洞进来（如组件风险页的「处置…」）：nonce 与上次见到的不同就打开它的抽屉。
  // 目标不在当前范围内时抽屉自己取行；处置仍走这里统一的弹窗（理由、守卫、到期日），全站不再有一击改状态。
  const [seenOpenNonce, setSeenOpenNonce] = useState<number | null>(null);
  if (initialOpenFinding && initialOpenFinding.nonce !== seenOpenNonce) {
    setSeenOpenNonce(initialOpenFinding.nonce);
    setDrawer({ id: initialOpenFinding.id });
  }
  const [sample, setSample] = useState<ScopeRow[] | null>(null);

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
        const undo = result.undo;
        const key = `wq-confirm-${row.id}`;
        message.open({
          key,
          type: 'success',
          duration: 6,
          content: (
            <span>
              已确认
              <Button
                type="link"
                size="small"
                style={{ height: 20, padding: '0 4px' }}
                onClick={() => {
                  message.destroy(key);
                  setAction({ kind: 'assign', rows: [row] });
                }}
              >
                指派
              </Button>
              <Button
                type="link"
                size="small"
                style={{ height: 20, padding: '0 4px' }}
                onClick={() => {
                  message.destroy(key);
                  if (!undo) return;
                  void undo().then(() => {
                    message.info('已撤销这次确认');
                    bumpActivity();
                    reloadAfterChange();
                  });
                }}
              >
                撤销
              </Button>
            </span>
          ),
        });
      })();
    },
    [mutations, mutateSelection, bumpActivity, reloadAfterChange]
  );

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
      /** 批量改状态后的统一收尾：「已更新 N 条，M 条失败」，失败的行保留勾选。 */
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
      /** 埋点：处置提交成功只记动作与条数，不带漏洞内容。 */
      const trackDetail = (kind: ActionKind): void =>
        trackUsageEvent({ type: 'detail_action', projectId, taskId: taskIdValue, findingId: first.id, props: { action: kind } });
      const trackBatch = (kind: ActionKind, count: number): void =>
        trackUsageEvent({ type: 'batch_action', projectId, taskId: taskIdValue, props: { action: kind, count } });
      const assignIfNeeded = async (): Promise<SubmitResult | null> => {
        if (!values.assigneeUserId) return null;
        const outcome = await mutations.assignRows(rows, {
          assigneeUserId: values.assigneeUserId,
          dueDate: toDate(values.dueDate),
          remark,
        });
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
          const outcome = await mutations.assignRows(rows, {
            assigneeUserId: values.assigneeUserId,
            dueDate: toDate(values.dueDate),
            remark,
          });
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
          return { ok: true, text: '已记录发起复测', next: 'request_scan' as const };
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
          // 通报是项目级动作（作用于该项目全部已确认漏洞），确认弹窗里已如实说明
          return await runVulnOpsSync();
        }
        case 'reopen': {
          const outcome = await mutations.setStatus(first, { status: 'open', remark: reason });
          if (!outcome.ok) return fail(outcome.error);
          afterSuccess();
          trackDetail('reopen');
          message.success('已重开为待处理');
          return { ok: true, text: '已重开' };
        }
        case 'revert': {
          const outcome = await mutations.setStatus(first, { status: 'open', remark: REVERT_DISPOSITION_REMARK });
          if (!outcome.ok) return fail(outcome.error);
          afterSuccess();
          trackDetail('revert');
          message.success('已撤销处置');
          return { ok: true, text: '已撤销处置' };
        }
        case 'mark_fixed': {
          const outcome = await mutations.setStatus(first, { status: 'fixed', remark: reason, resolutionType: 'manual_closed' });
          if (!outcome.ok) return fail(outcome.error);
          afterSuccess();
          trackDetail('mark_fixed');
          message.success('已标记为已修复（未经复测）');
          return { ok: true, text: '已标记为已修复' };
        }
        case 'dissent_ai': {
          const outcome = await mutations.dissentAi(first, reason);
          if (!outcome.ok) return fail(outcome.error);
          bumpActivity();
          trackDetail('dissent_ai');
          message.success('已记录：不认同 AI 结论');
          return { ok: true, text: '已记录' };
        }
        default:
          return fail();
      }
    },
    [mutations, mutateSelection, bumpActivity, reloadAfterChange, keepFailedSelected, runVulnOpsSync, projectId, taskIdValue]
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
      setAction({ kind, rows });
    },
    [canDispose]
  );

  /**
   * 看证据：带上「队列当前看到的顺序」，证据抽屉据此给「上一条 / 下一条」并连续处置。
   * 客户端模式是筛后排序的全部行；分页模式是已加载的这一页（或正在查看的那个修复点）。
   */
  const navRows = useMemo<ScopeRow[]>(
    () => (isPendingGroup && serverMode ? serverRows : tableRows),
    [isPendingGroup, serverMode, serverRows, tableRows]
  );
  const evidenceNavOf = useCallback(
    (rows: ScopeRow[], row: ScopeRow, kind: EvidenceNav['kind']): EvidenceNav | undefined => {
      const index = rows.findIndex((item) => item.id === row.id);
      if (index < 0) return undefined;
      return {
        items: rows.map((item) => ({ findingId: item.id, snapshotId: item.snapshotId ?? null })),
        index,
        kind,
      };
    },
    []
  );
  const openAudit = useCallback(
    (row: ScopeRow): void => {
      onOpenAudit?.({ findingId: row.id, snapshotId: row.snapshotId ?? null }, evidenceNavOf(navRows, row, 'list'));
    },
    [onOpenAudit, evidenceNavOf, navRows]
  );

  // 证据是按地址打开的（刷新、转发来的链接）：没有经过「看证据」，队列这里把当前顺序补交给面板
  const deepLinkFindingId = searchParams.get('panel') === 'evidence' ? Number(searchParams.get('findingId')) : NaN;
  useEffect(() => {
    if (!active || !onEvidenceNavReady || !Number.isInteger(deepLinkFindingId) || deepLinkFindingId <= 0) return;
    const row = navRows.find((item) => item.id === deepLinkFindingId);
    const nav = row ? evidenceNavOf(navRows, row, 'list') : undefined;
    if (nav) onEvidenceNavReady(nav);
  }, [active, deepLinkFindingId, navRows, evidenceNavOf, onEvidenceNavReady]);

  const canOpenAudit = useCallback(
    (row: ScopeRow): { ok: boolean; reason?: string } => {
      if (row.snapshotId == null) return { ok: false, reason: NO_SNAPSHOT_TOOLTIP };
      if (!onOpenAudit) return { ok: false, reason: '当前没有可进入的漏洞审计工作台' };
      return { ok: true };
    },
    [onOpenAudit]
  );

  const auditingIds = useMemo<ReadonlySet<number>>(() => new Set(aiRun?.snapshotIds ?? []), [aiRun]);

  /**
   * 打开一条即看证据：有快照行的直接进证据抽屉（带着队列顺序，可以连续处置）；
   * 没有快照行的（组件漏洞、入口巡检发现、快照已清理）没有代码可看，才落在轻详情抽屉。
   */
  const openDrawer = useCallback(
    (findingId: number): void => {
      setSample(null);
      const row = rowIndex.get(findingId);
      if (row && row.snapshotId != null && onOpenAudit) {
        openAudit(row);
        return;
      }
      setDrawer({ id: findingId });
      trackUsageEvent({ type: 'row_open', projectId, taskId: taskIdValue, findingId });
    },
    [rowIndex, onOpenAudit, openAudit, projectId, taskIdValue]
  );

  const requestScan = onRequestScan ?? null;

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
      addComment: (commentProjectId, findingId, content) => mutations.addComment(commentProjectId ?? projectId, findingId, content),
      showRankReason: sort === 'suggested',
      requestScan,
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
      requestScan,
      projectId,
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
      link.download = `工作队列-${groupLabel(group)}-${today.toISOString().slice(0, 10)}.csv`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    },
    [group, today]
  );

  // ---------------- 抽样核对（批量误报前先抽 5 条） ----------------
  const openSample = useCallback((rows: ScopeRow[]): void => {
    if (rows.length === 0) return;
    // 抽样核对看的是证据：抽到的条目都有快照行时直接进证据抽屉（叠在处置弹窗之上），逐条翻看
    if (onOpenAudit && rows.every((row) => row.snapshotId != null)) {
      onOpenAudit(
        { findingId: rows[0].id, snapshotId: rows[0].snapshotId ?? null },
        evidenceNavOf(rows, rows[0], 'sample')
      );
      return;
    }
    setSample(rows);
    setDrawer({ id: rows[0].id, zIndex: 1100, sampleIndex: 0 });
  }, [onOpenAudit, evidenceNavOf]);
  const closeDrawer = useCallback((): void => {
    setDrawer(null);
    setSample(null);
  }, []);
  const drawerPager: DrawerPager | null =
    sample && drawer?.sampleIndex != null
      ? {
          index: drawer.sampleIndex,
          total: sample.length,
          onPrev: () => setDrawer({ id: sample[Math.max(0, drawer.sampleIndex - 1)].id, zIndex: 1100, sampleIndex: Math.max(0, drawer.sampleIndex - 1) }),
          onNext: () => {
            const nextIndex = Math.min(sample.length - 1, drawer.sampleIndex + 1);
            setDrawer({ id: sample[nextIndex].id, zIndex: 1100, sampleIndex: nextIndex });
          },
        }
      : null;

  // ---------------- 布局 ----------------
  const isListActive = active;
  const [clustersExpanded, setClustersExpanded] = useState(false);
  const gotoGroup = useCallback(
    (option: GroupOption): void => {
      setGroupKey(groupKeyOf(option.group));
      trackUsageEvent({ type: 'group_open', projectId, taskId: taskIdValue, props: { group: option.key, scope: effectiveScope } });
    },
    [projectId, taskIdValue, effectiveScope]
  );
  const emptyVariant = (): EmptyVariant => {
    if (isFilterActive(filters)) return 'filtered';
    if (scope.total === 0) return effectiveScope === 'task' && taskIdValue != null ? 'first_scan' : 'scope';
    return 'group';
  };
  const renderEmpty = (): React.ReactNode => (
    <QueueEmpty
      variant={emptyVariant()}
      nextGroup={nextGroup}
      onGotoGroup={gotoGroup}
      onOpenOverview={onOpenOverview}
      onClearFilters={emptyVariant() === 'filtered' ? () => setFilters(clearFilters()) : undefined}
      unfilteredCount={serverMode ? null : groupRows.length}
    />
  );

  const [fillRef, fillHeight] = useFillHeight<HTMLDivElement>({
    reserve: 96,
    min: 320,
    remeasureKey: `${active}|${items.length > 0}|${scope.loading}|${serverState.loading}`,
  });

  const serverClusterTotal = serverClusters.list.reduce((sum, cluster) => sum + (cluster.count ?? 0), 0);

  const tablePagination: false | TablePaginationConfig =
    serverMode && !clusterPeek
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
    if (!isListActive) return null;
    if (isPendingGroup) {
      const rows = serverMode ? serverRows : pendingListRows;
      if (serverMode && serverState.error) {
        return <QueueError message={serverState.error} onRetry={reloadAfterChange} />;
      }
      if (rows.length === 0) {
        return (scope.loading || serverState.loading) && !isFilterActive(filters) ? (
          <QueueLoading progress={scope.progress} />
        ) : (
          renderEmpty()
        );
      }
      return (
        <>
          <PendingReverifyPanel
            projectId={projectId}
            rows={rows}
            compact
            onChanged={(ids) => {
              void scope.refreshRows(ids);
              bumpActivity();
              reloadAfterChange();
            }}
            onOpenAudit={(target) => onOpenAudit?.(target)}
          />
          {serverMode && (
            <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 8 }}>
              <Pagination
                current={page + 1}
                pageSize={SERVER_PAGE_SIZE}
                total={serverState.total}
                size="small"
                showSizeChanger={false}
                showTotal={(total) => `共 ${total} 条`}
                onChange={(next) => setPageState({ key: pageIdentity, page: next - 1 })}
              />
            </div>
          )}
        </>
      );
    }
    if (scope.error) return <QueueError message={describeLoadError(scope.error)} onRetry={() => void scope.reload()} />;
    if (serverMode) {
      if (serverState.error) return <QueueError message={serverState.error} onRetry={reloadAfterChange} />;
      if (clusterPeek?.error) return <QueueError message={clusterPeek.error} onRetry={() => setClusterPeek(null)} />;
      if (serverState.loading && !clusterPeek && serverRows.length === 0) return <QueueLoading progress={null} />;
      if (!clusterPeek && serverState.total === 0) return renderEmpty();
      return (
        <div ref={fillRef} style={{ height: fillHeight, minHeight: 320 }}>
          {showServerClusters && (
            <div
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 4,
                padding: '6px 12px',
                marginBottom: 8,
                border: `1px solid ${tokens.color.border.subtle}`,
                borderRadius: tokens.radius.md,
                background: tokens.color.bg.surface,
              }}
            >
              <Space size={8} wrap>
                <Typography.Text strong style={{ fontSize: 12 }}>
                  同一修复点
                </Typography.Text>
                <Typography.Text type="secondary" style={{ fontSize: 12, ...numericStyle }}>
                  {serverClusters.error
                    ? '修复点统计暂不可用'
                    : `${serverClusters.list.length} 组 · 覆盖 ${serverClusterTotal} 条（展开一组按条数从大到小列出）`}
                </Typography.Text>
                {clusterPeek && (
                  <>
                    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                      正在查看：{clusterPeek.count} 条
                      {clusterPeek.rows == null ? '（加载中）' : ''}
                    </Typography.Text>
                    <Button size="small" onClick={() => setClusterPeek(null)}>
                      返回分页列表
                    </Button>
                  </>
                )}
                {!clusterPeek && serverClusters.list.length > CLUSTER_PREVIEW && (
                  <Button size="small" type="link" style={{ height: 20, padding: '0 4px' }} onClick={() => setClustersExpanded((value) => !value)}>
                    {clustersExpanded ? '收起' : `显示全部 ${serverClusters.list.length} 组`}
                  </Button>
                )}
              </Space>
              {!clusterPeek &&
                (clustersExpanded ? serverClusters.list : serverClusters.list.slice(0, CLUSTER_PREVIEW)).map((cluster) => (
                  <div key={cluster.key} style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 12, minWidth: 0 }}>
                    <Typography.Text style={{ ...numericStyle, flex: 'none', minWidth: 44 }}>×{cluster.count}</Typography.Text>
                    <Typography.Text style={{ minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', flex: '1 1 auto' }}>
                      {cluster.file || '位置未记录'}
                    </Typography.Text>
                    <Button size="small" type="link" style={{ height: 20, padding: '0 4px', flex: 'none' }} onClick={() => void openClusterPeek(cluster)}>
                      查看
                    </Button>
                  </div>
                ))}
            </div>
          )}
          <QueueTable
            items={items}
            group={group}
            selectedIds={selectedIds}
            onToggle={toggleIds}
            onSelectAll={() => toggleIds(selectable.map((row) => row.id), !allSelected)}
            allSelected={allSelected}
            someSelected={someSelected}
            expandedClusterKeys={expandedClusters}
            onToggleCluster={toggleCluster}
            bodyHeight={Math.max(fillHeight - HEADER_HEIGHT - (showServerClusters ? 48 : 0), 160)}
            today={today}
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
          expandedClusterKeys={expandedClusters}
          onToggleCluster={toggleCluster}
          bodyHeight={Math.max(fillHeight - HEADER_HEIGHT, 160)}
          today={today}
        />
      </div>
    );
  };

  const aiFooterRun: AiRunState | null = aiRun
    ? { running: aiRunning, total: aiRun.total, done: aiRun.done, failed: aiRun.failed, skipped: aiRun.skipped }
    : null;
  const drawerRow = drawer ? rowIndex.get(drawer.id) ?? null : null;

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
          {active && !canDispose && (
            <Alert
              type="warning"
              showIcon
              title={NO_PERMISSION_TEXT}
              description={`当前为只读：可以查看、筛选、导出与看证据；确认、误报、指派等处置动作需要「${UPDATE_STATUS_PERMISSION_NAME}」权限。`}
            />
          )}
          {active && serverMode && (
            <Alert
              type="info"
              showIcon
              title="当前范围较大，已切换为分页模式"
              description="范围超过 3000 条：筛选、排序与计数由服务端完成，每页 100 条；批量操作只作用于已勾选的行。"
            />
          )}
          <QueueToolbar
            scope={effectiveScope}
            hasTaskId={taskIdValue != null}
            onScopeChange={setScopeKind}
            groupOptions={groupOptions}
            groupKey={resolvedGroupKey}
            onGroupSelect={gotoGroup}
            sort={sort}
            onSortChange={setSort}
            sortOptions={SIMPLE_QUEUE_SORT_KEYS}
            loading={scope.loading}
            onReload={() => {
              void scope.reload();
              reloadAfterChange();
            }}
            actions={
              <>
                {onOpenOverview && (
                  <Button type="link" style={{ padding: '0 6px' }} onClick={onOpenOverview}>
                    扫描概览
                  </Button>
                )}
                {effectiveScope === 'all' && hasVulnOpsMenu && (
                  <Button
                    icon={<SyncOutlined />}
                    loading={syncing}
                    disabled={!canOpenVulnOps}
                    onClick={() => void runVulnOpsSync()}
                    title={canOpenVulnOps ? '把已确认的漏洞通报到漏洞运营' : VULN_OPS_INTEGRATION_REQUIRED_TIP}
                  >
                    通报到漏洞运营
                  </Button>
                )}
              </>
            }
          />
          {isListActive && (
            <QueueFilterBar
              simple
              filters={filters}
              onChange={setFilters}
              assigneeOptions={assigneeOptions}
              serverMode={serverMode}
              resultCount={filteredCount}
              totalCount={groupTotal ?? 0}
              onClear={() => setFilters(clearFilters())}
            />
          )}
          {isListActive && filters.stale && !serverMode && (
            <Alert
              type="warning"
              showIcon
              title={`只看结论可能过期的条目：本组 ${filteredRows.length} 条`}
              description={
                <Space size={10} wrap>
                  <Button
                    size="small"
                    type="primary"
                    disabled={staleSelectable.length === 0}
                    onClick={() => {
                      toggleIds(staleSelectable.map((row) => row.id), true);
                      startAiAudit(staleSelectable);
                    }}
                  >
                    全选并发起 AI 审计
                  </Button>
                  <Typography.Text type="secondary" style={{ fontSize: 12 }}>
                    只作用于当前分组；其它分组里的过期条目要切到对应分组处理。
                  </Typography.Text>
                </Space>
              }
            />
          )}
          {renderBody()}
          {isListActive && (
            <QueueFooter
              selectedIds={selectedIds}
              canDispose={canDispose}
              group={group}
              onBatch={(kind) => requestAction(kind, selectedRows)}
              aiRun={aiFooterRun}
              aiEligible={aiSelection.targets.length}
              aiSkippedNoSnapshot={aiSelection.skipped.length}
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
              hiddenOpen={hiddenOpen}
              onShowAllLedger={() => setScopeKind('all')}
            />
          )}
        </div>
        <DispositionModal
          request={action}
          assignableUsers={assignable ?? []}
          assignableUnavailable={assignable == null}
          onSample={openSample}
          onSubmit={async (request, values) => {
            const result = await submitAction(request, values);
            if (result.ok && result.next === 'request_scan') onRequestScan?.();
            return result;
          }}
          onClose={() => setAction(null)}
        />
        <FindingDrawer
          projectId={projectId}
          findingId={drawer?.id ?? null}
          row={drawerRow}
          aiAuditEnabled={scope.aiAuditEnabled}
          today={today}
          version={activityVersion}
          zIndex={drawer?.zIndex}
          pager={drawerPager}
          onClose={closeDrawer}
        />
      </QueueActionContext.Provider>
    </ConfigProvider>
  );
};

export default WorkQueue;
