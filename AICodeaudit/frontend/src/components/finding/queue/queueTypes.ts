/**
 * 工作队列的共享类型与一个空筛选常量。
 *
 * 页面（pages/WorkQueue.tsx）、纯函数模型（queueModel.ts）、词表与子组件都从这里取类型，
 * 避免它们互相引用实现文件。组件文件只导出组件，所以类型放在这里。
 */
import type { AiVerdict, EngineVerdict, NextStep } from '../../../utils/nextStep';

export type QueueScopeKind = 'task' | 'all';

export type QueueView = 'list' | 'board';

export type QueueSortKey = 'suggested' | 'severity' | 'firstSeen' | 'lastSeen' | 'dueDate';

/** 队列分组：六个「下一步」之一，或用于看板/外部定位的某个处理状态。 */
export type QueueGroup =
  | { kind: 'step'; step: NextStep }
  | { kind: 'status'; status: string };

export type MatrixFilter = { ai: AiVerdict; engine: EngineVerdict };

/** 筛选条件：全部为空表示不过滤。多值筛选在服务端模式下只取第一个值（接口只收单值）。 */
export type QueueFilters = {
  severities: string[];
  kinds: string[];
  /** 位置关键字：匹配落点、编号与标题。 */
  keyword: string;
  /** 0 表示「未指派」。 */
  assigneeUserIds: number[];
  statuses: string[];
  aiVerdicts: AiVerdict[];
  /** 可达性（输入源标记）：WEB / OTHER_SOURCE / UNKNOWN / NOT_APPLICABLE。 */
  reaches: string[];
  /** 点判定矩阵的格子得到的人工结论 × 引擎判定过滤。 */
  matrix: MatrixFilter | null;
  /** 只看「结论可能过期」：AI 结论所基于的任务早于该漏洞最近一次被报出的任务。 */
  stale: boolean;
  /** 只看逾期：有截止日期、早于今天、且状态是待处理或已确认。 */
  overdue: boolean;
  /** 项目（跨项目台账页专用）：按行上的 projectId 过滤；单项目队列恒为空。 */
  projectIds: number[];
};

export const EMPTY_FILTERS: QueueFilters = {
  severities: [],
  kinds: [],
  keyword: '',
  assigneeUserIds: [],
  statuses: [],
  aiVerdicts: [],
  reaches: [],
  matrix: null,
  stale: false,
  overdue: false,
  projectIds: [],
};

export type WorkQueueProps = {
  projectId: number;
  /** 当前扫描任务 */
  taskId?: number | null;
  engine?: string | null;
  /** 页签是否激活；false 时不加载 */
  active?: boolean;
  /** 「下一步」分组键（10 个之一，如 pending_notify / pending_retest / follow_up）或 'status:<处理状态key>'（看板定位用） */
  initialGroup?: string | null;
  initialView?: QueueView;
  initialScope?: QueueScopeKind;
  /** 初始筛选（例如从概览「重审过期结论」进来时只看结论可能过期的条目）；nonce 不变时只应用一次 */
  initialFilters?: Partial<QueueFilters>;
  /** 外部入口（组件风险页的「处置…」）：进队列即打开该漏洞的详情抽屉；nonce 变化即重新打开 */
  initialOpenFinding?: { id: number; nonce: number } | null;
  /** 「看证据」→ 漏洞审计工作台 */
  onOpenAudit?: (target: { findingId: number; snapshotId?: number | null }) => void;
  onOpenOverview?: () => void;
  /** 发起复测写完流水后跳去「发起扫描」 */
  onRequestScan?: () => void;
};
