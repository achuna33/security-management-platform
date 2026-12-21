/**
 * 入口巡检「进行中」的实时进度纯函数（2026-12-17 工作台整改 A1–A3）。
 *
 * 批次未结束前，作业摘要里的 confirmedCount / failedCount 等字段恒为 0（终态才汇总），
 * 但逐入口结果行是随批次落库的——运行中的计数、估时、结论摘要全部从结果行派生，
 * 与终态摘要分开呈现（界面标注「目前」），避免「跑了三分之一屏幕还全是 0」。
 */
import { formatBatchDuration } from '../batchAudit/batchSummary';
import {
  CATEGORY_ZH, type PatrolJobBrief, type PatrolJobSummary, type PatrolResultRow, type PatrolVerdict,
} from './types';

export type PatrolLiveTally = {
  /** 已审的入口数（不含项目情报 / 业务流单元——它们不在入口清单里） */
  total: number;
  confirmed: number;
  review: number;
  rejected: number;
  skipped: number;
  failed: number;
  /** 入口清单以外辅助单元的结论 */
  auxiliary: PatrolAuxiliaryTally;
};

export type PatrolAuxiliaryTally = {
  /** 项目情报单元（已知漏洞指纹定位，至多 1 个）的结论；没跑过为 null */
  intel: PatrolVerdict | null;
  /** 业务流单元各结论的条数 */
  flows: Record<PatrolVerdict, number>;
  flowTotal: number;
};

const VERDICT_SHORT: Record<PatrolVerdict, string> = {
  confirmed: '确认', review: '需人工复核', rejected: '控制完备', failed: '失败', skipped: '跳过',
};

/**
 * 入口清单以外的辅助单元：项目级「已知漏洞指纹定位」（1 个）与业务流单元（0..N 个）。
 * 后端落行时 framework 分别是 intel / flow；旧批次没有 framework 时按逻辑键兜底。
 * 它们的结论不能混进入口的五类计数——否则五类之和比入口总数多（作业 184：140 个入口，合计 141）。
 */
export const isAuxiliaryPatrolRow = (r: Pick<PatrolResultRow, 'framework' | 'logicalId'>): boolean =>
  r.framework === 'intel' || r.framework === 'flow'
  || r.logicalId === 'project-intel' || (r.logicalId ?? '').startsWith('flow:');

const emptyAuxiliary = (): PatrolAuxiliaryTally => ({
  intel: null,
  flows: { confirmed: 0, review: 0, rejected: 0, skipped: 0, failed: 0 },
  flowTotal: 0,
});

/** 按结论分桶统计结果行（只数入口）；辅助单元单独记账；未知结论只计入 total，不进任何桶。 */
export const tallyPatrolRows = (rows: PatrolResultRow[]): PatrolLiveTally => {
  const tally: PatrolLiveTally = {
    total: 0, confirmed: 0, review: 0, rejected: 0, skipped: 0, failed: 0, auxiliary: emptyAuxiliary(),
  };
  for (const r of rows) {
    if (isAuxiliaryPatrolRow(r)) {
      if (r.framework === 'intel' || r.logicalId === 'project-intel') {
        tally.auxiliary.intel = r.verdict;
      } else {
        tally.auxiliary.flowTotal += 1;
        tally.auxiliary.flows[r.verdict] += 1;
      }
      continue;
    }
    tally.total += 1;
    if (r.verdict === 'confirmed') tally.confirmed += 1;
    else if (r.verdict === 'review') tally.review += 1;
    else if (r.verdict === 'rejected') tally.rejected += 1;
    else if (r.verdict === 'skipped') tally.skipped += 1;
    else if (r.verdict === 'failed') tally.failed += 1;
  }
  return tally;
};

/** 辅助单元在界面上的名字：情报单元是项目级的；业务流带资源名（后端把资源名写在 className 的括号里）。 */
export const auxiliaryRowLabel = (r: Pick<PatrolResultRow, 'framework' | 'logicalId' | 'className' | 'route'>): string => {
  if (r.framework === 'intel' || r.logicalId === 'project-intel') return '项目情报单元（已知漏洞指纹定位）';
  const resource = (r.className ?? '').match(/^\(flow:(.*)\)$/)?.[1] ?? (r.route ? r.route.replace(/^\//, '') : '');
  return resource ? `业务流 ${resource}` : '业务流单元';
};

/** 完成卡下方的一行说明：入口以外还有哪些单元、结论是什么；没有辅助单元返回 null。 */
export const describeAuxiliary = (aux: PatrolAuxiliaryTally): string | null => {
  const parts: string[] = [];
  if (aux.intel) parts.push(`项目情报单元：${VERDICT_SHORT[aux.intel]}`);
  if (aux.flowTotal > 0) {
    const flows = (Object.keys(aux.flows) as PatrolVerdict[])
      .filter((v) => aux.flows[v] > 0)
      .map((v) => `${VERDICT_SHORT[v]} ${aux.flows[v]}`);
    parts.push(`业务流单元 ${aux.flowTotal} 个（${flows.join(' · ')}）`);
  }
  return parts.length > 0 ? `入口以外：${parts.join('；')}` : null;
};

/** 从批次摘要的 auxiliary 字段还原辅助单元的结论（结果行还没加载到时用；旧摘要没有该字段 → 全空）。 */
export const auxiliaryTallyFromSummary = (summary?: PatrolJobSummary | null): PatrolAuxiliaryTally => {
  const tally = emptyAuxiliary();
  const auxiliary = summary?.auxiliary;
  if (!auxiliary) return tally;
  tally.intel = auxiliary.intel ?? null;
  for (const verdict of Object.keys(tally.flows) as PatrolVerdict[]) {
    tally.flows[verdict] = auxiliary.flows?.[verdict] ?? 0;
    tally.flowTotal += tally.flows[verdict];
  }
  return tally;
};

/**
 * 物理入口的键：文件 + 逻辑键。PHP 入口的逻辑键是「类名@方法名」，不同模块里的同名类
 * （admin/controller/Ajax.php 与 api/controller/Ajax.php 都是 Ajax@area）是两个入口，跨批次对比要分开算。
 */
export const patrolEntryKey = (r: Pick<PatrolResultRow, 'logicalId' | 'filePath'>): string =>
  `${r.filePath ?? ''}::${r.logicalId}`;

/**
 * 每个入口的短路径：默认取最后两段；同一个「类#方法」有多个入口时逐段加长，直到互相区分
 * （admin/controller/Ajax.php 与 api/controller/Ajax.php 只看最后两段是一样的，分不出是哪个模块）。
 */
export const entryPathHints = (
  rows: Array<Pick<PatrolResultRow, 'id' | 'className' | 'methodName' | 'filePath'>>,
): Map<number, string> => {
  const labelKey = (r: Pick<PatrolResultRow, 'className' | 'methodName'>): string =>
    `${(r.className ?? '').split(/[.$]/).filter(Boolean).pop() ?? ''}#${r.methodName ?? ''}`;
  const byLabel = new Map<string, typeof rows>();
  for (const r of rows) {
    const group = byLabel.get(labelKey(r));
    if (group) group.push(r);
    else byLabel.set(labelKey(r), [r]);
  }
  const hints = new Map<number, string>();
  for (const group of byLabel.values()) {
    const paths = group.map((r) => (r.filePath ?? '').split('/').filter(Boolean));
    group.forEach((r, i) => {
      const segments = paths[i];
      if (group.length === 1 || segments.length === 0) {
        hints.set(r.id, segments.slice(-2).join('/'));
        return;
      }
      // 加到最长都没法区分（路径完全相同）就用全路径
      let hint = segments.join('/');
      for (let size = 2; size <= segments.length; size++) {
        const suffix = segments.slice(-size).join('/');
        if (!paths.some((other, j) => j !== i && other.slice(-size).join('/') === suffix)) {
          hint = suffix;
          break;
        }
      }
      hints.set(r.id, hint);
    });
  }
  return hints;
};

export type PatrolTimingInput = {
  /** 批次创建时间（接口 createdAt） */
  createdAt?: string | null;
  now: number;
  /** 已审入口数（结果行数） */
  done: number;
  /** 入口总数；未知传 null */
  total: number | null;
  /** 接口给出的进度百分比（0–100），总数未知时的估算依据 */
  percent: number | null;
};

export type PatrolTiming = {
  elapsedMs: number | null;
  /** 预计剩余毫秒；估不出为 null（界面不显示，不编数字） */
  remainingMs: number | null;
};

const toMs = (value?: string | null): number | null => {
  if (!value) return null;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? ms : null;
};

/**
 * 已用时间与预计剩余：按目前已审速度线性外推（已用时间 ÷ 已审数 × 剩余数）。
 * 首个入口审完前、缺少起点时间时估不出；已审完剩余为 0。
 */
export const estimatePatrolTiming = ({ createdAt, now, done, total, percent }: PatrolTimingInput): PatrolTiming => {
  const startMs = toMs(createdAt);
  const elapsedMs = startMs != null && now >= startMs ? now - startMs : null;
  if (elapsedMs == null || elapsedMs <= 0 || done <= 0) return { elapsedMs, remainingMs: null };
  const remainingEntries = total != null && total > done ? total - done : null;
  if (remainingEntries != null) {
    return { elapsedMs, remainingMs: Math.round((elapsedMs / done) * remainingEntries) };
  }
  if (percent == null || percent <= 0 || percent >= 100) {
    return { elapsedMs, remainingMs: percent != null && percent >= 100 ? 0 : null };
  }
  return { elapsedMs, remainingMs: Math.round((elapsedMs * (100 - percent)) / percent) };
};

/** 结论开头的内部码 → 中文说法（模型/编排器会把规则码写进结论首行） */
const DETAIL_CODE_ZH: Record<string, string> = {
  PATROL_EVIDENCE_GAP: '证据缺口',
};

/**
 * 把结论开头的内部码前缀换成中文（「PATROL_EVIDENCE_GAP: …」→「证据缺口：…」）；
 * 没有收录的码与普通文本原样返回。
 */
export const humanizePatrolDetail = (detail?: string | null): string => {
  if (!detail) return '';
  const m = /^([A-Z][A-Z0-9_]{3,})\s*[:：]\s*/.exec(detail);
  if (!m) return detail;
  const label = DETAIL_CODE_ZH[m[1]];
  return label ? `${label}：${detail.slice(m[0].length)}` : detail;
};

/**
 * 结论的一句话摘要：只取第一行，翻掉内部码前缀，去掉与类目重复的前缀码，超过限长加省略号。
 */
export const summarizePatrolDetail = (detail?: string | null, max = 80, category?: string | null): string => {
  if (!detail) return '';
  let text = humanizePatrolDetail(detail).split('\n', 1)[0].trim();
  if (category && text.startsWith(category)) {
    text = text.slice(category.length).trim();
  }
  return text.length > max ? `${text.slice(0, max)}…` : text;
};

/**
 * 风险构成里条数最多的一类（只算确认与需复核，控制完备不计入）；
 * 没有风险行返回 null。条数相同按类目码排序取在前者，保证结果稳定。
 */
export const topPatrolRiskCategory = (rows: PatrolResultRow[]): string | null => {
  const counts = new Map<string, number>();
  for (const r of rows) {
    if ((r.verdict === 'confirmed' || r.verdict === 'review') && r.category) {
      counts.set(r.category, (counts.get(r.category) ?? 0) + 1);
    }
  }
  let best: string | null = null;
  let bestCount = 0;
  for (const [category, count] of counts) {
    if (count > bestCount || (count === bestCount && best != null && category.localeCompare(best) < 0)) {
      best = category;
      bestCount = count;
    }
  }
  return best;
};

/**
 * 输入区的快捷问题（I1）：有巡检结果时，第二条按风险最高的一类生成；
 * 没有则用通用项。不再写死某个项目的接口名（原「分析 upload 接口的文件上传风险」）。
 */
export const buildAiAuditQuickPrompts = (topCategory?: string | null): string[] => {
  const label = topCategory ? (CATEGORY_ZH[topCategory] ?? topCategory) : null;
  return [
    '梳理认证与鉴权链路',
    label
      ? `排查${label}：逐入口检查并给出代码证据`
      : '巡检访问控制面：逐入口检查鉴权/属主绑定/客户端信任',
    '分析文件上传等高风险入口的校验是否完整',
    '总结核心模块的依赖关系',
  ];
};

/**
 * 快捷问题的数据来源批次（I1）：列表按新→旧给出，取最近一个进行中或已完成的巡检；
 * 取消 / 失败 / 暂停的批次结论不完整，不作为依据。没有则返回 null。
 */
export const pickPatrolPromptSourceJob = (jobs: PatrolJobBrief[]): PatrolJobBrief | null => {
  for (const job of jobs) {
    const status = (job.status ?? '').trim().toLowerCase();
    if (status === 'running' || status === 'pending' || status === 'success' || status === 'partial') return job;
  }
  return null;
};

/**
 * 发起弹窗里的成本提示（G1）：上一次巡检的入口数、用时与 token——
 * 「要不要同时发起入口巡检」不该是一个盲选。缺哪项就不写哪项；什么都没有返回 null。
 */
export const patrolCostHint = (job: PatrolJobBrief | null): string | null => {
  if (job == null) return null;
  const startMs = toMs(job.createdAt);
  const endMs = toMs(job.updatedAt);
  const duration = startMs != null && endMs != null && endMs > startMs ? formatBatchDuration(endMs - startMs) : null;
  const parts = [
    job.totalCount != null ? `${job.totalCount} 个入口` : null,
    duration ? `用时 ${duration}` : null,
    job.tokenUsed && job.tokenUsed > 0 ? `token ${job.tokenUsed.toLocaleString('en-US')}` : null,
  ].filter(Boolean);
  return parts.length > 0 ? `上次巡检：${parts.join(' · ')}` : null;
};
