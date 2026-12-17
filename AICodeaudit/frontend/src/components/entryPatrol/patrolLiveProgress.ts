/**
 * 入口巡检「进行中」的实时进度纯函数（2026-12-17 工作台整改 A1–A3）。
 *
 * 批次未结束前，作业摘要里的 confirmedCount / failedCount 等字段恒为 0（终态才汇总），
 * 但逐入口结果行是随批次落库的——运行中的计数、估时、结论摘要全部从结果行派生，
 * 与终态摘要分开呈现（界面标注「目前」），避免「跑了三分之一屏幕还全是 0」。
 */
import { formatBatchDuration } from '../batchAudit/batchSummary';
import { CATEGORY_ZH, type PatrolJobBrief, type PatrolResultRow } from './types';

export type PatrolLiveTally = {
  /** 已落库的结果行数（= 已审入口数） */
  total: number;
  confirmed: number;
  review: number;
  rejected: number;
  skipped: number;
  failed: number;
};

/** 按结论分桶统计结果行；未知结论只计入 total，不进任何桶。 */
export const tallyPatrolRows = (rows: PatrolResultRow[]): PatrolLiveTally => {
  const tally: PatrolLiveTally = { total: rows.length, confirmed: 0, review: 0, rejected: 0, skipped: 0, failed: 0 };
  for (const r of rows) {
    if (r.verdict === 'confirmed') tally.confirmed += 1;
    else if (r.verdict === 'review') tally.review += 1;
    else if (r.verdict === 'rejected') tally.rejected += 1;
    else if (r.verdict === 'skipped') tally.skipped += 1;
    else if (r.verdict === 'failed') tally.failed += 1;
  }
  return tally;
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
