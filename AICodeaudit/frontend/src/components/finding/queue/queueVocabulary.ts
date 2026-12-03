/**
 * 工作队列的词表与固定文案（非组件，单独成文件）。
 *
 * 术语约束：漏洞 / 漏洞审计 / AI 审计 / 漏洞运营 / 入口巡检 / 发起扫描；严重程度只用
 * 严重/高危/中危/低危；处理状态只用 待处理/已确认/疑似已修复/误报/已修复/已忽略/风险接受；
 * 「通报」代替「同步」；重开是徽标不是状态。这里不出现任何内部术语。
 */
import { ApiError } from '../../../utils/api';
import type { AiVerdict, EngineVerdict, NextStep } from '../../../utils/nextStep';
import type { QueueScopeKind, QueueSortKey } from './queueTypes';

export const NO_PERMISSION_TEXT = '没有处置权限';

export const REASON_MAX_LENGTH = 500;

/** 误报理由的预设下拉：常用理由一点即填，仍可改写成自己的话。 */
export const FALSE_POSITIVE_PRESET_REASONS = ['净化有效', '业务上不可达', '测试代码', '第三方库不修改', '其它'] as const;

/**
 * 误报弹窗的守门文案（固定显示）：静态分析未识别到输入源，不等于不可达。
 * 「未发现输入源」不能作为关闭依据——理由里出现这句话时阻止提交，改走「已忽略」。
 */
export const FALSE_POSITIVE_GATE_TEXT =
  '如理由是「未发现输入源」，请改用「已忽略」或补充依据——静态分析未识别到输入源，不等于不可达。';

const NO_INPUT_SOURCE_PATTERNS = ['未发现输入源', '未发现输入'];

export const isNoInputSourceReason = (text?: string | null): boolean => {
  const value = (text || '').replace(/\s/g, '');
  return NO_INPUT_SOURCE_PATTERNS.some((pattern) => value.includes(pattern));
};

export const NO_INPUT_SOURCE_BLOCK_TEXT =
  '「未发现输入源」不能作为判定误报的依据：未发现不等于不可达。请改用「已忽略」，或补充可达性方面的证据后再标误报。';

/** 单次批量上限。 */
export const MAX_BATCH = 200;

/** 批量抽检条数：批量误报前先逐条看前 5 条。 */
export const BATCH_SAMPLE_SIZE = 5;

export const RISK_ACCEPTANCE_DEFAULT_DAYS = 90;

export const RISK_ACCEPTANCE_TIP = '到期后自动重开为待处理';

/** 发起复测的固定说明：说清名单、闭环与边界（复测只回答「这次有没有再检出」，不等于已修复）。 */
export const RETEST_TIP =
  '发起复测会记入复测名单；上传修复后的代码包并发起扫描，扫描完成后在扫描概览看复测结论单。复测只回答这次有没有再检出，不等于已修复';

/** 服务端（分页）模式下「结论可能过期」筛选被禁用的原因：没有对应的服务端参数，如实禁用。 */
export const STALE_FILTER_SERVER_TIP =
  '范围较大时已切换为分页模式，服务端暂不支持按「结论可能过期」筛选；请缩小范围（换分组或范围）后再筛';

/** 通报弹窗的固定说明：通报是项目级的一次性动作，作用于该项目全部已确认漏洞，不只是所选条目。 */
export const NOTIFY_TIP =
  '通报会把该项目里全部已确认的漏洞推送到漏洞运营（不只是所选条目）；已通报过的条目会被跳过或更新，不会重复新建。';

export const MARK_FIXED_WARNING = '未经扫描验证，建议改为发起复测';

export const NEEDS_HUMAN_HINT = 'AI 未能给出终局结论';
export const DIVERGENT_HINT = 'AI 与引擎结论不一致，请核对证据';

export const NO_SNAPSHOT_TOOLTIP = '该漏洞在本次扫描中没有快照行（上次报出、本次未报出）';
export const NO_SNAPSHOT_AI_TOOLTIP = '该漏洞在本次扫描中没有快照行，无法发起 AI 审计';
export const NEEDS_REVIEW_ONE_BY_ONE = '需逐条判断';

export const UNDO_REMARK = '撤销误操作';
export const REVERT_DISPOSITION_REMARK = '撤销处置';

export const QUEUE_SCOPE_LABELS: Record<QueueScopeKind, string> = {
  task: '本次扫描检出 + 待复核修复',
  all: '全部台账',
};

export const QUEUE_SORT_LABELS: Record<QueueSortKey, string> = {
  suggested: '建议顺序',
  severity: '严重程度',
  firstSeen: '首次出现',
  lastSeen: '最近出现',
  dueDate: '截止日期',
};

/** 类型：台账 kind 的用户语言。 */
export const KIND_LABELS: Record<string, string> = {
  sast: '代码',
  sca: '组件',
  llm: '入口巡检',
  agent: '智能审计',
};

export const kindLabel = (kind?: string | null): string => KIND_LABELS[(kind || '').toLowerCase()] ?? '未知';

/**
 * 队列的八个待处理分组先后：与 `utils/nextStep.ts` 的 `ACTIVE_STEPS` 同序（两份顺序表必须一致）。
 * 「通报后待跟进」与「已结案」不进队列分组，只在全部台账（与跨项目台账）范围折叠在展开入口后面。
 */
export const QUEUE_GROUP_ORDER: NextStep[] = [
  'priority_confirm',
  'divergent',
  'needs_human',
  'pending_notify',
  'pending_retest',
  'pending_ai',
  'pending_reverify',
  'suspected_fp',
];

/** 折叠在展开入口后面的两组：已确认但不在「待你处理」里的（通报后待跟进）与已有终局结论的（已结案）。 */
export const FOLDED_GROUP_STEPS: NextStep[] = ['follow_up', 'disposed'];

/** 折叠展开入口的文案：诚实说明后面是哪两组。 */
export const FOLDED_GROUPS_LABEL = '显示已跟进 / 已结案';

/** 判定矩阵的行：AI 结论（「还不确定」并入「需人工复核」）。 */
export const MATRIX_AI_ROWS: AiVerdict[] = ['vulnerable', 'not_vulnerable', 'uncertain', 'pending', 'unaudited', 'failed', 'exempt'];

/** 判定矩阵的列：引擎判定。 */
export const MATRIX_ENGINE_COLS: EngineVerdict[] = ['PROVEN', 'CANDIDATE', 'SANITIZED', 'NOT_REACHABLE', 'INCONCLUSIVE', 'NONE'];

export const MATRIX_FOOTNOTE = '下一步由「AI 结论 × 引擎判定 × 处理状态」派生，只建议先做什么，不改处理状态。';

export const MATRIX_SERVER_UNAVAILABLE = '范围较大，矩阵统计暂不可用';

export const ACTIVITY_ACTION_LABELS: Record<string, string> = {
  status_change: '处理状态变更',
  assign: '指派',
  comment: '评论',
  ai_suggest: 'AI 给出建议',
  ai_suggest_accepted: '采纳 AI 建议',
  ai_auto_apply: 'AI 建议自动生效',
  auto_close_confirm: '确认已修复',
  auto_close_reject: '仍在',
  candidate_withdrawn: '撤回疑似已修复',
  engine_switch: '引擎切换',
  scan_merge: '扫描合并',
  severity_change: '调整严重程度',
  retest_request: '发起复测',
  ai_dissent: '不认同 AI',
};

export const activityActionLabel = (action?: string | null): string => ACTIVITY_ACTION_LABELS[action ?? ''] ?? action ?? '记录';

/**
 * 缺席证据等级（后端 FindingAbsenceEvidenceService.Evidence）与一句解释。
 * 关键在弱证据与未知：不能把「文件没变」读成「检测丢失」，也不能把「没报出」读成「已修复」。
 */
export type EvidenceLevel = 'strong' | 'medium' | 'weak' | 'unknown';

const EVIDENCE_BY_CODE: Record<string, { level: EvidenceLevel; text: string }> = {
  FILE_DELETED: { level: 'strong', text: '上次报出的文件在本次制品中已不存在，修复可能性高' },
  PACKAGE_REMOVED: { level: 'strong', text: '依赖包在本次制品中已移除，修复可能性高' },
  FILE_MODIFIED: { level: 'medium', text: '落点文件在两次扫描之间有改动，可能是修复，也可能只是挪动了位置，请核对' },
  PACKAGE_CHANGED: { level: 'medium', text: '组件版本在两次扫描之间有变化，请核对升级后的版本是否已覆盖该漏洞' },
  FILE_UNCHANGED: { level: 'weak', text: '污点型漏洞常在上游修复，未变不能判定为检测丢失，请人工确认' },
  PACKAGE_UNCHANGED: { level: 'weak', text: '组件版本未变，无法确认漏洞已修复，请人工确认' },
};

/** 没有证据码、只有中文标签时的兜底匹配。 */
const EVIDENCE_TEXT_BY_LABEL: Array<[string, EvidenceLevel, string]> = [
  ['已删除', 'strong', '上次报出的文件在本次制品中已不存在，修复可能性高'],
  ['已移除', 'strong', '依赖包在本次制品中已移除，修复可能性高'],
  ['已修改', 'medium', '落点文件在两次扫描之间有改动，可能是修复，也可能只是挪动了位置，请核对'],
  ['已变', 'medium', '组件版本在两次扫描之间有变化，请核对升级后的版本是否已覆盖该漏洞'],
  ['未变', 'weak', '污点型漏洞常在上游修复，未变不能判定为检测丢失，请人工确认'],
];

export const EVIDENCE_LEVEL_LABELS: Record<EvidenceLevel, string> = {
  strong: '证据强',
  medium: '证据中',
  weak: '证据弱',
  unknown: '无法判断',
};

/** 证据等级为「无法判断」时的解释：没有可比对的依据，不能替人下结论。 */
export const EVIDENCE_UNKNOWN_TEXT = '无法判断是否修复，请人工确认（没有可比对的制品信息，无法区分真修复与检测丢失）';

/** 证据弱时确认前必须说清的一句话：落点未变区分不了「真修复」与「检测丢失」。 */
export const EVIDENCE_WEAK_CONFIRM_TEXT =
  '落点文件未变，无法区分真修复与检测丢失，请人工确认（污点型漏洞常在上游修复，未变既不代表漏洞仍在，也不代表已修复）';

export type AbsenceEvidence = { level: EvidenceLevel; label: string; text: string };

export const explainAbsenceEvidence = (row: { absenceEvidenceCode?: string | null; absenceEvidenceLabel?: string | null }): AbsenceEvidence => {
  const code = (row.absenceEvidenceCode || '').trim().toUpperCase();
  const byCode = code ? EVIDENCE_BY_CODE[code] : undefined;
  if (byCode) {
    return { level: byCode.level, label: row.absenceEvidenceLabel || '无法判断', text: byCode.text };
  }
  const label = (row.absenceEvidenceLabel || '').trim();
  if (label) {
    const matched = EVIDENCE_TEXT_BY_LABEL.find(([fragment]) => label.includes(fragment));
    if (matched) {
      return { level: matched[1], label, text: matched[2] };
    }
    return { level: 'unknown', label, text: EVIDENCE_UNKNOWN_TEXT };
  }
  return { level: 'unknown', label: '无法判断', text: EVIDENCE_UNKNOWN_TEXT };
};

/** 确认「疑似已修复」前的提示：证据弱或未知时明确说清无法区分真修复与检测丢失。 */
export const confirmAutoCloseHint = (evidence: AbsenceEvidence): string => {
  switch (evidence.level) {
    case 'strong':
      return `证据等级：${evidence.label}。${evidence.text}。确认后处理状态变为「已修复」。`;
    case 'medium':
      return `证据等级：${evidence.label}。${evidence.text}。`;
    case 'weak':
      return `证据等级：${evidence.label}。${EVIDENCE_WEAK_CONFIRM_TEXT}。`;
    default:
      return `证据等级：${evidence.label}。${EVIDENCE_UNKNOWN_TEXT}。`;
  }
};

/**
 * 失败原因的可读文案：403 说清是权限而不是会话失效；404 说明接口尚未就绪；其余给原因。
 * 「没有处置权限」是用户能采取行动的一句话，不能只剩一个状态码。
 */
export const describeActionError = (err: unknown, fallback = '操作失败，请稍后重试'): string => {
  if (err instanceof ApiError) {
    if (err.status === 403) {
      if (err.errorCode === 'LICENSE_REQUIRED') return err.message;
      return `${NO_PERMISSION_TEXT}：服务器拒绝了这次操作`;
    }
    if (err.status === 404) return '服务端尚未提供该能力（接口不存在），请稍后重试或联系管理员';
    if (err.status === 401) return err.message || '登录已过期，请重新登录';
    return err.message || fallback;
  }
  if (err instanceof Error && err.message) return err.message;
  return fallback;
};

export const describeLoadError = (err: unknown): string => {
  if (err instanceof ApiError) {
    if (err.status === 404) return '台账接口暂不可用（服务端尚未部署该接口）';
    if (err.status === 403) return '没有权限查看该项目的漏洞台账';
  }
  return err instanceof Error && err.message ? err.message : '加载漏洞台账失败';
};
