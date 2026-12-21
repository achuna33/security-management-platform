import type { DefectAuditRecord } from '../../../types/defectAudit';
import type { ChainEvidenceRefView } from '../../../utils/chainDispositions';
import { parseAiAuditResult } from '../../../utils/aiAuditContent';
import { formatReviewReason, type ReviewBucket } from '../../../utils/reviewReason';
import type { AiVerdict, EngineVerdict, NextStepResult } from '../../../utils/nextStep';
import type { AiCalibration, AiCalibrationBucket } from '../../../types/finding';
import { getVulnerabilityTypeLabel } from '../../../utils/vulnerabilityTypeDisplay';
import { isConclusionStale, maxAuditedTaskId } from './dispositionModel';

/**
 * AI 结论卡的派生模型（纯函数，无 React）：把 aiAuditResult（单路径 JSON 或带 pathResults 的
 * 聚合 JSON）、下一步结果与台账轻字段，整理成界面直接渲染的 9 种状态。
 *
 * 诚实原则：拿不到的数据就是 null，由界面写「未报告 / 未记录」，不补默认值。
 */

/** 固定文案，不折叠。 */
export const AI_DISCLAIMER = 'AI 结论辅助判断，高危需人工终审。';

/* ───────────────────────── 一致率（AI 是证词，且要带战绩） ───────────────────────── */

/** 一致率的统计窗口：固定近 30 天。放开让用户选窗口只会让样本更少、更不可比。 */
export const CALIBRATION_WINDOW_DAYS = 30;

/** 有终局结论的两个方向才谈一致率；未审计 / 需人工复核 / 审计失败 / 豁免没有可比的样本。 */
const DIRECTION_TEXT: Partial<Record<AiVerdict, string>> = {
  vulnerable: 'AI 判「存在漏洞」后人工确认',
  not_vulnerable: 'AI 判「不是漏洞」后人工判误报',
};

export type CalibrationLine =
  /** 有比例：范围、方向、比例与样本量都给。 */
  | { kind: 'rate'; text: string }
  /** 样本不足：如实给样本量，不给比例。 */
  | { kind: 'insufficient'; text: string };

export type CalibrationScope = 'verdict' | 'type' | 'overall';

const percentOf = (bucket: AiCalibrationBucket): number | null => {
  if (bucket.samples <= 0) return null;
  if (typeof bucket.rate === 'number' && Number.isFinite(bucket.rate)) return Math.round(bucket.rate * 100);
  return Math.round((bucket.agree / bucket.samples) * 100);
};

/**
 * 一致率取数顺序：同方向（全部类型）→ 同类型（不分方向）→ 总体（不分方向）。
 * 后端按类型聚合的桶不区分结论方向，所以"同类型又同方向"取不到；方向是这句话的主语，
 * 因此同方向在前。每一层都要样本足够才用，不够就退到下一层。
 */
export const pickCalibrationBucket = (
  calibration: AiCalibration | null | undefined,
  vulnType: string | null | undefined,
  verdict: AiVerdict
): { scope: CalibrationScope; bucket: AiCalibrationBucket } | null => {
  if (!calibration) return null;
  const minSamples = calibration.minSamples > 0 ? calibration.minSamples : 30;
  const type = (vulnType ?? '').trim();
  const candidates: Array<{ scope: CalibrationScope; bucket: AiCalibrationBucket | undefined }> = [
    { scope: 'verdict', bucket: calibration.byVerdict?.[verdict as 'vulnerable' | 'not_vulnerable'] },
    { scope: 'type', bucket: type ? calibration.byType?.find((item) => item.type === type) : undefined },
    { scope: 'overall', bucket: calibration.overall },
  ];
  const hit = candidates.find((item) => item.bucket && item.bucket.samples >= minSamples && percentOf(item.bucket) != null);
  return hit && hit.bucket ? { scope: hit.scope, bucket: hit.bucket } : null;
};

const calibrationTypeLabel = (calibration: AiCalibration, type: string): string => {
  // 后端没有规则名映射时 label 就是类型码本身，不算中文名
  const fromServer = calibration.byType?.find((item) => item.type === type)?.label?.trim();
  if (fromServer && fromServer !== type) return fromServer;
  const label = getVulnerabilityTypeLabel(type);
  return label && label !== type ? label : '本类型';
};

/**
 * AI 结论卡底部的一致率一行。
 * 文案固定为"与人工一致的比例"，不写"准确率"：人工结论本身可能有误。
 * 有比例 → 一致率 · 近 30 天 · 范围：方向 62%（n=58）
 * 样本不足 → 一致率 · 近 30 天 · 样本不足（n=12），暂无一致率
 * 没有任何样本、或本条没有终局结论 → 不显示（null）。
 */
export const calibrationLine = (
  calibration: AiCalibration | null | undefined,
  input: { vulnType?: string | null; ai: AiVerdict }
): CalibrationLine | null => {
  if (!calibration) return null;
  const direction = DIRECTION_TEXT[input.ai];
  if (!direction) return null;
  const days = calibration.windowDays > 0 ? calibration.windowDays : CALIBRATION_WINDOW_DAYS;
  const head = `一致率 · 近 ${days} 天`;
  const type = (input.vulnType ?? '').trim();
  const picked = pickCalibrationBucket(calibration, type, input.ai);
  if (picked) {
    const bucket = picked.bucket;
    const n = `${percentOf(bucket)}%（n=${bucket.samples}）`;
    if (picked.scope === 'verdict') {
      return { kind: 'rate', text: `${head} · 全部类型：${direction} ${n}` };
    }
    if (picked.scope === 'type') {
      return { kind: 'rate', text: `${head} · ${calibrationTypeLabel(calibration, type)}（不分结论方向）：AI 与人工一致 ${n}` };
    }
    return { kind: 'rate', text: `${head} · 全部类型（不分结论方向）：AI 与人工一致 ${n}` };
  }
  const nearest = Math.max(0, calibration.overall?.samples ?? 0);
  if (nearest <= 0) return null;
  return { kind: 'insufficient', text: `${head} · 样本不足（n=${nearest}），暂无一致率` };
};

export type AiCardPhase = 'unaudited' | 'in_progress' | 'concluded';

/** AI 对单条路径的处置：与引擎的走通 / 断链 / 被净化切断是两个独立通道。 */
export type AiPathDisposition =
  | 'confirmed'
  | 'refuted'
  | 'uncertain'
  | 'exempt'
  | 'failed'
  | 'skipped'
  | 'unknown';

export const AI_PATH_DISPOSITION_LABELS: Record<AiPathDisposition, string> = {
  confirmed: '确认',
  refuted: '已否决',
  uncertain: '存疑',
  exempt: '第三方豁免',
  failed: '审计失败',
  skipped: '已跳过',
  unknown: '待处理',
};

export type AiPathRow = {
  key: string;
  /** 展示序号（从 1 起） */
  index: number;
  pathId: number | null;
  status: string | null;
  disposition: AiPathDisposition;
  conclusionText: string | null;
  reasonText: string | null;
  auditTaskId: number | null;
  auditedAt: string | null;
  errorCode: string | null;
  errorMessage: string | null;
  /** 结论由等价类组会话派生回填（非模型直接判定）：依据与证据在代表路径上，本行未复制。 */
  derived: boolean;
  derivedFromPathId: number | null;
};

/** 聚合层面的派生说明：全部段落为空且路径行为派生回填时给出，替代「AI 未给出判断依据」的误导口径。 */
export type AiDerivedMeta = {
  fromPathId: number | null;
  /** 代表路径所在的漏洞行 id（同 finding 的兄弟行）：按需拉取 /audit-detail 可得全文。 */
  fromDefectId: number | null;
  groupSize: number | null;
  note: string | null;
};

/** 可定位的证据：文件 + 函数名 + 源码片段（call_stack_details 没有行号，靠文本匹配定位）。 */
export type AiEvidenceRef = {
  key: string;
  file: string;
  functionName: string | null;
  snippet: string | null;
  description: string | null;
  /** 引用自带行号时直接定位（链级处置的 evidenceRefs）。 */
  line: number | null;
  lineEnd: number | null;
  /** 链级证据所属的调用链：定位时据此找到落在证据所在类的链节点方法。 */
  chainId?: string | null;
};

/**
 * 证据里的 Java 源码路径（`org/jeecg/…/util/i.java`，可带 `模块/src/main/java/` 源码根）→ 类全名。
 * 取源码按类名走（class 制品项目取的是反编译文本）；不是 Java 源码路径时返回 null，调用方按原样使用。
 */
export const evidenceFileToClassName = (file: string | null | undefined): string | null => {
  const trimmed = (file ?? '').trim().replace(/^\/+/, '');
  if (!/\.java$/i.test(trimmed)) return null;
  const withoutRoot = trimmed.replace(/^(?:[\w.-]+\/)*src\/(?:main|test)\/java\//, '');
  const dotted = withoutRoot
    .replace(/\.java$/i, '')
    .split('/')
    .filter(Boolean)
    .join('.');
  return dotted || null;
};

/**
 * 链级证据引用的行号口径说明：链级证据只有文件和行号，行号是 AI 读到的片段里的行号，
 * 与代码面板显示的源码不逐行对应（反编译制品上实测落在 CFR 文件头注释里），所以不按它高亮，
 * 而是打开所在类、定位到该链落在该类的节点方法。
 */
export const describeEvidenceLocate = (
  ref: Pick<AiEvidenceRef, 'line' | 'lineEnd'>,
  methodName: string | null
): string => {
  const range = ref.line
    ? `L${ref.line}${ref.lineEnd && ref.lineEnd !== ref.line ? `-${ref.lineEnd}` : ''}`
    : '';
  const cited = range ? `AI 引用 ${range} 是它读到的片段内的行号，与这里显示的源码不逐行对应，未按行号高亮` : '证据不带可用的行号';
  return methodName
    ? `${cited}；已打开所在类并定位到链节点方法 ${methodName} 的声明行`
    : `${cited}；已打开所在类（本链没有落在该类的节点，未定位到方法）`;
};

/** 「需人工判断」时卡上给的可执行动作。 */
export type AiReviewAction =
  | { key: 'reaudit'; label: '补码重审' }
  | { key: 'reaudit'; label: '重审' }
  | { key: 'human'; label: '人工判断' };

export type AiCardModel = {
  phase: AiCardPhase;
  ai: AiVerdict;
  engine: EngineVerdict;
  /** AI 结论与引擎判定相反（存在漏洞 × 已净化/不可达；不是漏洞 × 已证明/候选）。 */
  engineOpposite: boolean;
  /** 人工已处置而 AI 结论相反。 */
  humanOpposite: boolean;
  exempt: boolean;
  stale: { auditedTaskId: number | null; currentTaskId: number } | null;
  progress: { done: number; total: number } | null;
  auditedAt: string | null;
  auditedTaskId: number | null;
  /** 「置信 82%」「置信高」；模型没有报告置信度时为 null。 */
  confidenceText: string | null;
  reason: string | null;
  /** 模型给出的传播路径（从源到汇的走向）；回答里没有单独的「判断」段时由它顶上。 */
  propagationPath: string | null;
  evidence: Array<{ label: string | null; text: string }>;
  uncertainties: string[];
  fixSuggestions: string | null;
  exploitationSteps: string | null;
  evidenceRefs: AiEvidenceRef[];
  decisionText: string | null;
  reviewBucket: ReviewBucket | null;
  reviewCode: string | null;
  /** 复核原因的中文明细（码表 + 归因）。 */
  reviewDetail: string | null;
  reviewReasonText: string | null;
  reviewAction: AiReviewAction | null;
  needMoreInfoReason: string | null;
  paths: AiPathRow[];
  /** 结论继承自等价类代表路径（组会话派生回填）；判断依据/证据在代表路径上，本行未复制。 */
  derived: AiDerivedMeta | null;
  /** 「3 条路径中 2 条确认、1 条已否决」；路径间没有分歧时为 null。 */
  pathNote: string | null;
  /** 聚合结果的「各路径结论来自不同模型/轮次」提示。 */
  mixedModel: boolean;
  rawText: string | null;
  parsedJson: Record<string, unknown> | null;
  /** 行上只有结论短字段、没有审计全文。 */
  fullTextMissing: boolean;
};

const asRecord = (value: unknown): Record<string, unknown> | null =>
  value != null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;

const asString = (value: unknown): string | null => {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed || null;
};

const asStringList = (value: unknown): string[] => {
  if (Array.isArray(value)) {
    return value
      .map((item) => {
        if (typeof item === 'string') return item.trim();
        const record = asRecord(item);
        if (!record) return '';
        for (const key of ['text', 'description', 'detail', 'point', '说明', '描述']) {
          const text = asString(record[key]);
          if (text) return text;
        }
        return '';
      })
      .filter(Boolean);
  }
  const text = asString(value);
  return text ? [text] : [];
};

const firstField = (json: Record<string, unknown> | null, keys: readonly string[]): unknown => {
  if (!json) return undefined;
  for (const key of keys) {
    if (json[key] != null && json[key] !== '') return json[key];
  }
  return undefined;
};

const REASON_KEYS = ['reason', '原因', '分析原因', '判断原因'] as const;
const PROPAGATION_KEYS = ['propagation_path', 'propagationPath', '传播路径', '调用路径'] as const;
const EVIDENCE_KEYS = ['evidence', '证据', '依据', '分析依据', '调用栈', '调用链详情'] as const;
const UNCERTAINTY_KEYS = [
  'uncertainties', 'uncertainty', 'uncertain_points', 'unknowns', 'limitations', 'open_questions',
  'remaining_risks', '不确定', '不确定项', '存疑点', '局限性',
] as const;
const CONFIDENCE_KEYS = ['confidence', 'confidence_score', '置信度', '可信度'] as const;
const FIX_KEYS = ['fix_suggestions', '修复建议', '修复方案'] as const;
const STEP_KEYS = ['exploitation_steps', 'exploitationSteps', '利用方式', '利用步骤', '复现步骤'] as const;
const AUDITED_AT_KEYS = ['audit_time', 'audited_at', 'auditTime', 'auditedAt', '审计时间'] as const;

const DECISION_LABELS: Record<string, string> = {
  ANY_PATH_VULNERABLE: '任一路径存在漏洞，即判定为漏洞',
  ALL_PATHS_NOT_VULNERABLE: '全部路径均不构成漏洞',
  PATH_REVIEW_REQUIRED: '存在失败/跳过/截断或模型未决的路径，保守归为需人工复核',
  ALL_PATHS_EXEMPT: '全部路径为第三方资产豁免，不在审计范围',
  WAITING_FOR_PATHS: '部分路径尚未完成，聚合结论未定',
};

/** 置信度：0..1 的数字或「高/中/低」文字；阈值与 verdictDisplay.confidenceGrade 一致。 */
const confidenceTextOf = (value: unknown): string | null => {
  if (typeof value === 'number' && Number.isFinite(value)) {
    if (value < 0) return null;
    const pct = Math.round(value <= 1 ? value * 100 : value);
    return `置信 ${pct}%`;
  }
  const text = asString(value);
  if (!text) return null;
  if (/^[0-9.]+%$/.test(text)) return `置信 ${text}`;
  if (/^(高|中|低|极高|较低)$/i.test(text)) return `置信${text}`;
  const numeric = Number(text);
  if (Number.isFinite(numeric) && numeric >= 0) {
    return `置信 ${Math.round(numeric <= 1 ? numeric * 100 : numeric)}%`;
  }
  return null;
};

const isExemptConclusion = (conclusion: string | null, errorCode: string | null): boolean =>
  (errorCode ?? '').toUpperCase() === 'EXEMPT'
  || (conclusion?.includes('不适用') ?? false)
  || (conclusion?.includes('豁免') ?? false);

/** 单条路径的 AI 处置。「已否决」是 AI 的结论，与引擎的「被净化切断」是两个通道，不混用。 */
export const aiPathDispositionOf = (
  conclusion: string | null,
  rowStatus?: string | null,
  errorCode?: string | null
): AiPathDisposition => {
  if (isExemptConclusion(conclusion, errorCode ?? null)) return 'exempt';
  if (conclusion?.includes('存在漏洞')) return 'confirmed';
  if (conclusion?.includes('不是漏洞')) return 'refuted';
  const status = (rowStatus ?? '').toLowerCase();
  if (status === 'failed') return 'failed';
  if (status === 'skipped') return 'skipped';
  if (conclusion) return 'uncertain';
  return 'unknown';
};

const IN_PROGRESS_STATUSES = new Set(['running', 'pending', 'queued', 'in_progress', 'started']);

const evidenceRefsOf = (json: Record<string, unknown> | null): AiEvidenceRef[] => {
  if (!json) return [];
  const refs: AiEvidenceRef[] = [];
  const details = Array.isArray(json.call_stack_details) ? json.call_stack_details : [];
  details.forEach((item, idx) => {
    const record = asRecord(item);
    if (!record) return;
    const file = asString(record.file_path) ?? asString(record.file) ?? asString(record.path);
    if (!file) return;
    refs.push({
      key: `frame-${idx}`,
      file,
      functionName: asString(record.function_name) ?? asString(record.method),
      snippet: asString(record.code_snippet) ?? asString(record.snippet),
      description: asString(record.issue_description) ?? asString(record.description),
      line: null,
      lineEnd: null,
    });
  });
  const coreRiskFile = asString(json.core_risk_file);
  if (coreRiskFile && !refs.some((ref) => ref.file === coreRiskFile)) {
    refs.push({
      key: 'core-risk',
      file: coreRiskFile,
      functionName: asString(firstField(json, ['method', '方法', '风险方法'])),
      snippet: null,
      description: null,
      line: null,
      lineEnd: null,
    });
  }
  return refs;
};

/** 链级处置的证据引用（自带行号）。 */
export const chainEvidenceRefs = (chains: Array<{ chainId?: string; evidenceRefs?: ChainEvidenceRefView[] | null }> | null | undefined): AiEvidenceRef[] => {
  const refs: AiEvidenceRef[] = [];
  (chains ?? []).forEach((chain, chainIdx) => {
    (chain.evidenceRefs ?? []).forEach((ref, refIdx) => {
      if (!ref?.file) return;
      refs.push({
        key: `chain-${chain.chainId ?? chainIdx}-${refIdx}`,
        file: ref.file,
        functionName: null,
        snippet: null,
        description: null,
        line: typeof ref.lineStart === 'number' ? ref.lineStart : null,
        lineEnd: typeof ref.lineEnd === 'number' ? ref.lineEnd : null,
        chainId: chain.chainId ?? null,
      });
    });
  });
  return refs;
};

const representativePathJson = (json: Record<string, unknown>): Record<string, unknown> | null => {
  const rows = Array.isArray(json.pathResults) ? json.pathResults : [];
  const recordRows = rows.map(asRecord).filter((row): row is Record<string, unknown> => row != null);
  const pick = (row: Record<string, unknown>): Record<string, unknown> | null =>
    parseAiAuditResult(asString(row.aiAuditResult))?.parsedJson ?? null;
  const representativeId = json.representativePathId ?? json.representativePathIndex;
  const matched = recordRows.find(
    (row) => row.pathId === representativeId || row.id === representativeId || row.pathIndex === representativeId
  );
  if (matched) {
    return pick(matched);
  }
  for (const row of recordRows) {
    const nested = pick(row);
    if (nested && (asString(nested.is_vulnerable) ?? '').includes('存在漏洞')) {
      return nested;
    }
  }
  return null;
};

const hasSections = (json: Record<string, unknown>): boolean =>
  [REASON_KEYS, EVIDENCE_KEYS, UNCERTAINTY_KEYS].some((keys) => firstField(json, keys) != null);

/** 「N 条路径中 a 条确认、b 条已否决、c 条存疑」：至少两类非零才算路径间不一致。 */
export const describePathSplit = (paths: AiPathRow[]): string | null => {
  if (paths.length < 2) return null;
  const count = (kind: AiPathDisposition) => paths.filter((path) => path.disposition === kind).length;
  const confirmed = count('confirmed');
  const refuted = count('refuted');
  const uncertain = count('uncertain');
  const kinds = [confirmed, refuted, uncertain].filter((value) => value > 0).length;
  if (kinds < 2) return null;
  const parts: string[] = [];
  if (confirmed > 0) parts.push(`${confirmed} 条确认`);
  if (refuted > 0) parts.push(`${refuted} 条已否决`);
  if (uncertain > 0) parts.push(`${uncertain} 条存疑`);
  return `${paths.length} 条路径中 ${parts.join('、')}`;
};

/** 需人工判断时的可执行动作：送码缺口 / 证据缺失 / 无法解析 / 审计失败 → 重审；模型未决 → 人工判断。 */
export const reviewActionOf = (bucket: ReviewBucket | null): AiReviewAction | null => {
  if (bucket === 'supply' || bucket === 'evidence') return { key: 'reaudit', label: '补码重审' };
  if (bucket === 'infra' || bucket === 'parse') return { key: 'reaudit', label: '重审' };
  if (bucket === 'uncertain') return { key: 'human', label: '人工判断' };
  return null;
};

export type AiCardInput = {
  record: DefectAuditRecord;
  step: NextStepResult;
  /** 当前扫描任务；结论所基于的任务早于它即为「可能过期」。 */
  currentTaskId?: number | null;
  /** 台账轻字段 pathResults 缺失时的兜底（aiAuditedTaskId）。 */
  ledgerAuditedTaskId?: number | null;
  /**
   * 台账轻字段：后端算好的「结论是否可能过期」（同一个代码包不算过期）。是布尔值时以后端为准；
   * 旧后端不下发（null / undefined）时才按任务号比较。
   */
  ledgerConclusionStale?: boolean | null;
};

export const buildAiCardModel = ({
  record,
  step,
  currentTaskId,
  ledgerAuditedTaskId,
  ledgerConclusionStale,
}: AiCardInput): AiCardModel => {
  const parsed = parseAiAuditResult(record.aiAuditResult);
  const json = parsed?.parsedJson ?? null;
  const rawText = parsed?.displayText || null;

  // 逐路径
  const pathRowsRaw = Array.isArray(json?.pathResults) ? (json.pathResults as unknown[]) : [];
  const paths: AiPathRow[] = pathRowsRaw
    .map(asRecord)
    .filter((row): row is Record<string, unknown> => row != null)
    .map((row, idx) => {
      const nested = parseAiAuditResult(asString(row.aiAuditResult))?.parsedJson ?? null;
      const conclusion = asString(row.aiAuditConclusion) ?? asString(firstField(nested, ['is_vulnerable'])) ?? null;
      const status = (asString(row.status) ?? '').toLowerCase() || null;
      const disposition = aiPathDispositionOf(conclusion, status, asString(row.lastErrorCode));
      const derivedFrom = asRecord(nested?.derivedFrom);
      return {
        key: `path-${asString(row.pathId) ?? idx}`,
        index: idx + 1,
        pathId: typeof row.pathId === 'number' ? row.pathId : typeof row.id === 'number' ? row.id : null,
        status,
        disposition,
        conclusionText: conclusion,
        reasonText: asString(firstField(nested, REASON_KEYS)) ?? asString(firstField(nested, ['review_reason'])),
        auditTaskId: typeof row.auditTaskId === 'number' ? row.auditTaskId : null,
        auditedAt: asString(firstField(row, AUDITED_AT_KEYS)) ?? asString(row.updatedAt),
        errorCode: asString(row.lastErrorCode),
        errorMessage: asString(row.lastErrorMessage),
        derived: nested?.derived === true,
        derivedFromPathId: typeof derivedFrom?.pathId === 'number' ? derivedFrom.pathId : null,
      };
    });

  // 是否审计中：有路径仍在跑，或聚合结论在等路径
  const running = paths.filter((path) => path.status != null && IN_PROGRESS_STATUSES.has(path.status)).length;
  const decision = asString(json?.decision);
  const inProgress =
    running > 0 || (decision === 'WAITING_FOR_PATHS' && paths.length > 0);
  const progress = inProgress && paths.length > 0
    ? { done: paths.length - running, total: paths.length }
    : null;

  // 判断 / 证据 / 不确定 三段：聚合结果没有顶层段落时取代表路径的
  const sectionSource = json
    ? hasSections(json) ? json : (representativePathJson(json) ?? json)
    : null;

  // 派生回填（等价类组会话）：三段全空且路径行为 derived 时写明继承来源，
  // 不落「AI 未给出判断依据」——依据在代表路径上，是没随行复制，不是模型没给。
  const derivedMeta: AiDerivedMeta | null = (() => {
    if (!json || !sectionSource || hasSections(sectionSource)) return null;
    for (const row of pathRowsRaw) {
      const record = asRecord(row);
      if (!record) continue;
      const nested = parseAiAuditResult(asString(record.aiAuditResult))?.parsedJson ?? null;
      if (nested?.derived !== true) continue;
      const from = asRecord(nested.derivedFrom);
      return {
        fromPathId: typeof from?.pathId === 'number' ? from.pathId : null,
        fromDefectId: typeof from?.defectId === 'number' ? from.defectId : null,
        groupSize: typeof from?.groupSize === 'number' ? from.groupSize : null,
        note: asString(nested.note),
      };
    }
    return null;
  })();

  const evidence: Array<{ label: string | null; text: string }> = [];
  asStringList(firstField(sectionSource, EVIDENCE_KEYS)).forEach((text) => evidence.push({ label: null, text }));
  ([
    ['taint_source_evidence', '污点源证据'],
    ['reaches_sink_evidence', 'Sink 可达证据'],
    ['sanitizer_evidence', '净化分析'],
  ] as const).forEach(([key, label]) => {
    asStringList(sectionSource?.[key]).forEach((text) => evidence.push({ label, text }));
  });

  const uncertainties = asStringList(firstField(sectionSource, UNCERTAINTY_KEYS));
  const needMoreInfo = sectionSource?.need_more_information === true;
  const needMoreInfoReason = asString(sectionSource?.information_request_reason);
  if (needMoreInfo) {
    uncertainties.push(`AI 需要补充代码${needMoreInfoReason ? `：${needMoreInfoReason}` : ''}`);
  }

  const auditedAt = paths
    .map((path) => path.auditedAt)
    .filter((value): value is string => !!value)
    .sort()
    .pop() ?? asString(firstField(json, AUDITED_AT_KEYS)) ?? asString(json?.aggregatedAt) ?? null;

  const auditedTaskId = maxAuditedTaskId(json?.pathResults) ?? ledgerAuditedTaskId ?? null;
  // 后端算好的以后端为准（同一个代码包不算过期）；旧后端没下发这个字段时才按任务号比较。没有可比的当前任务就不标。
  const serverStale = typeof ledgerConclusionStale === 'boolean' ? ledgerConclusionStale : null;
  const stale =
    currentTaskId != null && (serverStale ?? isConclusionStale(auditedTaskId, currentTaskId))
      ? { auditedTaskId, currentTaskId }
      : null;

  const reviewBucket: ReviewBucket | null = step.reasonBucket !== 'none' ? step.reasonBucket : null;
  const reviewCode = record.reviewReasonCode ?? asString(json?.review_reason_code) ?? null;

  return {
    phase: step.ai === 'unaudited' ? 'unaudited' : inProgress ? 'in_progress' : 'concluded',
    ai: step.ai,
    engine: step.engine,
    engineOpposite:
      (step.ai === 'vulnerable' && (step.engine === 'SANITIZED' || step.engine === 'NOT_REACHABLE'))
      || (step.ai === 'not_vulnerable' && (step.engine === 'PROVEN' || step.engine === 'CANDIDATE')),
    humanOpposite: step.divergent,
    exempt: step.ai === 'exempt',
    stale,
    progress,
    auditedAt,
    auditedTaskId,
    confidenceText: confidenceTextOf(firstField(sectionSource, CONFIDENCE_KEYS)),
    reason: asString(firstField(sectionSource, REASON_KEYS)),
    propagationPath: asString(firstField(sectionSource, PROPAGATION_KEYS)),
    evidence,
    uncertainties,
    fixSuggestions: asStringList(firstField(sectionSource ?? json, FIX_KEYS)).join('；') || null,
    exploitationSteps: asString(firstField(json, STEP_KEYS)),
    evidenceRefs: evidenceRefsOf(sectionSource),
    decisionText: decision ? DECISION_LABELS[decision] ?? decision : null,
    reviewBucket,
    reviewCode,
    reviewDetail: reviewCode ? formatReviewReason(reviewCode) : null,
    reviewReasonText: asString(json?.review_reason),
    reviewAction: step.step === 'needs_human' ? reviewActionOf(reviewBucket) : null,
    needMoreInfoReason: needMoreInfo ? needMoreInfoReason : null,
    paths,
    derived: derivedMeta,
    pathNote: describePathSplit(paths),
    mixedModel: json?.mixedModel === true,
    rawText,
    parsedJson: json,
    fullTextMissing: !record.aiAuditResult?.trim() && step.ai !== 'unaudited',
  };
};

export type AiJudgementView = {
  /** 「判断」段正文：模型的判断原文，或它给的传播路径；两者都没有为 null */
  text: string | null;
  /** 正文前的一句说明：回答里没有单独的「判断」段时，指出依据写在了哪里 */
  note: string | null;
  /** 判断、传播路径、证据一样都没有 */
  empty: boolean;
};

/**
 * 「判断」段怎么显示（2026-12-17 现网 #162692：回答里没有 reason / 原因 字段，三段证据都在，
 * 页面却写「AI 未给出判断依据」）。有判断原文给原文；没有判断段但给了传播路径，列传播路径；
 * 只有证据就指向证据；什么都没有才让页面说没给。
 */
export const describeJudgement = (
  model: Pick<AiCardModel, 'reason' | 'propagationPath' | 'evidence'>,
): AiJudgementView => {
  if (model.reason) return { text: model.reason, note: null, empty: false };
  if (model.propagationPath) {
    return {
      text: model.propagationPath,
      note: '回答里没有单独的「判断」段，这里列出模型给出的传播路径；依据见下方证据',
      empty: false,
    };
  }
  if (model.evidence.length > 0) {
    const labels = [...new Set(model.evidence.map((item) => item.label).filter((label): label is string => !!label))];
    return {
      text: null,
      note: `回答里没有单独的「判断」段，依据写在下方证据里${labels.length ? `（${labels.join(' / ')}）` : ''}`,
      empty: false,
    };
  }
  return { text: null, note: null, empty: true };
};
