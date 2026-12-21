/**
 * 入口巡检呈现层类型（呈现设计 §7.3/PR-H2）——对应后端
 * /api/ai-audit/entry-patrol/jobs/{jobId}/results 响应行与批次摘要。
 */
import type { PatrolCoverageInfo } from './patrolCoverage';

export type PatrolVerdict = 'confirmed' | 'rejected' | 'review' | 'skipped' | 'failed';

/** 复合缺陷构成（§9.2 defect_components） */
export type DefectComponent = {
  title?: string;
  codeRef?: string;
  why?: string;
};

/** 类型化证据项（§9.2 evidence_refs） */
export type EvidenceRef = {
  kind?: string;
  ref?: string;
  quote?: string;
  note?: string;
};

/** 逐入口巡检结果行（entry_patrol_results） */
export type PatrolResultRow = {
  id: number;
  jobId: number;
  projectId: number;
  logicalId: string;
  filePath?: string | null;
  className?: string | null;
  methodName?: string | null;
  line?: number | null;
  route?: string | null;
  httpMethod?: string | null;
  framework?: string | null;
  entryKind?: string | null;
  takesExternalId?: boolean | null;
  takesRoleParam?: boolean | null;
  writeOperation?: boolean | null;
  adminFlavored?: boolean | null;
  priorityScore?: number | null;
  verdict: PatrolVerdict;
  category?: string | null;
  /** 合成规则码（与漏洞表 slink 同构：entry-patrol-<category 小写>）；failed/skipped 行为空 */
  ruleCode?: string | null;
  severity?: string | null;
  detail?: string | null;
  authzPresent?: string | null;
  layers?: string[];
  authzDetail?: string | null;
  ownershipBinding?: string | null;
  clientTrustViolation?: string | null;
  riskEvidence?: string | null;
  fixSuggestions?: string | null;
  defectComponents?: DefectComponent[];
  evidenceRefs?: EvidenceRef[];
  vulnerabilityId?: number | null;
  /**
   * 关联快照行的当前处置状态（评审 P0-2 回显）：open=待处理；
   * confirmed/false_positive/risk_accepted/ignored/fixed 系列=已处置。verdict 是模型结论、
   * 处置是人工动作，两维度分开呈现（后端 EntryPatrolTriageService#enrichDispositionStatus 补充）。
   */
  dispositionStatus?: string | null;
  tokens?: number | null;
  durationMs?: number | null;
  createdAt?: string | null;
};

/** 同形态跨入口聚类（§9.3，结果行派生） */
export type PatrolPatternGroup = {
  patternKey: string;
  category: string;
  entryCount: number;
  entries: Array<{
    logicalId: string;
    methodName?: string | null;
    filePath?: string | null;
    route?: string | null;
    verdict: string;
    severity?: string | null;
  }>;
};

export type PatrolResultsResponse = {
  jobId?: number;
  projectId?: number;
  status?: string | null;
  summary?: string | null;
  results: PatrolResultRow[];
  patternGroups: PatrolPatternGroup[];
};

/** 批次摘要（GET /jobs/{id} 与 /jobs?projectId 列表行） */
export type PatrolJobBrief = {
  jobId: number;
  contractVersion?: number;
  contractState?: string;
  publicationMode?: 'LEGACY' | 'SHADOW_V2' | 'ENFORCE_V2' | 'UNKNOWN';
  planId?: number;
  snapshotId?: number;
  status?: string | null;
  progressPercent?: number | null;
  confirmedCount?: number | null;
  rejectedCount?: number | null;
  reviewCount?: number | null;
  skippedCount?: number | null;
  failedCount?: number | null;
  totalCount?: number | null;
  /** 已请求取消（详情接口返回；后端在当前入口审完后才转「已取消」，这段空窗里界面要给出提示） */
  cancelRequested?: boolean | null;
  resultSummary?: string | null;
  /** 每任务 token 预算快照（null = 不限量，永不熔断） */
  tokenBudget?: number | null;
  /** 任务累计 token（结果行 tokens 汇总） */
  tokenUsed?: number | null;
  createdAt?: string | null;
  /** 最后更新时间（进度落库时刷新；终态即结束时刻，用于显示用时） */
  updatedAt?: string | null;
};

/** resultSummary JSON（PR-H1 三态 + 2026-11-07 预算可解释字段） */
export type PatrolJobSummary = {
  total?: number;
  confirmed?: number;
  rejected?: number;
  review?: number;
  skipped?: number;
  failed?: number;
  state?: string;
  /** 实际累计 token */
  budgetUsed?: number;
  /** 快照阈值（null = 不限量） */
  budgetLimit?: number | null;
  /** 覆盖口径（TODO-227 / W1）：清单总数 = 已审 + 复用 + 未纳入；旧批次摘要无此字段 */
  coverage?: PatrolCoverageInfo;
  /** TODO-228 / W4-2：供应商配额耗尽而暂停（可续跑）时的缓审入口数、原因与供应商给出的重置时刻（epoch ms） */
  deferred?: number;
  /** 暂停标志位（后端写整型 1——fastjson2 2.0.41 对 Map 内布尔值的并发写出不安全） */
  paused?: boolean | number;
  pauseReason?: string | null;
  resumeAt?: number | null;
  /**
   * 入口清单以外的辅助单元的结论（2026-12-21 起）：顶层五个计数只数入口，项目情报单元与业务流单元记在这里。
   * 旧批次摘要没有这个键，那时情报单元混在五类计数里（合计比入口总数多 1）。
   */
  auxiliary?: {
    /** 项目情报单元的结论；本批次没跑情报单元时没有这个键 */
    intel?: PatrolVerdict;
    /** 业务流单元各结论的条数；一个都没派发时没有这个键 */
    flows?: Partial<Record<PatrolVerdict, number>>;
  };
};

/** 解析 resultSummary（旧摘要非 JSON 时返回 null，调用方降级） */
export function parsePatrolSummary(raw?: string | null): PatrolJobSummary | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as PatrolJobSummary;
  } catch {
    return null;
  }
}

/** 熔断跳过原因前缀（后端 EntryPatrolOrchestrator.TOKEN_BUDGET_CIRCUIT_BREAK 同锚点） */
export const TOKEN_BUDGET_CIRCUIT_BREAK = 'TOKEN_BUDGET_CIRCUIT_BREAK';

/** 摘要 state 文案 → 熔断收尾判定（tokenBudget=null 的任务永不出现） */
export const CIRCUIT_BREAK_STATE = 'token 预算熔断收尾';

/** 入口清单行（GET /entries，entry_inventory） */
export type EntryInventoryRow = {
  logicalId: string;
  filePath: string;
  className?: string | null;
  methodName?: string | null;
  line?: number | null;
  route?: string | null;
  httpMethod?: string | null;
  framework?: string | null;
  priorityScore?: number | null;
  paramProfile?: {
    takesExternalId?: boolean;
    takesRoleParam?: boolean;
    writeOperation?: boolean;
    adminFlavored?: boolean;
  } | null;
};

export const VERDICT_LABEL: Record<PatrolVerdict, string> = {
  confirmed: 'Agent 确认',
  rejected: '控制完备（不是漏洞）',
  review: '需人工复核',
  skipped: '跳过',
  failed: '失败',
};

/** 内部类目 → OWASP API Top 10（呈现设计 §五） */
export const OWASP_OF: Record<string, string> = {
  AUTH_BYPASS: 'API2 破坏性认证',
  JWT_AUTH_BYPASS: 'API2 破坏性认证',
  IDOR: 'API1 对象级越权',
  SENSITIVE_DATA_EXPOSURE: 'API8 敏感数据暴露',
  SESSION_FIXATION: 'API2 破坏性认证',
  WEAK_PASSWORD: 'API7 认证强度不足',
  BUSINESS_LOGIC: 'API4 资源消耗失控',
  INFORMATION_LEAK: 'API8 信息泄露',
};

export const CATEGORY_ZH: Record<string, string> = {
  AUTH_BYPASS: '鉴权绕过',
  JWT_AUTH_BYPASS: 'JWT 认证绕过',
  IDOR: '越权访问',
  SENSITIVE_DATA_EXPOSURE: '敏感数据暴露',
  SESSION_FIXATION: '会话固定',
  WEAK_PASSWORD: '弱认证机制',
  BUSINESS_LOGIC: '业务逻辑漏洞',
  INFORMATION_LEAK: '信息泄露',
  KNOWN_CVE: '已知 CVE 漏洞',
};
