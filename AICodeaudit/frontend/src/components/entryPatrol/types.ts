/**
 * 入口巡检呈现层类型（呈现设计 §7.3/PR-H2）——对应后端
 * /api/ai-audit/entry-patrol/jobs/{jobId}/results 响应行与批次摘要。
 */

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
  status?: string | null;
  progressPercent?: number | null;
  confirmedCount?: number | null;
  rejectedCount?: number | null;
  reviewCount?: number | null;
  skippedCount?: number | null;
  failedCount?: number | null;
  totalCount?: number | null;
  resultSummary?: string | null;
  createdAt?: string | null;
};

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
  rejected: 'safe（不是漏洞）',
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
  BUSINESS_LOGIC: '业务逻辑缺陷',
  INFORMATION_LEAK: '信息泄露',
};
