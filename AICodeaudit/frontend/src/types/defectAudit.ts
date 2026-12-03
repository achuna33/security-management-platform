import type { HttpRouteEvidence } from '../utils/httpRequestTemplate';

export type EntryReachChain = {
  entryType?: string;
  entryLogicalId?: string;
  sinkLogicalId?: string;
  depth?: number;
  nodes?: string[];
  polymorphic?: boolean;
  routeUri?: string;
  routeHttpMethod?: string;
  routeFramework?: string;
};

export type DefectAuditRecord = {
  id: number;
  projectId?: number | string;
  type?: string;
  ruleType?: string;
  ruleName?: string;
  severity?: string;
  risk?: string;
  name?: string;
  title?: string;
  location?: string;
  status?: string;
  className?: string;
  lineNumber?: number | string;
  methodName?: string;
  file?: string;
  recommendation?: string;
  sourceLink?: string;
  callGraph?: string;
  createTime?: string;
  hit?: boolean | number | string | null;
  proofStatus?: string | null;
  confidenceScore?: number | null;
  /** 污点路径统计（无证据时为空，视为单路径） */
  pathTotal?: number | null;
  pathCompleted?: number | null;
  pathSinkConfirmed?: number | null;
  /** 同漏洞编号（finding）折叠的链路行数：列表按 finding 去重时代表行携带（null=未分组） */
  chainCount?: number | null;
  findingFingerprint?: string | null;
  aiAuditConclusion?: string | null;
  /**
   * 完整 AI 审计报告（长 markdown）。内存整改 P2 后分页列表行不再下发该字段（后端剥离），
   * 仅三种途径持有：① 选中漏洞经 GET /api/defects/{id}/audit-detail 按需拉取后回填；
   * ② 页内单条审计完成回写（SSE payload 携带）；③ 单条刷新接口回填。
   */
  aiAuditResult?: string | null;
  /** 轻量复核分桶码（后端从 aiAuditResult 提取；列表行替代 aiAuditResult 支撑复核标签） */
  reviewReasonCode?: string | null;
  aiAuditModelAudit?: string | null;
  aiAuditModelAuditProvider?: string | null;
  aiAuditModelRag?: string | null;
  aiAuditModelRagProvider?: string | null;
  findingId?: number;
  vulnNo?: string;
  /** 发现来源：SAST / LLM / HYBRID（双源同 sink 合并，TODO-159；缺省 SAST） */
  discoverySource?: string | null;
  aiSuggestedStatus?: string;
  /** 修复方式（后端 FindingResolutionTypes；处置后由接口返回行回填，如 code_fixed / manual_closed） */
  resolutionType?: string | null;
  diffStatus?: string;
  entryReach?: EntryReachChain[] | null;
  httpRequests?: Array<Record<string, unknown>> | null;
  /** 入口清单路由事实（后端查询期解析）：无请求包时据此生成未验证路由模板。 */
  routeEvidence?: HttpRouteEvidence[] | null;
  /** 请求包可得性状态码（后端下发）：无请求包时按码说明原因。 */
  httpRequestStatus?: string | null;
  /** TODO-138：Web 输入源标记（WEB/OTHER_SOURCE/UNKNOWN/NOT_APPLICABLE；null 按 UNKNOWN 口径） */
  inputSourceMark?: string | null;
  /** TODO-138：标记细档类别（HTTP_PARAMETER/HTTP_BODY/HTTP_HEADER/COOKIE/PATH_VARIABLE/FILE_UPLOAD/SERVER_META） */
  inputSourceCategories?: string[] | null;
  /** TODO-138：逐链精简信息（含链级 sourceKind/sourceCategories，供「输入源判定」卡） */
  pathChains?: Array<Record<string, unknown>> | null;
  /** 是否「需 LLM 鉴别的 SAST 候选」（后端下发；项目关闭 AI 审计时工作区不展示） */
  requiresLlmScreening?: boolean | null;
};

export type DefectTypeOption = {
  value: string;
  label: string;
  count: number;
};

export type SastRuleType = {
  typeName?: string;
};
