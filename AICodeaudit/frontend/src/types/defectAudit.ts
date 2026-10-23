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
  aiAuditResult?: string | null;
  aiAuditModelAudit?: string | null;
  aiAuditModelAuditProvider?: string | null;
  aiAuditModelRag?: string | null;
  aiAuditModelRagProvider?: string | null;
  findingId?: number;
  vulnNo?: string;
  /** 发现来源：SAST / LLM / HYBRID（双源同 sink 合并，TODO-159；缺省 SAST） */
  discoverySource?: string | null;
  aiSuggestedStatus?: string;
  diffStatus?: string;
  entryReach?: EntryReachChain[] | null;
  httpRequests?: Array<Record<string, unknown>> | null;
  /** TODO-138：Web 输入源标记（WEB/OTHER_SOURCE/UNKNOWN/NOT_APPLICABLE；null 按 UNKNOWN 口径） */
  inputSourceMark?: string | null;
  /** TODO-138：标记细档类别（HTTP_PARAMETER/HTTP_BODY/HTTP_HEADER/COOKIE/PATH_VARIABLE/FILE_UPLOAD/SERVER_META） */
  inputSourceCategories?: string[] | null;
  /** TODO-138：逐链精简信息（含链级 sourceKind/sourceCategories，供「输入源判定」卡） */
  pathChains?: Array<Record<string, unknown>> | null;
};

export type DefectTypeOption = {
  value: string;
  label: string;
  count: number;
};

export type SastRuleType = {
  typeName?: string;
};
