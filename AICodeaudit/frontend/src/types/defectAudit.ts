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
  findingFingerprint?: string | null;
  aiAuditConclusion?: string | null;
  aiAuditResult?: string | null;
  aiAuditModelAudit?: string | null;
  aiAuditModelAuditProvider?: string | null;
  aiAuditModelRag?: string | null;
  aiAuditModelRagProvider?: string | null;
  findingId?: number;
  vulnNo?: string;
  aiSuggestedStatus?: string;
  diffStatus?: string;
};

export type DefectTypeOption = {
  value: string;
  label: string;
  count: number;
};

export type SastRuleType = {
  typeName?: string;
};
