/**
 * SAST 规则中心领域类型：对应后端 sast_rules / codeql_rules / vulnerability_types 三张表。
 * 字段与 backend SastRule / CodeQlRule / VulnerabilityType 实体一一对齐。
 */

/** SAST 规则实体（表 sast_rules，schema v2） */
export interface SastRule {
  id: number;
  ruleName: string;
  ruleDescription?: string;
  /** java（默认，空值按 java 语义）/ go / php / javascript / csharp / all */
  language?: string;
  /** critical / high / medium / low（PHP 规则种子为小写） */
  severity?: string;
  ruleType?: string;
  /** 兼容列：Java 镜像 methodSinkPattern；Go/PHP 保存检测器规则键 */
  pattern?: string;
  /** 默认引擎匹配 Method.logicalId 的 Sink 正则 */
  methodSinkPattern?: string;
  /** 规则级 Source 正则 */
  sourcePattern?: string;
  /**
   * 源语义强制（schema v3）：TRUE 时 sourcePattern 参与落库闸门——链源 API 证据
   * 必须命中，否则只落证据不落漏洞行（如 Zip Slip 的源必须是压缩包条目 API）。
   * 编辑回传不含该字段时后端保留库中原值。
   */
  sourceRequired?: boolean;
  /** 规则级 Sanitizer 正则 */
  sanitizerPattern?: string;
  /** 源码文本正则（绝不作为 Method Sink 执行） */
  sourceCodePattern?: string;
  ruleSchemaVersion?: number;
  /** 单规则调用链上限（空则用全局配置） */
  callChainLimit?: number | null;
  javaDeepSourcePatterns?: string;
  javaDeepSinkPatterns?: string;
  javaDeepSanitizerPatterns?: string;
  /** JavaDeep options JSON，会合并进 rulePack options（含 sinkArgumentIndices） */
  javaDeepOptionsJson?: string;
  enabled?: boolean;
  /** @Transient：内置 Go 检测器未显式配置 Sink 时引擎实际生效的默认正则（换行分隔多条） */
  defaultSinkPattern?: string;
  createTime?: string;
  updateTime?: string;
}

/** CodeQL 规则实体（表 codeql_rules） */
export interface CodeQlRule {
  id: number;
  ruleName: string;
  ruleDescription?: string;
  severity?: string;
  ruleType?: string;
  /** 完整 QL/QLS 查询文本 */
  codeqlQuery?: string;
  enabled?: boolean;
  createTime?: string;
  updateTime?: string;
}

/** 漏洞类型字典（表 vulnerability_types，规则分类基础） */
export interface VulnerabilityType {
  id: number;
  typeName: string;
  typeDescription?: string;
  enabled?: boolean;
  /** 被 SAST + CodeQL 规则引用的条数 */
  refCount?: number;
  createTime?: string;
  updateTime?: string;
}

export interface ApiResponse<T> {
  success: boolean;
  message?: string;
  data?: T;
}

/** 函数输入 → Method Sink pattern 生成候选 */
export interface PatternCandidate {
  pattern: string;
  source?: string;
  confidence?: number;
  reason?: string;
}

export type RuleImportMode = 'overwrite' | 'add';

export interface RuleImportResult extends ApiResponse<null> {
  mode?: RuleImportMode;
  created?: number;
  updated?: number;
  skipped?: number;
  errors?: string[];
}

export interface RuleExportPayload {
  success: boolean;
  version: string;
  ruleSchemaVersion: number;
  total: number;
  rules: SastRule[];
}

/** 规则试跑 finding（JavaDeep / GoDeep preview 共用结构） */
export interface RulePreviewFinding {
  file?: string;
  line?: number | string;
  methodName?: string;
  snippet?: string;
  description?: string;
  proofStatus?: string;
  sourceContext?: string;
  relationship?: string;
  dataFlowEvidence?: unknown[];
  ruleCode?: string;
  title?: string;
  evidence?: unknown[];
}

export interface RulePreviewWarning {
  code?: string;
  message?: string;
}

export interface RulePreviewResponse {
  success: boolean;
  message?: string;
  findingCount?: number;
  provenFindingCount?: number;
  candidateFindingCount?: number;
  rulePackVersion?: string;
  findings?: RulePreviewFinding[];
  warnings?: RulePreviewWarning[];
}

/** 统一规则中心的语言维度；codeql 为虚拟语言（走独立接口 /api/codeql-rules） */
export type RuleLanguageCode = 'java' | 'go' | 'php' | 'javascript' | 'csharp' | 'python' | 'cpp' | 'codeql';

/** 统一规则表格行视图模型：合并 SAST 规则与 CodeQL 规则 */
export interface UnifiedRuleRow {
  key: string;
  kind: 'sast' | 'codeql';
  language: RuleLanguageCode;
  id: number;
  ruleName: string;
  ruleDescription?: string;
  ruleType?: string;
  severity?: string;
  enabled?: boolean;
  updateTime?: string;
  rule: SastRule | CodeQlRule;
}

/** 规则编辑表单值（在 SastRule 字段之上叠加仅前端使用的辅助字段） */
export interface RuleFormValues extends Partial<SastRule> {
  /** Go 自定义规则 Sink 参数位，"1,2" 形式，保存时序列化进 javaDeepOptionsJson */
  sinkArgumentIndicesInput?: string;
  /** Method Sink 生成助手的函数输入 */
  functionInput?: string;
  javaDeepPreviewSamplePath?: string;
  javaDeepPreviewSampleCode?: string;
  goDeepPreviewSamplePath?: string;
  goDeepPreviewSampleCode?: string;
}

/** 规则中心筛选项 */
export interface RuleFilterParams {
  /** 规则名 / 描述模糊匹配 */
  keyword: string;
  language: '' | RuleLanguageCode;
  ruleType: string;
  severity: '' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  enabled: '' | 'true' | 'false';
}
