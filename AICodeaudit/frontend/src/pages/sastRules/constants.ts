/**
 * SAST 规则中心静态配置：Java 规则类型、Go 内置检测器目录、严重级别与语言展示元数据。
 * GO_RULE_KEYS 与后端 GoDeepRuleCatalog 内置检测器一一对应，勿随意增删。
 */
import { message } from 'antd';
import type { RuleLanguageCode, UnifiedRuleRow } from '../../types/sastRule';
import { severityLabel } from '../../utils/severityDisplay';

/** 页面级 message.useMessage 实例类型（子组件经 props 复用同一实例） */
export type RuleMessageApi = ReturnType<typeof message.useMessage>[0];

/** 未传入页面实例时的静态 message 兜底（正常路径不会走到） */
export const RULE_MESSAGE_API_FALLBACK: RuleMessageApi = message as unknown as RuleMessageApi;

/** 漏洞类型下拉展示：优先字典中文描述，否则回退类型码 */
export const vulnerabilityTypeOptionLabel = (type: {
  typeName: string;
  typeDescription?: string;
}): string => {
  const description = (type.typeDescription || '').trim();
  return description || type.typeName;
};

/** Go 内置检测器元数据（value 即 pattern 列保存的规则键） */
export interface GoRuleKeyMeta {
  value: string;
  label: string;
  /** 是否为污点类检测器（决定未配置 Sink 时的展示语义） */
  taint?: boolean;
  ruleName: string;
  ruleType: string;
  typeLabel: string;
  severity: string;
  description: string;
}

export const GO_RULE_KEYS: GoRuleKeyMeta[] = [
  {
    value: 'go-sql-injection',
    label: 'go-sql-injection',
    taint: true,
    ruleName: 'Go SQL注入检测',
    ruleType: 'SQL_INJECTION',
    typeLabel: 'SQL注入',
    severity: 'CRITICAL',
    description: '检测用户输入拼接进入 database/sql Query/Exec 的 SQL 注入风险',
  },
  {
    value: 'go-command-injection',
    label: 'go-command-injection',
    taint: true,
    ruleName: 'Go 命令注入检测',
    ruleType: 'COMMAND_INJECTION',
    typeLabel: '命令注入',
    severity: 'CRITICAL',
    description: '检测用户输入进入 os/exec 命令或 shell -c 的命令注入风险',
  },
  {
    value: 'go-path-traversal',
    label: 'go-path-traversal',
    taint: true,
    ruleName: 'Go 路径遍历检测',
    ruleType: 'PATH_TRAVERSAL',
    typeLabel: '路径遍历',
    severity: 'HIGH',
    description: '检测用户输入进入 os.ReadFile/Open/Stat 或 http.ServeFile 的路径遍历风险',
  },
  {
    value: 'go-ssrf',
    label: 'go-ssrf',
    taint: true,
    ruleName: 'Go SSRF检测',
    ruleType: 'SSRF',
    typeLabel: 'SSRF',
    severity: 'HIGH',
    description: '检测 HTTP 输入进入服务端出站请求 URL 的 SSRF 风险',
  },
  {
    value: 'go-xss',
    label: 'go-xss',
    taint: true,
    ruleName: 'Go 反射型XSS检测',
    ruleType: 'XSS',
    typeLabel: '反射型XSS',
    severity: 'HIGH',
    description: '检测用户输入未转义直接写入 fmt.Fprintf/Fprint/Fprintln HTML 响应的反射型 XSS 风险',
  },
  {
    value: 'go-open-redirect',
    label: 'go-open-redirect',
    taint: true,
    ruleName: 'Go 开放重定向检测',
    ruleType: 'OPEN_REDIRECT',
    typeLabel: '开放重定向',
    severity: 'MEDIUM',
    description: '检测用户输入直接进入 http.Redirect 跳转目标的开放重定向风险',
  },
  {
    value: 'go-insecure-tls',
    label: 'go-insecure-tls',
    ruleName: 'Go 不安全TLS配置',
    ruleType: 'INSECURE_TLS_CONFIG',
    typeLabel: '不安全TLS配置',
    severity: 'HIGH',
    description: '检测 tls.Config.InsecureSkipVerify=true 导致的证书校验绕过风险',
  },
  {
    value: 'go-hardcoded-credential',
    label: 'go-hardcoded-credential',
    ruleName: 'Go 硬编码凭证检测',
    ruleType: 'HARDCODED_CREDENTIALS',
    typeLabel: '硬编码凭证',
    severity: 'HIGH',
    description: '检测 Go 源码中的硬编码口令、令牌、密钥和典型云访问密钥',
  },
  {
    value: 'go-weak-crypto',
    label: 'go-weak-crypto',
    ruleName: 'Go 弱加密检测',
    ruleType: 'INSECURE_ENCRYPTION',
    typeLabel: '不安全加密',
    severity: 'MEDIUM',
    description: '检测 MD5、SHA-1、DES、RC4 等弱加密或弱哈希使用',
  },
  {
    value: 'go-weak-random',
    label: 'go-weak-random',
    ruleName: 'Go 弱随机数检测',
    ruleType: 'WEAK_RANDOMNESS',
    typeLabel: '弱随机数',
    severity: 'HIGH',
    description: '检测 math/rand 被用于 token、session、nonce 等安全敏感值',
  },
  {
    value: 'go-jwt-auth-bypass',
    label: 'go-jwt-auth-bypass',
    ruleName: 'Go JWT鉴权绕过检测',
    ruleType: 'JWT_AUTH_BYPASS',
    typeLabel: 'JWT鉴权绕过',
    severity: 'HIGH',
    description: '检测 JWT 解析缺少签名算法白名单或显式接受 none 签名算法',
  },
  {
    value: 'go-auth-middleware-bypass',
    label: 'go-auth-middleware-bypass',
    ruleName: 'Go 鉴权中间件绕过检测',
    ruleType: 'AUTH_BYPASS',
    typeLabel: '鉴权绕过',
    severity: 'HIGH',
    description: '检测认证失败后写入 401/403 响应但仍继续执行后续 handler 的风险',
  },
  {
    value: 'go-unsafe-usage',
    label: 'go-unsafe-usage',
    ruleName: 'Go unsafe滥用检测',
    ruleType: 'UNSAFE_USAGE',
    typeLabel: 'unsafe滥用',
    severity: 'MEDIUM',
    description: '检测 unsafe.Pointer/String/Slice 等绕过类型系统的内存安全风险',
  },
  {
    value: 'go-race-condition',
    label: 'go-race-condition',
    ruleName: 'Go 竞态条件检测',
    ruleType: 'RACE_CONDITION',
    typeLabel: '竞态条件',
    severity: 'MEDIUM',
    description: '检测并发上下文中包级变量 read-modify-write 无锁的丢失更新风险',
  },
  {
    value: 'go-goroutine-leak',
    label: 'go-goroutine-leak',
    ruleName: 'Go goroutine泄漏检测',
    ruleType: 'RESOURCE_LEAK',
    typeLabel: 'goroutine泄漏',
    severity: 'MEDIUM',
    description: '检测 goroutine 阻塞在无取消出口的裸 channel 接收上导致的资源泄漏',
  },
  {
    value: 'go-csrf',
    label: 'go-csrf',
    ruleName: 'Go CSRF检测',
    ruleType: 'CSRF',
    typeLabel: 'CSRF',
    severity: 'HIGH',
    description: '检测 Cookie 会话认证的状态变更请求缺少 CSRF Token 或 SameSite/Origin 校验',
  },
  {
    value: 'go-insecure-deserialization',
    label: 'go-insecure-deserialization',
    ruleName: 'Go 不安全反序列化检测',
    ruleType: 'UNSAFE_DESERIALIZATION',
    typeLabel: '不安全反序列化',
    severity: 'HIGH',
    description: '检测不受信数据进入 gob 等危险格式反序列化的风险',
  },
  {
    value: 'go-information-leak',
    label: 'go-information-leak',
    ruleName: 'Go 信息泄露检测',
    ruleType: 'INFORMATION_LEAK',
    typeLabel: '信息泄露',
    severity: 'MEDIUM',
    description: '检测错误详情、环境变量、panic 堆栈等敏感信息返回给客户端的风险',
  },
  {
    value: 'go-template-injection',
    label: 'go-template-injection',
    ruleName: 'Go 模板注入检测',
    ruleType: 'TEMPLATE_INJECTION',
    typeLabel: '模板注入',
    severity: 'HIGH',
    description: '检测用户输入拼接进 text/html template.Parse 模板串的注入风险',
  },
  {
    value: 'go-idor',
    label: 'go-idor',
    ruleName: 'Go IDOR越权检测',
    ruleType: 'IDOR',
    typeLabel: 'IDOR越权',
    severity: 'HIGH',
    description: '检测用户可控对象标识未做归属校验即返回敏感数据的越权风险',
  },
];

export const GO_RULE_TYPES = GO_RULE_KEYS.map((rule) => ({
  value: rule.ruleType,
  label: rule.typeLabel,
}));

/** Go 内置类型码 → 中文展示名，未知类型原样返回 */
export const goRuleTypeLabel = (ruleType: string): string =>
  GO_RULE_KEYS.find((rule) => rule.ruleType === ruleType)?.typeLabel || ruleType;

/** PHP 规则分组类型展示名 */
export const phpRuleTypeLabel = (ruleType: string): string =>
  ruleType === 'TAINT'
    ? '污点规则（TAINT）'
    : ruleType === 'PATTERN'
      ? '模式规则（PATTERN）'
      : ruleType;

/**
 * PHP 规则台账 rule_type 的漏洞类型码兜底映射。
 * 后端 PhpSastRuleConfigMigration 已在种子与存量回填中直接落漏洞类型码
 * （与 worker findings 的 type 同源，见 PHP_RULE_VULN_TYPES 对应关系）；
 * 此映射保留给后端未重启/未回填的存量库，取值与后端完全一致，任一生效结果相同。
 */
export const PHP_RULE_VULN_TYPES: Record<string, string> = {
  'php-sql-injection-raw-query': 'SQL_INJECTION',
  'php-command-injection': 'COMMAND_INJECTION',
  'php-code-execution': 'CODE_EXECUTION',
  'php-file-inclusion': 'FILE_INCLUSION',
  'php-unserialize-tainted': 'UNSAFE_DESERIALIZATION',
  'php-xss-raw-output': 'XSS',
  'php-path-traversal-read': 'PATH_TRAVERSAL',
  'php-path-traversal-write': 'ARBITRARY_FILE_WRITE',
  'php-ssrf': 'SSRF',
  'php-xxe': 'XXE',
  'php-weak-crypto': 'INSECURE_ENCRYPTION',
  'php-hardcoded-secret': 'HARDCODED_CREDENTIALS',
  'php-debug-enabled': 'DEBUG_ENABLED',
  'php-thinkphp-invokefunction-rce': 'FRAMEWORK_RCE',
};

/** PHP 引擎漏洞类型码 → 中文展示名（与 Java SimpleAuditEngine 字典对齐；未收录类型原样返回） */
export const PHP_VULN_TYPE_LABELS: Record<string, string> = {
  SQL_INJECTION: 'SQL注入漏洞',
  COMMAND_INJECTION: '命令注入漏洞',
  CODE_EXECUTION: '代码执行漏洞',
  FILE_INCLUSION: '文件包含漏洞',
  UNSAFE_DESERIALIZATION: '不安全反序列化漏洞',
  DESERIALIZATION: '不安全反序列化漏洞',
  XSS: '跨站脚本漏洞',
  PATH_TRAVERSAL: '路径遍历漏洞',
  PATH_TRAVERSAL_READ: '路径遍历漏洞',
  PATH_TRAVERSAL_WRITE: '任意文件写入漏洞',
  ARBITRARY_FILE_WRITE: '任意文件写入漏洞',
  SSRF: '服务端请求伪造漏洞',
  XXE: '外部实体攻击-XXE漏洞',
  INSECURE_ENCRYPTION: '不安全的加密实现',
  WEAK_CRYPTO: '不安全的加密实现',
  HARDCODED_CREDENTIALS: '硬编码凭证',
  HARDCODED_SECRET: '硬编码凭证',
  DEBUG_ENABLED: '调试模式开启风险',
  FRAMEWORK_RCE: 'ThinkPHP任意类调用 / invokefunction',
  LDAP_INJECTION: 'LDAP注入',
  NOSQL_INJECTION: 'NoSQL注入',
  PROTOTYPE_POLLUTION: '原型链污染',
  OPEN_REDIRECT: '开放重定向',
  TEMPLATE_INJECTION: '模板注入',
};

/** PHP 规则名（ruleCode）→ 漏洞类型码；未收录返回 undefined（回退展示 TAINT/PATTERN 种类） */
export const phpRuleVulnType = (ruleName?: string): string | undefined =>
  PHP_RULE_VULN_TYPES[String(ruleName || '')];

export const JS_RULE_VULN_TYPES: Record<string, string> = {
  'js-command-injection': 'COMMAND_INJECTION',
  'js-code-execution': 'DOM_XSS',
  'js-path-traversal': 'PATH_TRAVERSAL',
  'js-ssrf': 'SSRF',
  'js-sql-injection': 'SQL_INJECTION',
  'js-nosql-injection': 'NOSQL_INJECTION',
  'js-template-injection': 'TEMPLATE_INJECTION',
  'js-prototype-pollution': 'PROTOTYPE_POLLUTION',
  'js-open-redirect': 'OPEN_REDIRECT',
  'js-unsafe-deserialize': 'UNSAFE_DESERIALIZATION',
  'js-pp-gadget': 'PROTOTYPE_POLLUTION',
};

export const jsRuleVulnType = (ruleName?: string): string | undefined =>
  JS_RULE_VULN_TYPES[String(ruleName || '')];

export const phpVulnTypeLabel = (type?: string): string =>
  (type && PHP_VULN_TYPE_LABELS[type]) || type || '';

export const CSHARP_RULE_VULN_TYPES: Record<string, string> = {
  'csharp-sql-injection': 'SQL_INJECTION',
  'csharp-xss': 'XSS',
  'csharp-path-traversal': 'PATH_TRAVERSAL',
  'csharp-insecure-deserialization': 'UNSAFE_DESERIALIZATION',
  'csharp-command-injection': 'COMMAND_INJECTION',
  'asp-sql-injection': 'SQL_INJECTION',
  'asp-xss': 'XSS',
  'csharp-ssrf': 'SSRF',
  'csharp-xxe': 'XXE',
  'csharp-ldap-injection': 'LDAP_INJECTION',
};

export const csharpRuleVulnType = (ruleName?: string): string | undefined =>
  CSHARP_RULE_VULN_TYPES[String(ruleName || '')];

/** PYTHON_SAST 规则台账 rule_code → 漏洞类型码（与 worker rules/rulepack.py 完全一致）。 */
export const PYTHON_RULE_VULN_TYPES: Record<string, string> = {
  'python-sql-injection-raw-execute': 'SQL_INJECTION',
  'python-sql-injection-sqlalchemy-text': 'SQL_INJECTION',
  'python-command-injection': 'COMMAND_INJECTION',
  'python-code-execution': 'CODE_EXECUTION',
  'python-path-traversal': 'PATH_TRAVERSAL',
  'python-pickle-deserialization': 'UNSAFE_DESERIALIZATION',
  'python-yaml-deserialization': 'UNSAFE_DESERIALIZATION',
  'python-ssrf': 'SSRF',
  'python-xss-template': 'XSS',
  'python-xxe': 'XXE',
  'python-open-redirect': 'OPEN_REDIRECT',
  'python-hardcoded-secret': 'HARDCODED_CREDENTIALS',
  'python-weak-crypto': 'WEAK_CRYPTO',
  'python-debug-enabled': 'DEBUG_ENABLED',
};

export const pythonRuleVulnType = (ruleName?: string): string | undefined =>
  PYTHON_RULE_VULN_TYPES[String(ruleName || '')];

/** CPP_SAST 规则台账 rule_code → 漏洞类型码（与 worker rules/rulepack.py 完全一致）。 */
export const CPP_RULE_VULN_TYPES: Record<string, string> = {
  'cpp-command-injection': 'COMMAND_INJECTION',
  'cpp-format-string': 'FORMAT_STRING',
  'cpp-buffer-overflow': 'BUFFER_OVERFLOW',
  'cpp-memory-copy-tainted-size': 'BUFFER_OVERFLOW',
  'cpp-scanf-unbounded': 'BUFFER_OVERFLOW',
  'cpp-path-traversal': 'PATH_TRAVERSAL',
  'cpp-sql-injection': 'SQL_INJECTION',
  'cpp-use-after-free': 'USE_AFTER_FREE',
  'cpp-integer-truncation-alloc': 'INTEGER_OVERFLOW',
  'cpp-insecure-temp-file': 'INSECURE_TEMP_FILE',
  'cpp-insecure-random': 'INSECURE_RANDOM',
  'cpp-weak-crypto': 'WEAK_CRYPTO',
  'cpp-hardcoded-secret': 'HARDCODED_CREDENTIALS',
  'cpp-dangerous-api': 'SECURITY_ISSUE',
};

export const cppRuleVulnType = (ruleName?: string): string | undefined =>
  CPP_RULE_VULN_TYPES[String(ruleName || '')];

/** PHP / Node / C# / Python / C/C++ 引擎种子：前端只维护启停、级别、描述 */
export const isEngineSeedLanguage = (language?: string): boolean =>
  language === 'php' || language === 'javascript' || language === 'csharp'
  || language === 'python' || language === 'cpp';

export const seedRuleVulnType = (language: string, ruleName?: string): string | undefined => {
  if (language === 'php') {
    return phpRuleVulnType(ruleName);
  }
  if (language === 'javascript') {
    return jsRuleVulnType(ruleName);
  }
  if (language === 'csharp') {
    return csharpRuleVulnType(ruleName);
  }
  if (language === 'python') {
    return pythonRuleVulnType(ruleName);
  }
  if (language === 'cpp') {
    return cppRuleVulnType(ruleName);
  }
  return undefined;
};

export const seedEngineSourceLabel = (language: string): string => {
  if (language === 'javascript') {
    return 'NODE_SAST 引擎种子';
  }
  if (language === 'csharp') {
    return 'CSHARP_SAST 引擎种子';
  }
  if (language === 'python') {
    return 'PYTHON_SAST 引擎种子';
  }
  if (language === 'cpp') {
    return 'CPP_SAST 引擎种子';
  }
  return 'PHP_SAST 引擎种子';
};

/** 严重级别选项（存储可能大小写不一，比较前先归一化；label 统一由 severityLabel 产出） */
export const SEVERITY_LEVELS = [
  { value: 'CRITICAL', label: severityLabel('CRITICAL'), color: 'red' },
  { value: 'HIGH', label: severityLabel('HIGH'), color: 'orange' },
  { value: 'MEDIUM', label: severityLabel('MEDIUM'), color: 'yellow' },
  { value: 'LOW', label: severityLabel('LOW'), color: 'blue' },
] as const;

export const normalizeSeverity = (severity?: string): string => String(severity || '').toUpperCase();

export const severityMeta = (
  severity?: string
): { value: string; label: string; color: string } | undefined =>
  SEVERITY_LEVELS.find((level) => level.value === normalizeSeverity(severity));

/** PHP 规则轻量维护的小写 severity 选项（与引擎种子存储格式一致） */
export const PHP_SEVERITY_OPTIONS = [
  { value: 'critical', label: '严重' },
  { value: 'high', label: '高危' },
  { value: 'medium', label: '中危' },
  { value: 'low', label: '低危' },
];

/** 统一规则中心的语言展示元数据 */
export const RULE_LANGUAGE_META: Record<RuleLanguageCode, { label: string; tag: string }> = {
  java: { label: 'Java', tag: 'volcano' },
  go: { label: 'Go', tag: 'cyan' },
  php: { label: 'PHP', tag: 'purple' },
  javascript: { label: 'JavaScript', tag: 'green' },
  csharp: { label: 'C#', tag: 'orange' },
  python: { label: 'Python', tag: 'gold' },
  cpp: { label: 'C/C++', tag: 'magenta' },
  codeql: { label: 'CodeQL', tag: 'geekblue' },
};

export const RULE_LANGUAGE_ORDER: RuleLanguageCode[] = ['java', 'go', 'php', 'javascript', 'csharp', 'python', 'cpp', 'codeql'];

/** 判断统一规则行是否为 Go 内置检测器规则 */
export const isBuiltinGoRow = (row: UnifiedRuleRow): boolean =>
  row.kind === 'sast' &&
  row.language === 'go' &&
  GO_RULE_KEYS.some((item) => item.value === (row.rule as { pattern?: string }).pattern);

/** 从 javaDeepOptionsJson 中提取 sinkArgumentIndices，转为 "1,2" 的输入框展示格式 */
export const extractSinkArgumentIndices = (raw?: string): string => {
  if (!raw || typeof raw !== 'string') {
    return '';
  }
  try {
    const parsed = JSON.parse(raw) as { sinkArgumentIndices?: unknown };
    if (parsed && Array.isArray(parsed.sinkArgumentIndices)) {
      return parsed.sinkArgumentIndices.join(',');
    }
  } catch {
    // 非 JSON 或结构不符时按空处理
  }
  return '';
};

/** 时间戳展示格式：2026-01-02 15:04:05 */
export const formatRuleTime = (value?: string): string =>
  value ? String(value).replace('T', ' ').slice(0, 19) : '-';
