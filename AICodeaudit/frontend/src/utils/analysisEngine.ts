import type {
  EngineCapabilitiesResponse,
  EngineCapability,
  EngineCapabilityState,
  LanguageCapability,
} from '../services/engineCapability';

export const ENGINE_INTERNAL = '内置引擎';
export const ENGINE_CODEQL = 'CodeQL';
// 以下两个常量值是历史存量引擎名（旧任务行/设置里原样存储），仅作归一键使用；
// 展示一律走 label（'Java 深度引擎' / 'Go AST 引擎'），与 capabilities 口径一致，不宣称"高精度"。
export const ENGINE_JAVA_DEEP = 'Java高精度引擎';
export const ENGINE_GO_DEEP = 'Go高精度引擎';
export const ENGINE_PHP_SAST = 'PHP内置引擎';
export const ENGINE_NODE_SAST = 'Node内置引擎';
export const ENGINE_CSHARP_SAST = 'C#内置引擎';
export const ENGINE_PYTHON_SAST = 'Python内置引擎';
export const ENGINE_CPP_SAST = 'C/C++内置引擎';
// AI_MEM 巡检：常量值是存量存储引擎名（旧任务行原样存储、仅作归一键），展示 label 一律用「AI 巡检引擎」。
export const ENGINE_AI_MEM = 'AI技能引擎';

export const LANGUAGE_JAVA_SOURCE = 'java源码';
export const LANGUAGE_JAVA_BYTECODE = 'java字节码';
export const LANGUAGE_GO = 'go';
export const LANGUAGE_PHP = 'php';
export const LANGUAGE_JAVASCRIPT = 'javascript';
export const LANGUAGE_CSHARP = 'csharp';
export const LANGUAGE_PYTHON = 'python';
export const LANGUAGE_CPP = 'cpp';

export const ENGINE_OPTIONS = [
  { value: ENGINE_INTERNAL, label: '默认引擎' },
  { value: ENGINE_AI_MEM, label: 'AI 巡检引擎' },
  { value: ENGINE_CODEQL, label: 'CodeQL（实验性）' },
  { value: ENGINE_JAVA_DEEP, label: 'Java 深度引擎' },
  { value: ENGINE_GO_DEEP, label: 'Go AST 引擎' },
  { value: ENGINE_PHP_SAST, label: 'PHP 内置引擎' },
  { value: ENGINE_NODE_SAST, label: 'Node 内置引擎' },
  { value: ENGINE_CSHARP_SAST, label: 'C# 内置引擎' },
  { value: ENGINE_PYTHON_SAST, label: 'Python 内置引擎' },
  { value: ENGINE_CPP_SAST, label: 'C/C++ 内置引擎' },
];

export const normalizeAnalysisEngine = (engine?: string | null): string => {
  const value = (engine || '').trim().toUpperCase().replace(/-/g, '_');
  if (!value || value === 'BUILTIN' || value === '内置引擎') return 'INTERNAL';
  if (value === 'JAVA高精度引擎' || value === 'JAVA 高精度引擎' || value === '高精度引擎'
    || value === 'JAVA 深度引擎' || value === 'JAVA深度引擎') {
    return 'JAVA_DEEP';
  }
  if (value === 'GO_DEEP' || value === 'GO高精度引擎' || value === 'GO 高精度引擎'
    || value === 'GO AST 引擎' || value === 'GO AST引擎' || value === 'GOAST引擎') {
    return 'GO_DEEP';
  }
  if (value === 'AI技能引擎' || value === 'AI 技能引擎' || value === 'AI审计引擎' || value === 'AI 审计引擎') {
    return 'AI_MEM';
  }
  if (value === 'PHP_SAST' || value === 'PHP内置引擎' || value === 'PHP 内置引擎'
    || value === 'PHP商业级引擎' || value === 'PHP 商业级引擎') {
    return 'PHP_SAST';
  }
  if (value === 'NODE_SAST' || value === 'JS_SAST' || value === 'NODE内置引擎'
    || value === 'NODE 内置引擎') {
    return 'NODE_SAST';
  }
  if (value === 'CSHARP_SAST' || value === 'C#内置引擎' || value === 'C# 内置引擎') {
    return 'CSHARP_SAST';
  }
  if (value === 'PYTHON_SAST' || value === 'PY_SAST' || value === 'PYTHON内置引擎'
    || value === 'PYTHON 内置引擎') {
    return 'PYTHON_SAST';
  }
  if (value === 'CPP_SAST' || value === 'CXX_SAST' || value === 'C_SAST'
    || value === 'C/C++内置引擎' || value === 'C/C++ 内置引擎'
    || value === 'C++内置引擎' || value === 'C++ 内置引擎') {
    return 'CPP_SAST';
  }
  return value;
};

export const analysisEngineLabel = (engine?: string | null): string => {
  switch (normalizeAnalysisEngine(engine)) {
    case 'JAVA_DEEP':
      return 'Java 深度引擎';
    case 'GO_DEEP':
      return 'Go AST 引擎';
    case 'PHP_SAST':
      return 'PHP 内置引擎';
    case 'NODE_SAST':
      return 'Node 内置引擎';
    case 'CSHARP_SAST':
      return 'C# 内置引擎';
    case 'PYTHON_SAST':
      return 'Python 内置引擎';
    case 'CPP_SAST':
      return 'C/C++ 内置引擎';
    case 'AI_MEM':
      return 'AI 巡检引擎';
    case 'CODEQL':
      return 'CodeQL 引擎（实验性）';
    case 'EXTERNAL_SARIF':
      return '外部 SARIF 引擎';
    case 'HYBRID':
      return '混合引擎';
    case 'HYBRID_CODEQL':
      return '混合 CodeQL 引擎';
    case 'INTERNAL_FAST':
    case 'INTERNAL':
      return '默认引擎';
    default:
      return engine || '默认引擎';
  }
};

export const normalizeEngineLabel = (engine?: string | null): string => {
  const raw = String(engine || '').trim();
  if (!raw) {
    return ENGINE_INTERNAL;
  }
  const lower = raw.toLowerCase();
  if (lower === 'codeql') {
    return ENGINE_CODEQL;
  }
  if (lower === 'java_deep'
    || lower === 'java-deep'
    || raw === ENGINE_JAVA_DEEP
    || raw === 'Java 高精度引擎'
    || raw === 'Java 深度引擎'
    || raw === '高精度引擎') {
    return ENGINE_JAVA_DEEP;
  }
  if (lower === 'go_deep'
    || lower === 'go-deep'
    || raw === ENGINE_GO_DEEP
    || raw === 'Go 高精度引擎'
    || raw === 'Go AST 引擎'
    || raw === 'Go AST启发式引擎') {
    return ENGINE_GO_DEEP;
  }
  if (lower === 'php_sast'
    || lower === 'php-sast'
    || lower === 'php'
    || raw === ENGINE_PHP_SAST
    || raw === 'PHP 内置引擎'
    || raw === 'PHP 商业级引擎') {
    return ENGINE_PHP_SAST;
  }
  if (lower === 'node_sast'
    || lower === 'node-sast'
    || lower === 'js-sast'
    || lower === 'js_sast'
    || raw === ENGINE_NODE_SAST
    || raw === 'Node 内置引擎') {
    return ENGINE_NODE_SAST;
  }
  if (lower === 'csharp_sast'
    || lower === 'csharp-sast'
    || raw === ENGINE_CSHARP_SAST
    || raw === 'C# 内置引擎') {
    return ENGINE_CSHARP_SAST;
  }
  if (lower === 'python_sast'
    || lower === 'python-sast'
    || lower === 'py-sast'
    || lower === 'py_sast'
    || lower === 'python'
    || raw === ENGINE_PYTHON_SAST
    || raw === 'Python 内置引擎') {
    return ENGINE_PYTHON_SAST;
  }
  if (lower === 'cpp_sast'
    || lower === 'cpp-sast'
    || lower === 'cxx_sast'
    || lower === 'cxx-sast'
    || lower === 'c_sast'
    || lower === 'c-sast'
    || raw === ENGINE_CPP_SAST
    || raw === 'C/C++ 内置引擎'
    || raw === 'C++ 内置引擎') {
    return ENGINE_CPP_SAST;
  }
  if (lower === 'ai_mem'
    || lower === 'ai-mem'
    || raw === ENGINE_AI_MEM
    || raw === 'AI 技能引擎'
    || raw === 'AI 审计引擎') {
    return ENGINE_AI_MEM;
  }
  if (lower === 'internal' || lower === 'internal_fast' || lower === 'builtin' || raw === ENGINE_INTERNAL) {
    return ENGINE_INTERNAL;
  }
  return raw;
};

export const normalizeLanguage = (language?: string | null): string => {
  const raw = String(language || '').trim();
  const lower = raw.toLowerCase();
  if (lower === 'go' || lower === 'golang' || raw === 'go语言') {
    return LANGUAGE_GO;
  }
  if (lower === 'php' || raw === 'php语言' || raw === 'php源码') {
    return LANGUAGE_PHP;
  }
  if (lower === 'javascript' || lower === 'js' || lower === 'nodejs' || lower === 'node.js'
    || lower === 'node' || lower === 'typescript' || lower === 'ts'
    || raw === 'js语言' || raw === 'javascript语言' || raw === 'typescript语言') {
    return LANGUAGE_JAVASCRIPT;
  }
  if (lower === 'csharp' || lower === 'cs' || lower === 'c#' || lower === '.net'
    || lower === 'dotnet' || raw === 'csharp语言' || raw === 'c#语言') {
    return LANGUAGE_CSHARP;
  }
  if (lower === 'python' || lower === 'py' || raw === 'python语言') {
    return LANGUAGE_PYTHON;
  }
  if (lower === 'cpp' || lower === 'c' || lower === 'c++' || lower === 'cxx'
    || lower === 'cc' || lower === 'cplusplus' || lower === 'c/c++'
    || raw === 'c语言' || raw === 'c++语言' || raw === 'c/c++语言') {
    return LANGUAGE_CPP;
  }
  return lower;
};

export const getDefaultEngineForLanguage = (language?: string | null): string => {
  if (normalizeLanguage(language) === LANGUAGE_GO) {
    return ENGINE_GO_DEEP;
  }
  if (normalizeLanguage(language) === LANGUAGE_PHP) {
    return ENGINE_PHP_SAST;
  }
  if (normalizeLanguage(language) === LANGUAGE_JAVASCRIPT) {
    return ENGINE_NODE_SAST;
  }
  if (normalizeLanguage(language) === LANGUAGE_CSHARP) {
    return ENGINE_CSHARP_SAST;
  }
  if (normalizeLanguage(language) === LANGUAGE_PYTHON) {
    return ENGINE_PYTHON_SAST;
  }
  if (normalizeLanguage(language) === LANGUAGE_CPP) {
    return ENGINE_CPP_SAST;
  }
  return ENGINE_INTERNAL;
};

export const isEngineSupportedForLanguage = (engine: string, language?: string | null): boolean => {
  const lang = normalizeLanguage(language);
  const normalizedEngine = normalizeEngineLabel(engine);
  if (normalizedEngine === ENGINE_AI_MEM) {
    return true;
  }
  if (lang === LANGUAGE_GO) {
    return normalizedEngine === ENGINE_GO_DEEP || normalizedEngine === ENGINE_CODEQL;
  }
  // 与后端 AnalysisEngineLanguageSupport 对齐：PHP 仅 PHP_SAST（AI_MEM 已在上方放行）
  if (lang === LANGUAGE_PHP) {
    return normalizedEngine === ENGINE_PHP_SAST;
  }
  if (lang === LANGUAGE_JAVASCRIPT) {
    return normalizedEngine === ENGINE_NODE_SAST;
  }
  if (lang === LANGUAGE_CSHARP) {
    return normalizedEngine === ENGINE_CSHARP_SAST;
  }
  if (lang === LANGUAGE_PYTHON) {
    return normalizedEngine === ENGINE_PYTHON_SAST || normalizedEngine === ENGINE_CODEQL;
  }
  // 与后端 AnalysisEngineLanguageSupport 对齐：C/C++ 仅 CPP_SAST（AI_MEM 已在上方放行）
  if (lang === LANGUAGE_CPP) {
    return normalizedEngine === ENGINE_CPP_SAST;
  }
  if (!lang || lang === 'java' || lang === LANGUAGE_JAVA_SOURCE || lang === LANGUAGE_JAVA_BYTECODE) {
    return normalizedEngine === ENGINE_INTERNAL
      || normalizedEngine === ENGINE_CODEQL
      || normalizedEngine === ENGINE_JAVA_DEEP;
  }
  return normalizedEngine === ENGINE_INTERNAL;
};

export const getEnginesByLanguage = (language?: string | null) => {
  if (normalizeLanguage(language) === LANGUAGE_GO) {
    return [
      { value: ENGINE_GO_DEEP, label: 'Go AST 引擎' },
      { value: ENGINE_AI_MEM, label: 'AI 巡检引擎' },
      { value: ENGINE_CODEQL, label: 'CodeQL（实验性）' },
    ];
  }
  if (normalizeLanguage(language) === LANGUAGE_PHP) {
    return [
      { value: ENGINE_PHP_SAST, label: 'PHP 内置引擎' },
      { value: ENGINE_AI_MEM, label: 'AI 巡检引擎' },
    ];
  }
  if (normalizeLanguage(language) === LANGUAGE_JAVASCRIPT) {
    return [
      { value: ENGINE_NODE_SAST, label: 'Node 内置引擎' },
      { value: ENGINE_AI_MEM, label: 'AI 巡检引擎' },
    ];
  }
  if (normalizeLanguage(language) === LANGUAGE_CSHARP) {
    return [
      { value: ENGINE_CSHARP_SAST, label: 'C# 内置引擎' },
      { value: ENGINE_AI_MEM, label: 'AI 巡检引擎' },
    ];
  }
  if (normalizeLanguage(language) === LANGUAGE_PYTHON) {
    return [
      { value: ENGINE_PYTHON_SAST, label: 'Python 内置引擎' },
      { value: ENGINE_AI_MEM, label: 'AI 巡检引擎' },
      { value: ENGINE_CODEQL, label: 'CodeQL（实验性）' },
    ];
  }
  if (normalizeLanguage(language) === LANGUAGE_CPP) {
    return [
      { value: ENGINE_CPP_SAST, label: 'C/C++ 内置引擎' },
      { value: ENGINE_AI_MEM, label: 'AI 巡检引擎' },
    ];
  }
  return ENGINE_OPTIONS.filter(
    (item) => item.value !== ENGINE_GO_DEEP
      && item.value !== ENGINE_PHP_SAST
      && item.value !== ENGINE_NODE_SAST
      && item.value !== ENGINE_CSHARP_SAST
      && item.value !== ENGINE_PYTHON_SAST
      && item.value !== ENGINE_CPP_SAST,
  );
};

export const normalizeEngineForLanguage = (engine: string, language?: string | null): string => {
  if (isEngineSupportedForLanguage(engine, language)) {
    return normalizeEngineLabel(engine);
  }
  return getDefaultEngineForLanguage(language);
};

// ---------------- 引擎注册状态门控（能力展示与引擎注册对齐）----------------
// 可用性判据来自后端 EngineCapabilityService，这里只做查表与文案映射。
// capabilities 为 null（未加载 / 加载失败）一律视为状态未知：不禁用任何选项。

const UNAVAILABLE_ENGINE_REASON: Partial<Record<EngineCapabilityState, string>> = {
  UNREGISTERED: '引擎未注册',
  OFFLINE: '引擎离线',
  NOT_CONFIGURED: '引擎未启用',
};

/** 能力键归一：新建项目弹窗存裸 `java`，项目配置存 `java源码`/`java字节码`，三者同属 Java 族（内置引擎）。 */
const languageCapabilityKey = (language?: string | null): string => {
  const raw = String(language ?? '').trim();
  return !raw || raw === 'java' ? LANGUAGE_JAVA_SOURCE : normalizeLanguage(raw);
};

export const findLanguageCapability = (
  language: string | null | undefined,
  capabilities: EngineCapabilitiesResponse | null,
): LanguageCapability | null =>
  capabilities?.languages.find((item) => item.language === languageCapabilityKey(language)) ?? null;

export const findEngineCapability = (
  engine: string | null | undefined,
  capabilities: EngineCapabilitiesResponse | null,
): EngineCapability | null =>
  capabilities?.engines.find((item) => item.engineCode === normalizeAnalysisEngine(engine ?? '')) ?? null;

const unavailableReason = (capability: { available: boolean; state: string } | null): string | null => {
  if (!capability || capability.available) {
    return null;
  }
  return UNAVAILABLE_ENGINE_REASON[capability.state as EngineCapabilityState] ?? '引擎不可用';
};

/** 语言当前不可用的原因（引擎未注册/离线/未启用）；可用或状态未知返回 null。 */
export const languageUnavailableReason = (
  language: string | null | undefined,
  capabilities: EngineCapabilitiesResponse | null,
): string | null => unavailableReason(findLanguageCapability(language, capabilities));

/** 引擎当前不可用的原因；可用、不受注册表管辖（内置 / CodeQL / AI 巡检）或状态未知返回 null。 */
export const engineUnavailableReason = (
  engine: string | null | undefined,
  capabilities: EngineCapabilitiesResponse | null,
): string | null => unavailableReason(findEngineCapability(engine, capabilities));

/** 按不可用原因装饰下拉选项：追加原因后缀并禁用（存量已选值仍可见，不丢配置）。 */
export const gateOptionsByCapability = <T extends { label: string; disabled?: boolean }>(
  options: T[],
  reasonOf: (option: T) => string | null,
): T[] => options.map((option) => {
  const reason = reasonOf(option);
  return reason ? { ...option, label: `${option.label}（${reason}）`, disabled: true } : option;
});
