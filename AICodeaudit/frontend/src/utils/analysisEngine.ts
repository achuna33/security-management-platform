export const ENGINE_INTERNAL = '内置引擎';
export const ENGINE_CODEQL = 'CodeQL';
export const ENGINE_JAVA_DEEP = 'Java高精度引擎';
export const ENGINE_GO_DEEP = 'Go高精度引擎';
export const ENGINE_PHP_SAST = 'PHP内置引擎';
export const ENGINE_AI_MEM = 'AI技能引擎';

export const LANGUAGE_JAVA_SOURCE = 'java源码';
export const LANGUAGE_JAVA_BYTECODE = 'java字节码';
export const LANGUAGE_GO = 'go';
export const LANGUAGE_PHP = 'php';

export const ENGINE_OPTIONS = [
  { value: ENGINE_INTERNAL, label: '默认引擎' },
  { value: ENGINE_AI_MEM, label: 'AI 技能引擎' },
  { value: ENGINE_CODEQL, label: 'CodeQL' },
  { value: ENGINE_JAVA_DEEP, label: 'Java 高精度引擎' },
  { value: ENGINE_GO_DEEP, label: 'Go 高精度引擎' },
  { value: ENGINE_PHP_SAST, label: 'PHP 内置引擎' },
];

export const normalizeAnalysisEngine = (engine?: string | null): string => {
  const value = (engine || '').trim().toUpperCase().replace(/-/g, '_');
  if (!value || value === 'BUILTIN' || value === '内置引擎') return 'INTERNAL';
  if (value === 'JAVA高精度引擎' || value === 'JAVA 高精度引擎' || value === '高精度引擎') {
    return 'JAVA_DEEP';
  }
  if (value === 'AI技能引擎' || value === 'AI 技能引擎' || value === 'AI审计引擎' || value === 'AI 审计引擎') {
    return 'AI_MEM';
  }
  if (value === 'PHP_SAST' || value === 'PHP内置引擎' || value === 'PHP 内置引擎'
    || value === 'PHP商业级引擎' || value === 'PHP 商业级引擎') {
    return 'PHP_SAST';
  }
  return value;
};

export const analysisEngineLabel = (engine?: string | null): string => {
  switch (normalizeAnalysisEngine(engine)) {
    case 'JAVA_DEEP':
      return 'Java 高精度引擎';
    case 'GO_DEEP':
      return 'Go 高精度引擎';
    case 'PHP_SAST':
      return 'PHP 内置引擎';
    case 'AI_MEM':
      return 'AI 技能引擎';
    case 'CODEQL':
      return 'CodeQL 引擎';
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
    || raw === '高精度引擎') {
    return ENGINE_JAVA_DEEP;
  }
  if (lower === 'go_deep'
    || lower === 'go-deep'
    || raw === ENGINE_GO_DEEP
    || raw === 'Go 高精度引擎') {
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
  return lower;
};

export const getDefaultEngineForLanguage = (language?: string | null): string => {
  if (normalizeLanguage(language) === LANGUAGE_GO) {
    return ENGINE_GO_DEEP;
  }
  if (normalizeLanguage(language) === LANGUAGE_PHP) {
    return ENGINE_PHP_SAST;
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
      { value: ENGINE_GO_DEEP, label: 'Go 高精度引擎' },
      { value: ENGINE_AI_MEM, label: 'AI 技能引擎' },
      { value: ENGINE_CODEQL, label: 'CodeQL' },
    ];
  }
  if (normalizeLanguage(language) === LANGUAGE_PHP) {
    return [
      { value: ENGINE_PHP_SAST, label: 'PHP 内置引擎' },
      { value: ENGINE_AI_MEM, label: 'AI 技能引擎' },
    ];
  }
  return ENGINE_OPTIONS.filter(
    (item) => item.value !== ENGINE_GO_DEEP && item.value !== ENGINE_PHP_SAST,
  );
};

export const normalizeEngineForLanguage = (engine: string, language?: string | null): string => {
  if (isEngineSupportedForLanguage(engine, language)) {
    return normalizeEngineLabel(engine);
  }
  return getDefaultEngineForLanguage(language);
};
