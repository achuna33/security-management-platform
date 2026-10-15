/**
 * 调用链节点源码定位：方法定义行解析（重载感知）。
 *
 * 背景：反编译/未加载场景下主高亮退化为「方法名」文本锚定（pending 机制），
 * 同名重载（混淆类 a(List)/a(JSONObject) 形态）按名搜索恒命中文件里第一个
 * 定义——定位错方法体。链节点携带 logicalId（JVM 参数描述符），用它消歧：
 * 参数个数必须一致，参数简单类型名逐位加分。
 */

const PRIMITIVE_NAMES: Record<string, string> = {
  Z: 'boolean',
  B: 'byte',
  C: 'char',
  D: 'double',
  F: 'float',
  I: 'int',
  J: 'long',
  S: 'short',
};

/**
 * JVM 逻辑签名（类.方法(描述符)返回）→ 参数简单类型名数组；
 * 非 JVM 描述符形态（file#method、PHP/Go 键）返回 null。
 */
export function jvmParamTypesOf(key: string): string[] | null {
  const raw = (key || '').trim();
  const l = raw.indexOf('(');
  const r = raw.lastIndexOf(')');
  if (l < 0 || r <= l) return null;
  const desc = raw.slice(l + 1, r);
  if (!desc) return [];
  const types: string[] = [];
  let i = 0;
  while (i < desc.length) {
    let dims = 0;
    while (i < desc.length && desc[i] === '[') {
      dims++;
      i++;
    }
    if (i >= desc.length) return null;
    const c = desc[i];
    let name: string;
    if (c === 'L') {
      const semi = desc.indexOf(';', i);
      if (semi < 0) return null;
      const fqn = desc.slice(i + 1, semi);
      name = fqn.split('/').pop() || fqn;
      i = semi + 1;
    } else if (c in PRIMITIVE_NAMES) {
      name = PRIMITIVE_NAMES[c];
      i++;
    } else {
      return null;
    }
    types.push(dims > 0 ? name + '[]'.repeat(dims) : name);
  }
  return types;
}

export type MethodDefinitionQuery = {
  methodName: string;
  /** 从该行（1 基）起搜索 */
  afterLine?: number;
  /** 期望参数简单类型名（节点 logicalId 解析）；提供时启用重载消歧 */
  paramTypes?: string[] | null;
};

/**
 * 在源码文本中定位方法定义行（1 基行号；未命中返回 0）。
 * 无 paramTypes 时保持旧口径：首个词边界命中（调用点也算命中）。
 * 有 paramTypes 时在全部候选中选最优：参数个数一致得基础分，
 * 逐位简单类型名一致加分；平分取更早行。
 */
export function findMethodDefinitionLine(code: string, query: MethodDefinitionQuery): number {
  const methodName = query.methodName;
  const afterLine = query.afterLine ?? 0;
  const expected = query.paramTypes ?? null;
  if (!methodName || !code) return 0;
  const needle = `${methodName}(`;
  const lines = code.split('\n');
  let bestLine = 0;
  let bestScore = -1;
  for (let i = afterLine; i < lines.length; i++) {
    let from = 0;
    for (;;) {
      const idx = lines[i].indexOf(needle, from);
      if (idx < 0) break;
      const prev = idx > 0 ? lines[i][idx - 1] : '';
      // 词边界：排除 someError( 这类后缀撞名
      if (!/[\w$]/.test(prev)) {
        const lineNo = i + 1;
        if (!expected) return lineNo;
        const score = scoreDefinitionLine(lines[i], idx, expected);
        if (score > bestScore) {
          bestScore = score;
          bestLine = lineNo;
        }
      }
      from = idx + 1;
    }
  }
  return bestLine;
}

/** 候选行打分：-1 不参与（跨行签名/参数个数不一致），2 起步，逐位类型一致 +1。 */
function scoreDefinitionLine(line: string, openIdx: number, expected: string[]): number {
  const actual = definitionParamTypesOf(line, openIdx);
  if (actual == null || actual.length !== expected.length) return -1;
  let score = 2;
  for (let k = 0; k < actual.length; k++) {
    if (normalizeTypeName(actual[k]) === normalizeTypeName(expected[k])) score += 1;
  }
  return score;
}

/**
 * 同行括号内的参数列表 → 简单类型名数组（`Map<String, String> m` → `Map`）。
 * 括号未在同一行闭合（跨行签名）返回 null。
 */
function definitionParamTypesOf(line: string, openIdx: number): string[] | null {
  let depth = 1;
  let close = -1;
  for (let i = openIdx + 1; i < line.length; i++) {
    const c = line[i];
    if (c === '(' || c === '<' || c === '[') depth++;
    else if (c === ')' || c === '>' || c === ']') {
      depth--;
      if (depth === 0) {
        close = i;
        break;
      }
    }
  }
  if (close < 0) return null;
  const inner = line.slice(openIdx + 1, close);
  if (!inner.trim()) return [];
  // 顶层逗号切分（<> 内逗号不切，兼容 Map<K, V> 形态）
  const parts: string[] = [];
  let d = 0;
  let cur = '';
  for (const ch of inner) {
    if (ch === '<' || ch === '(' || ch === '[') d++;
    else if (ch === '>' || ch === ')' || ch === ']') d--;
    if (ch === ',' && d === 0) {
      parts.push(cur);
      cur = '';
      continue;
    }
    cur += ch;
  }
  parts.push(cur);
  return parts.map(simpleTypeOf);
}

/** 参数片段 → 简单类型名：去注解/final/泛型/参数名，数组与可变参数归一为 `[]` 后缀。 */
function simpleTypeOf(part: string): string {
  let t = (part || '').trim();
  t = t.replace(/@\w+(\([^()]*\))?/g, '').trim();
  const lt = t.indexOf('<');
  if (lt >= 0) t = t.slice(0, lt);
  const first = (t.split(/\s+/)[0] || '').replace(/^(final\s+)/, '');
  return first.replace(/\.\.\./g, '[]');
}

/** 类型名归一：去包前缀（取末段）、去空白。 */
function normalizeTypeName(typeName: string): string {
  const t = (typeName || '').replace(/\s+/g, '');
  if (!t) return '';
  const segs = t.split('.');
  return segs[segs.length - 1] || t;
}
