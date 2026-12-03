/**
 * 调用链节点源码定位：方法定义行解析（重载感知）。
 *
 * 背景：反编译/未加载场景下主高亮退化为「方法名」文本锚定（pending 机制）。
 * 按名搜索会命中文件里任意一处同名文本——混淆类的同名重载（a(List)/a(JSONObject)），
 * 甚至嵌在别的调用里的调用点（`if (x.equals(l.b())) {`）。链节点携带 logicalId
 * （JVM 参数描述符），用它消歧：参数个数必须一致，参数简单类型名逐位加分。
 *
 * 判定口径（findMethodDefinitionLine）：只认「定义形态」——方法名前是修饰符/返回类型，
 * 参数列表闭合后紧跟方法体 `{`（或 `throws … {`）；抽象/接口方法以 `;` 结尾且必须有返回类型。
 * 调用点（`obj.m(…)`、`m(x);`、`return m(…)`、`new m(…)`）不算定义行。
 * 需要按文本找「下一处同名出现」（含调用点）时用 findMethodOccurrenceLine。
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
  /** 从该行（1 基）之后开始搜索（不含该行） */
  afterLine?: number;
  /** 期望参数简单类型名（节点 logicalId 解析）；提供时启用重载消歧 */
  paramTypes?: string[] | null;
};

/** 参数列表最多向下拼接的行数（跨行签名） */
const MAX_SIGNATURE_JOIN_LINES = 12;
/** 方法体闭合扫描的行数上限（防止在超大文件上失控） */
const MAX_BLOCK_SCAN_LINES = 20000;

type CodeChar = { ch: string; line: number; col: number };

/**
 * 逐字符读取 Java 文本的代码部分：跳过字符串/字符字面量与注释。
 * 读取范围 [startLine, lineLimit)（行号 1 基，lineLimit 不含）。
 */
class CodeScanner {
  private lineIdx: number;
  private col: number;
  private inBlockComment = false;

  constructor(
    private readonly lines: string[],
    startLine: number,
    startCol = 0,
    private readonly lineLimit = lines.length
  ) {
    this.lineIdx = startLine - 1;
    this.col = startCol;
  }

  next(): CodeChar | null {
    while (this.lineIdx < this.lineLimit) {
      const line = this.lines[this.lineIdx];
      while (this.col < line.length) {
        const ch = line[this.col];
        const next = this.col + 1 < line.length ? line[this.col + 1] : '';
        if (this.inBlockComment) {
          if (ch === '*' && next === '/') {
            this.inBlockComment = false;
            this.col += 2;
            continue;
          }
          this.col += 1;
          continue;
        }
        if (ch === '/' && next === '/') break;
        if (ch === '/' && next === '*') {
          this.inBlockComment = true;
          this.col += 2;
          continue;
        }
        if (ch === '"' || ch === "'") {
          this.skipLiteral(line);
          continue;
        }
        this.col += 1;
        return { ch, line: this.lineIdx + 1, col: this.col - 1 };
      }
      this.lineIdx += 1;
      this.col = 0;
    }
    return null;
  }

  private skipLiteral(line: string) {
    const quote = line[this.col];
    this.col += 1;
    while (this.col < line.length) {
      if (line[this.col] === '\\') {
        this.col += 2;
        continue;
      }
      if (line[this.col] === quote) {
        this.col += 1;
        return;
      }
      this.col += 1;
    }
  }
}

const ANNOTATION_RE = /@[\w$.]+(?:\((?:[^()"]|"[^"]*")*\))?/g;
const TYPE_SOURCE = String.raw`[\w$.]+(?:<[^=;{}()]*>)?(?:\s*\[\s*\])*`;
const DECL_PREFIX_RE = new RegExp(
  String.raw`^(?:(?:public|private|protected|static|final|abstract|default|native|synchronized|strictfp)\s+)*(?:<[^=;{}()]*>\s+)?(${TYPE_SOURCE})?\s*$`
);
const NOT_DECLARATION_RE = /[=;{}()]|->|::|\b(?:new|return|throw|else|case|assert|break|continue)\b/;

/** 方法名之前的内容是否像声明前缀（修饰符 / 泛型参数 / 返回类型）。 */
function declarationPrefixOf(line: string, nameIdx: number): { ok: boolean; hasReturnType: boolean } {
  const prefix = line.slice(0, nameIdx).replace(ANNOTATION_RE, ' ').trim();
  // 无前缀：只可能是包内可见的构造器，由后续 `{` 判定兜底（`foo(a);` 这类调用语句拿不到 `{`）
  if (!prefix) return { ok: true, hasReturnType: false };
  if (NOT_DECLARATION_RE.test(prefix)) return { ok: false, hasReturnType: false };
  const match = DECL_PREFIX_RE.exec(prefix);
  return match ? { ok: true, hasReturnType: Boolean(match[1]) } : { ok: false, hasReturnType: false };
}

/** 从扫描器当前位置读出一个标识符（已消费首字符 c）。 */
function readWord(scanner: CodeScanner, c: CodeChar): string {
  let word = c.ch;
  for (;;) {
    const next = scanner.next();
    if (!next || !/[\w$]/.test(next.ch)) return word;
    word += next.ch;
  }
}

/** 参数列表闭合之后：`{`（方法体）/ `throws … {` / `;`（抽象或接口方法，须有返回类型）/ `default`（注解成员）。 */
function terminatesDeclaration(scanner: CodeScanner, hasReturnType: boolean): boolean {
  let c = scanner.next();
  while (c && /\s/.test(c.ch)) c = scanner.next();
  if (!c) return false;
  if (c.ch === '{') return true;
  if (c.ch === ';') return hasReturnType;
  const word = readWord(scanner, c);
  if (word === 'default') return true;
  if (word !== 'throws') return false;
  for (let n = scanner.next(); n; n = scanner.next()) {
    if (/\s/.test(n.ch)) continue;
    if (n.ch === '{') return true;
    // 接口/抽象方法可带 throws 且无方法体
    if (n.ch === ';') return hasReturnType;
    if (n.ch === '=' || n.ch === ')') return false;
  }
  return false;
}

type DeclarationInfo = { paramTypes: string[] };

/**
 * line/nameIdx 处为 `methodName(`：读完整参数列表（可跨行），并确认其后是方法体或声明结束。
 * 不符合定义形态返回 null。
 */
function readDeclaration(
  lines: string[],
  lineIdx: number,
  nameIdx: number,
  methodName: string
): DeclarationInfo | null {
  const prefix = declarationPrefixOf(lines[lineIdx], nameIdx);
  if (!prefix.ok) return null;
  const openCol = nameIdx + methodName.length;
  if (lines[lineIdx][openCol] !== '(') return null;
  const scanner = new CodeScanner(
    lines,
    lineIdx + 1,
    openCol,
    Math.min(lines.length, lineIdx + MAX_SIGNATURE_JOIN_LINES)
  );
  let depth = 0;
  let params = '';
  let closed = false;
  for (let c = scanner.next(); c; c = scanner.next()) {
    if (c.ch === '(') {
      depth += 1;
      if (depth === 1) continue;
    } else if (c.ch === ')') {
      depth -= 1;
      if (depth === 0) {
        closed = true;
        break;
      }
    }
    if (depth >= 1) params += c.ch;
  }
  if (!closed || !terminatesDeclaration(scanner, prefix.hasReturnType)) return null;
  return { paramTypes: parseParamTypes(params) };
}

/** 顶层逗号切分（<> () [] {} 内的逗号不切，兼容 Map<K, V>、注解参数形态）。 */
function splitTopLevel(text: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of text) {
    if (ch === '<' || ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === '>' || ch === ')' || ch === ']' || ch === '}') depth -= 1;
    if (ch === ',' && depth === 0) {
      parts.push(cur);
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur);
  return parts;
}

/** 参数列表文本 → 简单类型名数组（`Map<String, String> m, int count` → `['Map', 'int']`）。 */
function parseParamTypes(params: string): string[] {
  if (!params.trim()) return [];
  return splitTopLevel(params).map(simpleTypeOf);
}

/** 参数片段 → 简单类型名：去注解/final/泛型/参数名，数组与可变参数归一为 `[]` 后缀。 */
function simpleTypeOf(part: string): string {
  let t = (part || '').replace(ANNOTATION_RE, ' ').trim();
  t = t.replace(/\bfinal\s+/, '').trim();
  const lt = t.indexOf('<');
  if (lt >= 0) t = t.slice(0, lt);
  const tokens = t.split(/\s+/).filter(Boolean);
  let type = tokens[0] || '';
  // C 风格数组声明：int a[]
  if (tokens.slice(1).some((token) => /^\[\s*\]$/.test(token))) type += '[]';
  return type.replace(/\.\.\./g, '[]');
}

/** 类型名归一：去包前缀（取末段）、去空白。 */
function normalizeTypeName(typeName: string): string {
  const t = (typeName || '').replace(/\s+/g, '');
  if (!t) return '';
  const segs = t.split('.');
  return segs[segs.length - 1] || t;
}

/** 同参数个数声明的基础分；逐位简单类型名一致各 +1 */
const BASE_DECLARATION_SCORE = 2;

/** 候选声明打分：-1 不参与（参数个数不一致），基础分起步，逐位类型一致 +1。 */
function scoreDeclaration(actual: string[], expected: string[]): number {
  if (actual.length !== expected.length) return -1;
  let score = BASE_DECLARATION_SCORE;
  for (let k = 0; k < actual.length; k += 1) {
    if (normalizeTypeName(actual[k]) === normalizeTypeName(expected[k])) score += 1;
  }
  return score;
}

/**
 * 在源码文本中定位方法定义行（1 基行号；未命中返回 0）。
 * 只认定义形态的声明（见文件头）。
 * 无 paramTypes：取第一个定义形态的声明。
 * 有 paramTypes：在全部同名声明中选参数个数一致且逐位简单类型名最吻合的一个；
 * 没有任何声明参数个数一致时返回 0（不猜到别的重载上）。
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
  let sameArityCount = 0;
  for (let i = Math.max(0, afterLine); i < lines.length; i += 1) {
    const line = lines[i];
    let from = 0;
    for (;;) {
      const idx = line.indexOf(needle, from);
      if (idx < 0) break;
      from = idx + 1;
      const prev = idx > 0 ? line[idx - 1] : '';
      // 词边界，且前面不是 `.`（obj.m( 是调用点）
      if (/[\w$]/.test(prev) || prev === '.') continue;
      const declaration = readDeclaration(lines, i, idx, methodName);
      if (!declaration) continue;
      const lineNo = i + 1;
      if (!expected) return lineNo;
      const score = scoreDeclaration(declaration.paramTypes, expected);
      if (score < 0) continue;
      sameArityCount += 1;
      if (score > bestScore) {
        bestScore = score;
        bestLine = lineNo;
      }
    }
  }
  // 参数类型逐位都对不上：同参数个数的声明只有一个时可以认（描述符与源码的类型名
  // 写法可能有正当差异，如内部类 Outer$Inner / Outer.Inner）；多个时是歧义，不取第一个
  if (bestScore === BASE_DECLARATION_SCORE && sameArityCount > 1) return 0;
  return bestLine;
}

/**
 * 源码中 `methodName(` 的第一处同名出现（1 基行号；调用点、定义行都算），
 * 用于「主高亮之后找调用点」这类纯文本锚定。afterLine 之前的行不参与。
 */
export function findMethodOccurrenceLine(code: string, methodName: string, afterLine = 0): number {
  if (!methodName || !code) return 0;
  const needle = `${methodName}(`;
  const lines = code.split('\n');
  for (let i = Math.max(0, afterLine); i < lines.length; i += 1) {
    let from = 0;
    for (;;) {
      const idx = lines[i].indexOf(needle, from);
      if (idx < 0) break;
      from = idx + 1;
      const prev = idx > 0 ? lines[i][idx - 1] : '';
      // 词边界：排除 someError( 这类后缀撞名
      if (!/[\w$]/.test(prev)) return i + 1;
    }
  }
  return 0;
}

/**
 * 链节点键 → 类与方法：JVM 逻辑签名 `a.b.C.m(Lx;)V`，或 `path/to/C.java#m`、`path/C.php#f`。
 * 构造器 `<init>` 归一为 undefined（声明行就是类名）。
 */
export function parseNodeKey(key: string): { className: string; methodName?: string } | null {
  const raw = (key || '').trim();
  if (!raw) return null;
  const hash = raw.indexOf('#');
  if (hash >= 0) {
    return {
      className: raw.slice(0, hash),
      methodName: raw.slice(hash + 1).trim() || undefined,
    };
  }
  const open = raw.indexOf('(');
  const head = open >= 0 ? raw.slice(0, open) : raw;
  const lastDot = head.lastIndexOf('.');
  if (lastDot <= 0 || open < 0) return null;
  const method = head.slice(lastDot + 1);
  return {
    className: head.slice(0, lastDot),
    methodName: !method || method === '<init>' ? undefined : method,
  };
}

export type MethodBlock = { startLine: number; endLine: number; text: string };

/**
 * /api/code-inspect/file-content 的调用点定位元数据（后端 CallSiteLineLocator 产出）。
 * EXACT：接收者类型匹配；NAME_ONLY：仅方法名与实参个数匹配，接收者类型未证实。
 */
export type CallSiteMatch = 'EXACT' | 'NAME_ONLY';

/** 调用点未定位时的如实提示依据：方法内同名但实参个数不同的调用 */
export type CallSiteNearMiss = { line: number; argCount: number };

export type SourceLocateMeta = {
  callSiteLine: number;
  callSiteMatch: CallSiteMatch | null;
  /** 未定位且同名同实参个数的调用有多处：候选行号（升序） */
  callSiteCandidates: number[];
  /** 未定位：调用方方法自身的文本不是合法 Java（反编译产物），无法解析调用表达式 */
  callSiteParseFailed: boolean;
  callSiteNearMisses: CallSiteNearMiss[];
  decompiled: boolean;
};

export const emptyLocateMeta = (decompiled = false): SourceLocateMeta => ({
  callSiteLine: 0,
  callSiteMatch: null,
  callSiteCandidates: [],
  callSiteParseFailed: false,
  callSiteNearMisses: [],
  decompiled,
});

const metaOf = (data: unknown): Record<string, unknown> => (data ?? {}) as Record<string, unknown>;

const positiveInt = (value: unknown): number | null => {
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : null;
};

/** 接口返回的 callSiteMatch / callSiteCandidates / callSiteParseFailed / callSiteNearMisses 宽松解析（旧后端不返回时为空）。 */
export function parseLocateMeta(
  data: unknown
): Pick<SourceLocateMeta, 'callSiteMatch' | 'callSiteCandidates' | 'callSiteParseFailed' | 'callSiteNearMisses'> {
  const raw = metaOf(data);
  const callSiteMatch = raw.callSiteMatch === 'EXACT' || raw.callSiteMatch === 'NAME_ONLY' ? raw.callSiteMatch : null;
  const nearMisses: CallSiteNearMiss[] = [];
  if (Array.isArray(raw.callSiteNearMisses)) {
    for (const item of raw.callSiteNearMisses.slice(0, 5)) {
      const line = positiveInt((item as { line?: unknown })?.line);
      const argCount = Number((item as { argCount?: unknown })?.argCount);
      if (line != null && Number.isInteger(argCount)) nearMisses.push({ line, argCount });
    }
  }
  const callSiteCandidates: number[] = [];
  if (Array.isArray(raw.callSiteCandidates)) {
    for (const item of raw.callSiteCandidates.slice(0, 10)) {
      const line = positiveInt(item);
      if (line != null) callSiteCandidates.push(line);
    }
  }
  return {
    callSiteMatch,
    callSiteCandidates,
    callSiteParseFailed: raw.callSiteParseFailed === true,
    callSiteNearMisses: nearMisses,
  };
}

/** 代码面板标题栏的定位提示 */
export type LocateNotice = {
  kind: 'method-not-found' | 'abstract-declaration' | 'call-site' | 'evidence';
  tone: 'info' | 'warning';
  text: string;
};

const escapeRegExp = (value: string): string => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * 调用点定位结果 → 提示。定位到且接收者类型匹配时返回 null（不打扰）；
 * 未定位时按后端给出的原因如实说明，不落到别处。
 */
export function describeCallSiteNotice(
  callSiteLine: number,
  meta: SourceLocateMeta | null,
  expectedArgCount: number | null
): LocateNotice | null {
  if (callSiteLine > 0) {
    return meta?.callSiteMatch === 'NAME_ONLY'
      ? { kind: 'call-site', tone: 'info', text: '调用点按方法名与实参个数匹配，接收者类型未证实' }
      : null;
  }
  if (meta?.callSiteParseFailed) {
    return {
      kind: 'call-site',
      tone: 'warning',
      text: '调用点未定位：该方法的反编译文本不是合法 Java，无法解析出调用表达式',
    };
  }
  const candidates = meta?.callSiteCandidates ?? [];
  if (candidates.length > 1) {
    return {
      kind: 'call-site',
      tone: 'warning',
      text: `未定位到调用点：本方法内有 ${candidates.length} 处同名调用（第 ${candidates.join('、')} 行），无法确定是哪一处`,
    };
  }
  const nearMisses = meta?.callSiteNearMisses ?? [];
  if (nearMisses.length > 0) {
    const counts = [...new Set(nearMisses.map((item) => item.argCount))]
      .sort((left, right) => left - right)
      .join(' / ');
    return {
      kind: 'call-site',
      tone: 'warning',
      text: `未定位到调用点：本方法内有同名调用 ${nearMisses.length} 处（${counts} 个实参），与调用图记录的 ${expectedArgCount ?? '?'} 个形参不一致`,
    };
  }
  return { kind: 'call-site', tone: 'info', text: '未定位到调用点（本方法内没有匹配的调用表达式）' };
}

/**
 * 漏洞行号的口径（页头 / 左栏角标）：扫描记录的行号是原始源码行，
 * 仅 class 制品的项目在代码面板里看到的是反编译文本，两者没有逐行映射。
 * - 已在该类反编译文本里定位到调用点：展示调用点行，并写明两个行号各自的含义；
 * - 还没定位到：行号照旧展示扫描记录值，但标明它与当前文本不逐行对应。
 */
export type DefectLineNote = {
  /** 展示用的行号 */
  displayLine: number;
  /** decompiled：反编译文本行；scan：扫描记录行号 */
  source: 'decompiled' | 'scan';
  /** 行号的可见短标签 */
  label: string;
  /** 悬停说明 */
  note: string;
};

export function describeDefectLine(
  scanLine: number,
  callSiteLine: number | null | undefined,
  decompiled: boolean
): DefectLineNote | null {
  const anchor = typeof callSiteLine === 'number' && callSiteLine > 0 ? callSiteLine : 0;
  if (anchor > 0) {
    const recorded = scanLine > 0 && scanLine !== anchor
      ? `；扫描记录行号 L${scanLine} 是原始源码行，两者不逐行对应`
      : '';
    return {
      displayLine: anchor,
      source: 'decompiled',
      label: '反编译文本行',
      note: `反编译文本行 L${anchor}（已与代码面板的高亮对齐）${recorded}`,
    };
  }
  if (decompiled && scanLine > 0) {
    return {
      displayLine: scanLine,
      source: 'scan',
      label: '扫描行号',
      note: `扫描记录行号 L${scanLine} 是原始源码行；代码面板展示的是反编译文本，两者不逐行对应（尚未定位到对应的文本行）`,
    };
  }
  return null;
}

/** 方法体 `{` 对应的闭合 `}` 所在行（扫描器已消费 `{`）；未闭合时退回起始行。 */
function closeLineOf(scanner: CodeScanner, openLine: number): number {
  let depth = 1;
  for (let c = scanner.next(); c; c = scanner.next()) {
    if (c.ch === '{') depth += 1;
    else if (c.ch === '}') {
      depth -= 1;
      if (depth === 0) return c.line;
    }
  }
  return openLine;
}

/**
 * 取 defLine 处方法声明的范围：从声明行到方法体闭合 `}`（抽象/接口方法到 `;`）。
 * 行号 1 基且含两端；defLine 不是方法声明起始行时返回 null。
 */
export function extractMethodBlock(code: string, defLine: number): MethodBlock | null {
  if (!code || defLine <= 0) return null;
  const lines = code.split('\n');
  if (defLine > lines.length) return null;
  const scanner = new CodeScanner(
    lines,
    defLine,
    0,
    Math.min(lines.length, defLine - 1 + MAX_BLOCK_SCAN_LINES)
  );
  let depth = 0;
  let sawParams = false;
  let endLine = 0;
  for (let c = scanner.next(); c; c = scanner.next()) {
    if (c.ch === '(') {
      depth += 1;
      sawParams = true;
      continue;
    }
    if (c.ch === ')') {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth > 0) continue;
    if (!sawParams) {
      // 声明起始行之前不应出现语句/块边界（defLine 指向方法体内部时不算声明）
      if (c.ch === ';' || c.ch === '{' || c.ch === '}' || c.ch === '=' || c.ch === '.') return null;
      continue;
    }
    if (c.ch === ';') {
      endLine = c.line;
      break;
    }
    if (c.ch === '{') {
      endLine = closeLineOf(scanner, c.line);
      break;
    }
  }
  if (endLine <= 0) return null;
  return { startLine: defLine, endLine, text: lines.slice(defLine - 1, endLine).join('\n') };
}

/** 类型声明所在行（class / interface / enum / record / @interface，1 基行号；未命中返回 0）。 */
export function findTypeDeclarationLine(code: string, typeName: string): number {
  if (!code || !typeName) return 0;
  const leaf = typeName.split(/[./]/).pop() || typeName;
  // 内部类 `Outer$Inner`：反编译文本里多以嵌套 `class Inner` 出现
  const simple = (leaf.split('$').pop() || leaf).replace(/\.(java|class|kt)$/, '');
  if (!simple) return 0;
  const pattern = new RegExp(
    String.raw`^\s*(?:@[\w$.]+(?:\([^)]*\))?\s+)*(?:(?:public|protected|private|static|final|abstract)\s+)*(?:class|interface|enum|record|@interface)\s+${escapeRegExp(simple)}\b`
  );
  const lines = code.split('\n');
  for (let i = 0; i < lines.length; i += 1) {
    if (pattern.test(lines[i])) return i + 1;
  }
  return 0;
}
