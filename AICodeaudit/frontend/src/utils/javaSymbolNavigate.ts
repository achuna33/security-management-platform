/** Java 反编译/源码中的标识符解析，用于「跳转到定义」 */

const JAVA_KEYWORDS = new Set([
  'abstract', 'assert', 'boolean', 'break', 'byte', 'case', 'catch', 'char',
  'class', 'const', 'continue', 'default', 'do', 'double', 'else', 'enum',
  'extends', 'final', 'finally', 'float', 'for', 'goto', 'if', 'implements',
  'import', 'instanceof', 'int', 'interface', 'long', 'native', 'new', 'package',
  'private', 'protected', 'public', 'return', 'short', 'static', 'strictfp',
  'super', 'switch', 'synchronized', 'this', 'throw', 'throws', 'transient',
  'try', 'void', 'volatile', 'while', 'true', 'false', 'null', 'var', 'record',
  'sealed', 'permits', 'yield', 'when',
]);

const IDENT_CHAR = /[A-Za-z0-9_$]/;

export type NavigateTarget =
  | { kind: 'same-file-method'; methodName: string }
  | { kind: 'class'; className: string }
  | { kind: 'class-method'; className: string; methodName: string };

export type IdentifierHit = {
  name: string;
  start: number;
  end: number;
};

export function findMethodLineInCode(
  code: string,
  methodName: string,
  afterLine = 0
): number {
  if (!methodName || !code) return 0;
  // 词边界匹配且排除成员访问（xxx.a()）：朴素 `${name}(` 子串在混淆短名（a/b/c）
  // 下会误命中 data(、parseObject( 等；定义形态（如 `public String a(...)`）不受影响
  const escaped = methodName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(`(?:^|[^\\w$.])${escaped}\\s*\\(`);
  const lines = code.split('\n');
  for (let i = afterLine; i < lines.length; i++) {
    if (pattern.test(lines[i])) {
      return i + 1;
    }
  }
  return 0;
}

export function getIdentifierAtOffset(code: string, offset: number): IdentifierHit | null {
  if (!code || offset < 0 || offset > code.length) return null;
  let pos = Math.min(offset, code.length - 1);
  if (pos < 0) return null;
  // 若落在标识符边界右侧空白，向左找
  if (!IDENT_CHAR.test(code[pos] || '') && pos > 0 && IDENT_CHAR.test(code[pos - 1] || '')) {
    pos -= 1;
  }
  if (!IDENT_CHAR.test(code[pos] || '')) return null;

  let start = pos;
  let end = pos + 1;
  while (start > 0 && IDENT_CHAR.test(code[start - 1]!)) start -= 1;
  while (end < code.length && IDENT_CHAR.test(code[end]!)) end += 1;

  const name = code.slice(start, end);
  if (!name || JAVA_KEYWORDS.has(name)) return null;
  return { name, start, end };
}

/** 从鼠标坐标得到源码中的字符 offset（相对 code 全文） */
export function offsetFromPoint(
  container: HTMLElement,
  clientX: number,
  clientY: number,
  sourceCode?: string
): number | null {
  const doc = document as Document & {
    caretPositionFromPoint?: (x: number, y: number) => { offsetNode: Node; offset: number } | null;
    caretRangeFromPoint?: (x: number, y: number) => Range | null;
  };

  let node: Node | null = null;
  let offsetInNode = 0;

  if (typeof doc.caretPositionFromPoint === 'function') {
    const pos = doc.caretPositionFromPoint(clientX, clientY);
    if (!pos) return null;
    node = pos.offsetNode;
    offsetInNode = pos.offset;
  } else if (typeof doc.caretRangeFromPoint === 'function') {
    const range = doc.caretRangeFromPoint(clientX, clientY);
    if (!range) return null;
    node = range.startContainer;
    offsetInNode = range.startOffset;
  } else {
    return null;
  }

  if (!container.contains(node)) return null;
  if (isLineNumberRelated(node, container)) return null;

  // wrapLines 时按「行」对齐源码，避免 DOM 缺 \\n 导致 offset 错位
  if (sourceCode) {
    const lineEl = findCodeLineElement(node, container);
    if (lineEl) {
      const lineNumber = resolveLineNumber(lineEl, container);
      if (lineNumber > 0) {
        const col = columnInLineElement(lineEl, node, offsetInNode);
        return offsetAtLineColumn(sourceCode, lineNumber, col);
      }
    }
  }

  const pre = container.querySelector('pre') || container;
  const walker = document.createTreeWalker(pre, NodeFilter.SHOW_TEXT);
  let total = 0;
  let textNode: Node | null = walker.nextNode();
  while (textNode) {
    if (isLineNumberRelated(textNode, container)) {
      textNode = walker.nextNode();
      continue;
    }
    const len = textNode.textContent?.length ?? 0;
    if (textNode === node) {
      return total + offsetInNode;
    }
    total += len;
    textNode = walker.nextNode();
  }
  return null;
}

function isLineNumberRelated(node: Node, container: HTMLElement): boolean {
  let el: Element | null =
    node.nodeType === Node.TEXT_NODE ? (node.parentElement as Element | null) : (node as Element);
  while (el && el !== container) {
    const cls = typeof el.className === 'string' ? el.className : '';
    if (
      cls.includes('linenumber') ||
      cls.includes('line-number') ||
      cls.includes('react-syntax-highlighter-line-number')
    ) {
      return true;
    }
    el = el.parentElement;
  }
  return false;
}

function findCodeLineElement(node: Node, container: HTMLElement): HTMLElement | null {
  let el: Element | null =
    node.nodeType === Node.TEXT_NODE ? (node.parentElement as Element | null) : (node as Element);
  while (el && el !== container) {
    if (el.getAttribute?.('data-line-highlight') != null || el.tagName === 'SPAN') {
      // react-syntax-highlighter wrapLines: each line is a span with display:block (often)
      const style = (el as HTMLElement).style;
      if (style?.display === 'block' || el.hasAttribute('data-line-highlight')) {
        return el as HTMLElement;
      }
    }
    el = el.parentElement;
  }
  // fallback: closest span that has a linenumber sibling
  el = node.nodeType === Node.TEXT_NODE ? (node.parentElement as Element | null) : (node as Element);
  while (el && el !== container) {
    const parent = el.parentElement;
    if (parent) {
      const hasLineNum = Array.from(parent.children).some((c) => {
        const cls = typeof c.className === 'string' ? c.className : '';
        return cls.includes('linenumber') || cls.includes('line-number');
      });
      if (hasLineNum && el !== parent) {
        // 行内容通常是 linenumber 后的兄弟；取包含当前节点的那一层
        return el as HTMLElement;
      }
    }
    el = parent;
  }
  return null;
}

function resolveLineNumber(lineEl: HTMLElement, container: HTMLElement): number {
  const dataLine = lineEl.getAttribute('data-line-number');
  if (dataLine) {
    const n = parseInt(dataLine, 10);
    if (n > 0) return n;
  }
  // 同行的行号 span
  const parent = lineEl.parentElement;
  if (parent) {
    for (const child of Array.from(parent.children)) {
      const cls = typeof (child as HTMLElement).className === 'string' ? (child as HTMLElement).className : '';
      if (cls.includes('linenumber') || cls.includes('line-number')) {
        const n = parseInt((child.textContent || '').trim(), 10);
        if (n > 0) return n;
      }
    }
  }
  // 统计 container 内 display:block 行
  const pre = container.querySelector('pre') || container;
  const blocks = Array.from(pre.querySelectorAll('span')).filter((s) => {
    const style = (s as HTMLElement).style;
    return style.display === 'block' || s.hasAttribute('data-line-highlight');
  });
  const idx = blocks.indexOf(lineEl);
  if (idx >= 0) return idx + 1;
  return 0;
}

function columnInLineElement(
  lineEl: HTMLElement,
  targetNode: Node,
  offsetInNode: number
): number {
  const walker = document.createTreeWalker(lineEl, NodeFilter.SHOW_TEXT);
  let col = 0;
  let textNode: Node | null = walker.nextNode();
  while (textNode) {
    if (isLineNumberRelated(textNode, lineEl)) {
      textNode = walker.nextNode();
      continue;
    }
    const len = textNode.textContent?.length ?? 0;
    if (textNode === targetNode) {
      return col + offsetInNode;
    }
    col += len;
    textNode = walker.nextNode();
  }
  return col;
}

function offsetAtLineColumn(sourceCode: string, lineNumber: number, column: number): number {
  const lines = sourceCode.split('\n');
  let offset = 0;
  for (let i = 0; i < lineNumber - 1 && i < lines.length; i++) {
    offset += lines[i]!.length + 1;
  }
  const lineLen = lines[lineNumber - 1]?.length ?? 0;
  return offset + Math.max(0, Math.min(column, lineLen));
}

function parseImportsAndPackage(code: string): {
  packageName: string;
  imports: Map<string, string>;
  starImports: string[];
} {
  const imports = new Map<string, string>();
  const starImports: string[] = [];
  let packageName = '';
  const lines = code.split('\n');
  for (const line of lines) {
    const pkg = line.match(/^\s*package\s+([\w.]+)\s*;/);
    if (pkg) {
      packageName = pkg[1]!;
      continue;
    }
    const star = line.match(/^\s*import\s+([\w.]+)\.\*\s*;/);
    if (star) {
      starImports.push(star[1]!);
      continue;
    }
    const imp = line.match(/^\s*import\s+(?:static\s+)?([\w.]+)\s*;/);
    if (imp) {
      const fqn = imp[1]!;
      const simple = fqn.split('.').pop()!;
      imports.set(simple, fqn);
    }
  }
  return { packageName, imports, starImports };
}

function resolveSimpleTypeName(
  simple: string,
  imports: Map<string, string>,
  packageName: string
): string {
  if (simple.includes('.')) return simple;
  const fromImport = imports.get(simple);
  if (fromImport) return fromImport;
  if (packageName) return `${packageName}.${simple}`;
  return simple;
}

function lineIndexAtOffset(code: string, offset: number): number {
  let line = 0;
  for (let i = 0; i < offset && i < code.length; i++) {
    if (code[i] === '\n') line += 1;
  }
  return line;
}

function getLineBounds(code: string, lineIndex: number): { start: number; end: number; text: string } {
  const lines = code.split('\n');
  let start = 0;
  for (let i = 0; i < lineIndex && i < lines.length; i++) {
    start += lines[i]!.length + 1;
  }
  const text = lines[lineIndex] ?? '';
  return { start, end: start + text.length, text };
}

/** 判断标识符是否出现在本文件的方法定义位置（而非调用） */
function isMethodDefinitionSite(lineText: string, methodName: string, colInLine: number): boolean {
  const idx = lineText.indexOf(`${methodName}(`);
  if (idx < 0) return false;
  // 点击落在 methodName 上
  if (colInLine < idx || colInLine > idx + methodName.length) {
    // 允许点在名字任意处
    const nameStart = lineText.search(new RegExp(`\\b${escapeRegExp(methodName)}\\s*\\(`));
    if (nameStart < 0 || colInLine < nameStart || colInLine > nameStart + methodName.length) {
      return false;
    }
  }
  const before = lineText.slice(0, Math.max(0, lineText.indexOf(methodName))).trim();
  // 调用侧常见：xxx.method( 或 仅 method( 作为语句开头
  if (/\.\s*$/.test(lineText.slice(0, lineText.indexOf(methodName)))) return false;
  // 定义侧：有修饰符/返回类型
  if (
    /\b(public|protected|private|static|final|synchronized|native|default|abstract)\b/.test(before) ||
    /\b([\w.$]+(?:\s*<[^>]+>)?)\s*$/.test(before)
  ) {
    // 排除 return foo( / if (foo(
    if (/^\s*(return|if|while|for|switch|catch|throw|new)\b/.test(before)) return false;
    return true;
  }
  return false;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** 在标识符前是否有 `.`（方法调用或成员访问） */
function receiverBefore(
  code: string,
  identStart: number
): { receiver: string; isCall: boolean } | null {
  let i = identStart - 1;
  while (i >= 0 && /\s/.test(code[i]!)) i -= 1;
  if (i < 0 || code[i] !== '.') return null;
  let j = i - 1;
  while (j >= 0 && /\s/.test(code[j]!)) j -= 1;
  if (j < 0 || !IDENT_CHAR.test(code[j]!)) return null;
  let end = j + 1;
  let start = j;
  while (start > 0 && IDENT_CHAR.test(code[start - 1]!)) start -= 1;
  const receiver = code.slice(start, end);
  if (JAVA_KEYWORDS.has(receiver)) return null;

  let k = identStart;
  while (k < code.length && IDENT_CHAR.test(code[k]!)) k += 1;
  while (k < code.length && /\s/.test(code[k]!)) k += 1;
  const isCall = code[k] === '(';
  return { receiver, isCall };
}

/** 标识符后是否紧跟 `(`（方法调用或定义） */
function isFollowedByParen(code: string, identEnd: number): boolean {
  let k = identEnd;
  while (k < code.length && /\s/.test(code[k]!)) k += 1;
  return code[k] === '(';
}

/**
 * 从源码中推断变量/字段的声明类型（简单扫描，适合反编译代码）
 */
function inferVariableType(code: string, varName: string): string | null {
  if (!varName || JAVA_KEYWORDS.has(varName)) return null;
  // 字段 / 局部：Type name;  Type name = ; Type name(
  const patterns = [
    new RegExp(
      `(?:^|[\\s(,;{])((?:[A-Z][\\w$]*(?:\\.[A-Z][\\w$]*)*)(?:\\s*<[^;{}]+>)?)\\s+${escapeRegExp(varName)}\\s*[=;,)\\[]`,
      'm'
    ),
    new RegExp(
      `(?:^|[\\s(,;{])((?:[A-Z][\\w$]*(?:\\.[A-Z][\\w$]*)*)(?:\\s*<[^;{}]+>)?)\\s+${escapeRegExp(varName)}\\s*\\(`,
      'm'
    ),
  ];
  for (const re of patterns) {
    const m = code.match(re);
    if (m?.[1]) {
      // 去掉泛型
      return m[1].replace(/\s*<[\s\S]*>$/, '').trim();
    }
  }
  return null;
}

function looksLikeTypeName(name: string): boolean {
  return /^[A-Z]/.test(name);
}

/**
 * 解析右键位置应跳转的目标
 */
export function resolveNavigateTarget(
  code: string,
  offset: number,
  _currentFqcn?: string | null
): NavigateTarget | null {
  const hit = getIdentifierAtOffset(code, offset);
  if (!hit) return null;

  const { packageName, imports } = parseImportsAndPackage(code);
  const lineIdx = lineIndexAtOffset(code, offset);
  const { start: lineStart, text: lineText } = getLineBounds(code, lineIdx);
  const colInLine = hit.start - lineStart;

  const recv = receiverBefore(code, hit.start);
  const followedByParen = isFollowedByParen(code, hit.end);

  // 1) receiver.method( → 跨文件方法
  if (recv?.isCall || (recv && followedByParen)) {
    const methodName = hit.name;
    // Type.staticMethod 或 var.method
    let typeName: string | null = null;
    if (looksLikeTypeName(recv.receiver)) {
      typeName = resolveSimpleTypeName(recv.receiver, imports, packageName);
    } else {
      const inferred = inferVariableType(code, recv.receiver);
      if (inferred) {
        typeName = resolveSimpleTypeName(inferred, imports, packageName);
      }
    }
    if (typeName) {
      return { kind: 'class-method', className: typeName, methodName };
    }
    // 推断失败：若本文件有同名方法定义则本文件跳转
    if (findMethodLineInCode(code, methodName) > 0) {
      return { kind: 'same-file-method', methodName };
    }
    return null;
  }

  // 2) 本文件方法定义
  if (followedByParen && isMethodDefinitionSite(lineText, hit.name, colInLine)) {
    return { kind: 'same-file-method', methodName: hit.name };
  }

  // 3) 本文件内方法名（定义行上的名字，或仅本文件存在的方法）
  if (followedByParen) {
    // 可能是本类方法调用 this.foo 已在上面处理；无 receiver 的 foo( → 本文件
    if (findMethodLineInCode(code, hit.name) > 0) {
      return { kind: 'same-file-method', methodName: hit.name };
    }
  }

  // 4) 类型引用
  if (looksLikeTypeName(hit.name) || imports.has(hit.name)) {
    // import 行上的完整路径末段
    const importLine = lineText.match(/^\s*import\s+(?:static\s+)?([\w.]+)\s*;/);
    if (importLine) {
      return { kind: 'class', className: importLine[1]! };
    }
    const className = resolveSimpleTypeName(hit.name, imports, packageName);
    return { kind: 'class', className };
  }

  // 5) 小写标识符但像字段类型旁的类名已处理；其余尝试本文件方法
  if (findMethodLineInCode(code, hit.name) > 0) {
    return { kind: 'same-file-method', methodName: hit.name };
  }

  return null;
}
