/**
 * 大文件代码块的可视区语法着色：按固定行块用 refractor（与 CodeBlock 同源引擎）tokenize，
 * 产出逐行 span 纯数据（text + token 类型栈），组件层按主题 token 样式渲染。
 * 单次只处理一个块（约百行），滚动跨块时重新 tokenize；跨块边界的多行 token
 * （如块注释）允许少量着色误差，换取大文件下的流畅滚动。
 */
export type HighlightSpan = {
  text: string;
  /** 由外到内的 token 类型（refractor className 去掉 token 前缀），如 ['comment'] */
  types: string[];
};
export type HighlightLine = HighlightSpan[];

/** 单个着色块的行数：覆盖可视区 + overscan，滚动时按块粒度复用 */
export const HIGHLIGHT_CHUNK_LINES = 100;

type RefractorModule = typeof import('refractor');
let refractorLoader: Promise<RefractorModule> | null = null;
const loadRefractor = (): Promise<RefractorModule> => {
  // refractor 体积大（含全量语法），与 CodeBlockHighlighter 一样按需加载
  if (!refractorLoader) {
    refractorLoader = import('refractor');
  }
  return refractorLoader;
};

type HastNode = {
  type: string;
  tagName?: string;
  properties?: { className?: string[] };
  children?: HastNode[];
  value?: string;
};

export async function highlightChunk(
  code: string,
  language: string,
  cancelSignal?: { cancelled: boolean }
): Promise<HighlightLine[]> {
  if (!code) return [];
  let highlight: (value: string, language: string) => { children: HastNode[] };
  try {
    const mod = await loadRefractor();
    highlight = mod.refractor.highlight;
  } catch {
    return [];
  }
  if (cancelSignal?.cancelled) return [];
  let tree: { children: HastNode[] };
  try {
    tree = highlight(code, language);
  } catch {
    // 未注册语言等：回退纯文本
    return [];
  }
  const lines: HighlightLine[] = [[]];
  const walk = (node: HastNode, types: string[]) => {
    if (node.type === 'text') {
      const parts = String(node.value ?? '').split('\n');
      parts.forEach((part, idx) => {
        if (idx > 0) lines.push([]);
        if (!part.length) return;
        const line = lines[lines.length - 1];
        const prev = line[line.length - 1];
        if (prev && prev.types.length === types.length && prev.types.join('\u0000') === types.join('\u0000')) {
          prev.text += part;
        } else {
          line.push({ text: part, types: [...types] });
        }
      });
      return;
    }
    if (node.type !== 'element') return;
    const classes = node.properties?.className || [];
    const tokenType = classes.find((cls) => cls !== 'token');
    const nextTypes = tokenType ? [...types, tokenType] : types;
    (node.children || []).forEach((child) => walk(child, nextTypes));
  };
  (tree.children || []).forEach((child) => walk(child, []));
  if (cancelSignal?.cancelled) return [];
  return lines;
}
