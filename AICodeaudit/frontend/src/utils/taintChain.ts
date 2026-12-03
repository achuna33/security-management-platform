/**
 * 13-污点链画布：链处置 → 画布模型适配器（纯函数，可单测）。
 * 角色标注：首节点=SOURCE（用户可控入口）、尾节点=SINK、证据文件匹配节点=SANITIZER；
 * 角色的展示文字与审计页节点列表同一套叫法（来源 / 跟踪 / 净化点 / 污点源），图标保留 ▲ ●。
 * 链命运：CONFIRMED=贯通 / REFUTED=截断（净化点后断开）/ 其他=待定。
 */

export type TaintRole = 'SOURCE' | 'PROPAGATE' | 'SANITIZER' | 'SINK';
export type ChainFate = 'FLOWING' | 'CUT' | 'PENDING';

export interface TaintNode {
  key: string;
  role: TaintRole;
  /** 短类名.方法名（从 file#method 键提取；提取失败原样） */
  label: string;
  /** SANITIZER 证据位置（file:line） */
  evidence?: string | null;
  /** 入口类型（SOURCE 附加说明） */
  entryType?: string | null;
}

export interface TaintChainModel {
  nodes: TaintNode[];
  fate: ChainFate;
  verdict: string | null;
  refuteReason?: string | null;
  /** 截断位置（CUT 时净化节点下标） */
  cutIndex: number | null;
}

/** JVM 逻辑签名（类.方法(描述符)）→ 参数个数；非 JVM 描述符形态返回 null。 */
export function jvmParamCountOf(key: string): number | null {
  const raw = (key || '').trim();
  const l = raw.indexOf('(');
  const r = raw.lastIndexOf(')');
  if (l < 0 || r <= l) return null;
  const desc = raw.slice(l + 1, r);
  if (!desc) return 0;
  let count = 0;
  let i = 0;
  while (i < desc.length) {
    const c = desc[i];
    if (c === 'L') {
      const semi = desc.indexOf(';', i);
      if (semi < 0) return null;
      i = semi + 1;
      count++;
    } else if ('ZBCDFIJS'.includes(c)) {
      i++;
      count++;
    } else if (c === '[') {
      i++;
    } else {
      return null;
    }
  }
  return count;
}

/** file#method / JVM 签名 / 路径 → 可读标签：类短名.方法名(参数数)。 */
export function nodeLabelOf(key: string): string {
  const raw = (key || '').trim();
  if (!raw) return '(空)';
  // TODO-131：JVM 逻辑签名形态（a.b.C.m(Lx/y;I)）优先——原先按 '/' 取末段会把
  // 标签截成参数描述符尾巴（"Map;)"），主链节点完全不可辨
  const paren = raw.indexOf('(');
  if (paren > 0) {
    const params = jvmParamCountOf(raw);
    if (params != null) {
      const parts = raw.slice(0, paren).split('.');
      if (parts.length >= 2) {
        return `${parts[parts.length - 2]}.${parts[parts.length - 1]}(${params}参)`;
      }
    }
  }
  const hash = raw.indexOf('#');
  let file = hash >= 0 ? raw.slice(0, hash) : raw;
  const method = hash >= 0 ? raw.slice(hash + 1) : null;
  // file 可能带路径：取末段（类名）；去扩展名
  const segs = file.split('/').filter(Boolean);
  let cls = segs.length ? segs[segs.length - 1] : file;
  cls = cls.replace(/\.(java|class|kt|go|php|js|ts)$/i, '');
  // 类名可能仍带包前缀（. 分隔）——取末段
  const dotSegs = cls.split('.');
  if (dotSegs.length > 1) cls = dotSegs[dotSegs.length - 1];
  if (method) return `${cls}.${method}`;
  return cls || raw;
}

/** 证据文件与节点键的文件段前缀匹配（宽松：末段类名一致即可命中）。 */
function evidenceMatchesNode(evidenceFile: string, nodeKey: string): boolean {
  const ef = (evidenceFile || '').trim().toLowerCase();
  if (!ef) return false;
  const nf = (nodeKey.split('#')[0] || nodeKey).trim().toLowerCase();
  if (!nf) return false;
  if (nf === ef || nf.endsWith(ef) || ef.endsWith(nf)) return true;
  // 末段类名比对（路径形态差异兜底）
  const last = (p: string) => {
    const seg = p.split('/').filter(Boolean).pop() ?? p;
    return seg.replace(/\.(java|class|kt|go|php|js|ts)$/i, '');
  };
  return last(ef) === last(nf) && last(ef).length > 0;
}

export function toTaintChainModel(chain: {
  nodeKeys?: string[] | null;
  verdict?: string | null;
  refuteReason?: string | null;
  evidenceRefs?: Array<{ file?: string | null; lineStart?: number | null }> | null;
  entryType?: string | null;
}): TaintChainModel {
  const keys = (chain.nodeKeys ?? []).filter((k) => (k || '').trim());
  const verdict = chain.verdict ?? null;
  const fate: ChainFate =
    verdict === 'CONFIRMED' ? 'FLOWING' : verdict === 'REFUTED' ? 'CUT' : 'PENDING';

  const nodes: TaintNode[] = keys.map((key, i) => {
    let role: TaintRole = 'PROPAGATE';
    if (i === 0) role = 'SOURCE';
    else if (i === keys.length - 1 && keys.length > 1) role = 'SINK';
    return { key, role, label: nodeLabelOf(key) };
  });

  // SANITIZER 标注：REFUTED 时用证据文件匹配节点（第一个命中；未命中则标尾前节点为兜底不作假——仅命中才标）
  let cutIndex: number | null = null;
  if (fate === 'CUT') {
    const refs = chain.evidenceRefs ?? [];
    for (const ref of refs) {
      const file = (ref?.file ?? '').trim();
      if (!file) continue;
      // 从后往前找（净化通常靠近 sink 侧）；不覆盖 SOURCE/SINK 角色，只改中间节点
      for (let i = nodes.length - 2; i >= 1; i--) {
        if (nodes[i].role === 'PROPAGATE' && evidenceMatchesNode(file, nodes[i].key)) {
          nodes[i].role = 'SANITIZER';
          nodes[i].evidence = ref.lineStart != null ? `${file.split('/').pop()}:${ref.lineStart}` : file.split('/').pop();
          cutIndex = i;
          break;
        }
      }
      if (cutIndex != null) break;
    }
    // 无命中证据：截断位置退化为最后一个中间节点（视觉仍断开，但不标 SANITIZER——不编造）
    if (cutIndex == null && nodes.length > 2) {
      cutIndex = nodes.length - 2;
    }
  }

  if (nodes.length === 1) {
    // 单节点链：SAST 深度 0 路径仅含 sink 方法本身——角色仍是 SINK（不假装有入口），
    // 展示文字由 taintNodeTag 标「命中项」，不叫「污点源」
    nodes[0].role = 'SINK';
  }
  if (nodes.length > 0) {
    nodes[0].entryType = chain.entryType ?? null;
  }

  return { nodes, fate, verdict, refuteReason: chain.refuteReason ?? null, cutIndex };
}

/** 角色展示元数据（颜色/图标/标签）：文字与审计页节点列表同一套叫法。 */
export const TAINT_ROLE_META: Record<TaintRole, { label: string; color: string; tag: string }> = {
  SOURCE: { label: '来源', color: '#1677ff', tag: '▲ 来源' },
  PROPAGATE: { label: '跟踪', color: '#8c96a4', tag: '→' },
  SANITIZER: { label: '净化点', color: '#fa8c16', tag: '⏹ 净化点' },
  SINK: { label: '污点源', color: '#f5222d', tag: '● 污点源' },
};

/** 单节点链（深度 0 路径）的唯一节点：既不是入口也不是汇聚点，标「命中项」。 */
export const SINGLE_NODE_TAG = '命中项';

/** 节点角标文字：单节点链标「命中项」，其余按角色（图标 + 中文）。 */
export function taintNodeTag(node: Pick<TaintNode, 'role'>, singleNode: boolean): string {
  return singleNode ? SINGLE_NODE_TAG : TAINT_ROLE_META[node.role].tag;
}
