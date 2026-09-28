/**
 * 13-污点链画布：链处置 → 画布模型适配器（纯函数，可单测）。
 * 角色标注：首节点=SOURCE（用户可控入口）、尾节点=SINK、证据文件匹配节点=SANITIZER；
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

/** file#method 键 → 短类名.方法名；无 # 时按路径段取末段。 */
export function nodeLabelOf(key: string): string {
  const raw = (key || '').trim();
  if (!raw) return '(空)';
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
    // 单节点链：SAST 深度 0 路径仅含 sink 方法本身——标 SINK（不假装有入口）
    nodes[0].role = 'SINK';
  }
  if (nodes.length > 0) {
    nodes[0].entryType = chain.entryType ?? null;
  }

  return { nodes, fate, verdict, refuteReason: chain.refuteReason ?? null, cutIndex };
}

/** 角色展示元数据（颜色/图标/标签）。 */
export const TAINT_ROLE_META: Record<TaintRole, { label: string; color: string; tag: string }> = {
  SOURCE: { label: 'SOURCE 用户可控入口', color: '#1677ff', tag: '▲ SOURCE' },
  PROPAGATE: { label: '传播', color: '#8c96a4', tag: '→' },
  SANITIZER: { label: '净化点', color: '#fa8c16', tag: '⏹ SANITIZER' },
  SINK: { label: 'SINK 污点汇聚', color: '#f5222d', tag: '● SINK' },
};
