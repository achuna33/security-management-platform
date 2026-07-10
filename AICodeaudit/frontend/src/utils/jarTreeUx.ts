/** JAR 目录树 UX 工具：搜索过滤、路径展开、状态持久化 */

export interface JarTreeNode {
  name: string;
  path?: string;
  key?: string;
  isDirectory?: boolean;
  children?: JarTreeNode[];
  size?: number;
  type?: string;
}

export interface JarTreePersistedState {
  expandedKeys: string[];
  selectedFile?: string | null;
}

export function getNodeKey(node: JarTreeNode): string {
  return node.key || node.path || node.name;
}

export function isDirectoryNode(node: JarTreeNode): boolean {
  return !!(
    node.isDirectory ||
    node.type === 'directory' ||
    (Array.isArray(node.children) && node.children.length > 0)
  );
}

/** 路径各层祖先 key（不含自身） */
export function collectAncestorKeys(path: string): string[] {
  const parts = path.split('/').filter(Boolean);
  if (parts.length <= 1) return [];
  const keys: string[] = [];
  for (let i = 1; i < parts.length; i++) {
    keys.push(parts.slice(0, i).join('/'));
  }
  return keys;
}

export function collectAllDirectoryKeys(nodes: JarTreeNode[]): string[] {
  const keys: string[] = [];
  const walk = (list: JarTreeNode[]) => {
    for (const node of list) {
      if (isDirectoryNode(node)) {
        const key = getNodeKey(node);
        if (key) keys.push(key);
        if (node.children?.length) walk(node.children);
      }
    }
  };
  walk(nodes);
  return keys;
}

/** 按关键字过滤树，保留匹配节点及其祖先 */
export function filterJarNodesByKeyword(nodes: JarTreeNode[], keyword: string): JarTreeNode[] {
  const kw = keyword.trim().toLowerCase();
  if (!kw) return nodes;

  const filterList = (list: JarTreeNode[]): JarTreeNode[] => {
    const result: JarTreeNode[] = [];
    for (const node of list) {
      const key = getNodeKey(node);
      const selfMatch =
        node.name.toLowerCase().includes(kw) || key.toLowerCase().includes(kw);

      if (isDirectoryNode(node) && node.children?.length) {
        const filteredChildren = filterList(node.children);
        if (filteredChildren.length > 0 || selfMatch) {
          result.push({
            ...node,
            children: filteredChildren.length > 0 ? filteredChildren : node.children,
          });
        }
      } else if (selfMatch) {
        result.push({ ...node });
      }
    }
    return result;
  };

  return filterList(nodes);
}

export function findNodeByPath(nodes: JarTreeNode[], path: string): JarTreeNode | null {
  for (const node of nodes) {
    const key = getNodeKey(node);
    if (key === path) return node;
    if (node.children?.length) {
      const found = findNodeByPath(node.children, path);
      if (found) return found;
    }
  }
  return null;
}

export function getStorageKey(projectId: number | null, fileUuid: string | null): string {
  return `jar-tree-ux:v1:${projectId ?? 0}:${fileUuid ?? 'none'}`;
}

export function loadTreeState(storageKey: string): JarTreePersistedState | null {
  try {
    const raw = localStorage.getItem(storageKey);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as JarTreePersistedState;
    if (!parsed || !Array.isArray(parsed.expandedKeys)) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function saveTreeState(storageKey: string, state: JarTreePersistedState): void {
  try {
    localStorage.setItem(storageKey, JSON.stringify(state));
  } catch {
    // quota or private mode — ignore
  }
}

export function mergeExpandedKeys(...groups: string[][]): string[] {
  return [...new Set(groups.flat().filter(Boolean))];
}
