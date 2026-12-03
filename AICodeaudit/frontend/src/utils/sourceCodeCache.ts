/**
 * 源码预览 LRU 缓存：减少缺陷切换 / 调用链跳转时的重复请求与大字符串驻留。
 * key 维度：projectId + className + methodName (+ calleeLogicalId)
 */

import type { SourceLocateMeta } from './methodLocation';

export type SourceCodeCacheEntry = {
  content: string;
  callSiteLine: number;
  /** 内容来自 .class 反编译时为 true：展示行号与字节码行号错位，行号锚定需退化为文本锚定 */
  decompiled: boolean;
  /** 调用点定位元数据（匹配级别 / 未定位时的同名调用）；未带 calleeLogicalId 的请求没有 */
  locateMeta?: SourceLocateMeta;
  charCount: number;
  lineCount: number;
  fetchedAt: number;
};

export type SourceCacheKeyParts = {
  projectId: string;
  className: string;
  methodName?: string;
  calleeLogicalId?: string;
  /** 归档内真实路径直读（C# 类名片段场景）：不同文件不得共用同 class 缓存 */
  entryName?: string;
  /** 调用方方法 logicalId（同名重载消歧）：同一调用方类/方法的不同重载，调用点结果不同 */
  callerLogicalId?: string;
};

const MAX_ENTRIES = 16;
/** 大文件同时保留上限，避免连续点开多个超大类后内存持续攀升 */
const MAX_LARGE_ENTRIES = 4;
const LARGE_CHAR_THRESHOLD = 120_000;
const LARGE_LINE_THRESHOLD = 1_500;

type LruNode = {
  key: string;
  entry: SourceCodeCacheEntry;
  prev: LruNode | null;
  next: LruNode | null;
};

const map = new Map<string, LruNode>();
let head: LruNode | null = null;
let tail: LruNode | null = null;

const countLines = (content: string): number => {
  if (!content) return 0;
  let count = 1;
  for (let i = 0; i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) count += 1;
  }
  return count;
};

const isLargeEntry = (entry: SourceCodeCacheEntry): boolean =>
  entry.charCount > LARGE_CHAR_THRESHOLD || entry.lineCount > LARGE_LINE_THRESHOLD;

export const buildSourceCacheKey = (parts: SourceCacheKeyParts): string => {
  const method = parts.methodName?.trim() || '';
  const callee = parts.calleeLogicalId?.trim() || '';
  const entry = parts.entryName?.trim() || '';
  const caller = parts.callerLogicalId?.trim() || '';
  return `${parts.projectId}\u0000${parts.className}\u0000${entry}\u0000${method}\u0000${callee}\u0000${caller}`;
};

export const buildClassCachePrefix = (projectId: string, className: string): string =>
  `${projectId}\u0000${className}\u0000`;

const detach = (node: LruNode) => {
  if (node.prev) node.prev.next = node.next;
  else head = node.next;
  if (node.next) node.next.prev = node.prev;
  else tail = node.prev;
  node.prev = null;
  node.next = null;
};

const attachHead = (node: LruNode) => {
  node.next = head;
  node.prev = null;
  if (head) head.prev = node;
  head = node;
  if (!tail) tail = node;
};

const touch = (node: LruNode) => {
  if (node === head) return;
  detach(node);
  attachHead(node);
};

const removeNode = (node: LruNode) => {
  detach(node);
  map.delete(node.key);
};

const countLargeEntries = (): number => {
  let count = 0;
  for (const node of map.values()) {
    if (isLargeEntry(node.entry)) count += 1;
  }
  return count;
};

const evictIfNeeded = (incoming: SourceCodeCacheEntry) => {
  while (map.size >= MAX_ENTRIES && tail) {
    removeNode(tail);
  }
  if (isLargeEntry(incoming)) {
    while (countLargeEntries() >= MAX_LARGE_ENTRIES && tail) {
      // 优先淘汰最久未用的大文件；若尾部不是大文件则继续往前找
      let victim: LruNode | null = tail;
      while (victim && !isLargeEntry(victim.entry)) {
        victim = victim.prev;
      }
      if (!victim) break;
      removeNode(victim);
    }
  }
};

export const getCachedSource = (key: string): SourceCodeCacheEntry | undefined => {
  const node = map.get(key);
  if (!node) return undefined;
  touch(node);
  return node.entry;
};

/** 同 class 已缓存内容（任意 method 维度命中即可复用正文） */
export const getCachedContentForClass = (
  projectId: string,
  className: string
): SourceCodeCacheEntry | undefined => {
  const prefix = buildClassCachePrefix(projectId, className);
  for (const [key, node] of map) {
    if (key.startsWith(prefix)) {
      touch(node);
      return node.entry;
    }
  }
  return undefined;
};

export const setCachedSource = (
  key: string,
  payload: { content: string; callSiteLine?: number; decompiled?: boolean; locateMeta?: SourceLocateMeta }
): SourceCodeCacheEntry => {
  const entry: SourceCodeCacheEntry = {
    content: payload.content,
    callSiteLine: payload.callSiteLine && payload.callSiteLine > 0 ? payload.callSiteLine : 0,
    decompiled: payload.decompiled === true,
    locateMeta: payload.locateMeta,
    charCount: payload.content.length,
    lineCount: countLines(payload.content),
    fetchedAt: Date.now(),
  };

  const existing = map.get(key);
  if (existing) {
    existing.entry = entry;
    touch(existing);
    return entry;
  }

  evictIfNeeded(entry);
  const node: LruNode = { key, entry, prev: null, next: null };
  map.set(key, node);
  attachHead(node);
  // 写入后可能因 MAX_ENTRIES 仍超额（极端并发），再收一遍
  while (map.size > MAX_ENTRIES && tail) {
    removeNode(tail);
  }
  return entry;
};

/** 测试 / 调试用 */
export const clearSourceCodeCache = () => {
  map.clear();
  head = null;
  tail = null;
};

export const getSourceCodeCacheStats = () => ({
  size: map.size,
  largeCount: countLargeEntries(),
  maxEntries: MAX_ENTRIES,
  maxLargeEntries: MAX_LARGE_ENTRIES,
});
