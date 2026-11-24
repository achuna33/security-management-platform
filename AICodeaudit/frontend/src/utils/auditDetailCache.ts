/**
 * 漏洞 AI 审计详情 LRU 缓存（前端内存整改 P2-D1，见《开发设计方案-前端大内容内存崩溃整改.md》§5.2）。
 *
 * 分页列表行已剥离 aiAuditResult/httpRequests 大字段（后端 /api/defects paged 模式），
 * 选中漏洞时经 GET /api/defects/{id}/audit-detail 按需拉取。此处按缺陷 id 维度做
 * LRU（范式同 utils/sourceCodeCache.ts）：来回切换漏洞不重复请求，同时限制大字段
 * 驻留条数，避免连续点开大量漏洞后内存持续攀升。
 */

export type AuditDetailPayload = {
  aiAuditResult?: string | null;
  aiAuditConclusion?: string | null;
  reviewReasonCode?: string | null;
  httpRequests?: Array<Record<string, unknown>> | null;
  /** 入口清单路由事实 + 请求包可得性状态码（无请求包时的路由模板兜底与原因说明）。 */
  routeEvidence?: import('../utils/httpRequestTemplate').HttpRouteEvidence[] | null;
  httpRequestStatus?: string | null;
};

const MAX_ENTRIES = 16;

type LruNode = {
  defectId: number;
  entry: AuditDetailPayload;
  prev: LruNode | null;
  next: LruNode | null;
};

const map = new Map<number, LruNode>();
let head: LruNode | null = null;
let tail: LruNode | null = null;

const detach = (node: LruNode) => {
  if (node.prev) node.prev.next = node.next;
  else head = node.next;
  if (node.next) node.next.prev = node.prev;
  else tail = node.prev;
  node.prev = null;
  node.next = null;
};

const moveToHead = (node: LruNode) => {
  if (head === node) return;
  detach(node);
  node.next = head;
  if (head) head.prev = node;
  head = node;
  if (tail == null) tail = node;
};

const evictIfNeeded = () => {
  while (map.size > MAX_ENTRIES && tail != null) {
    map.delete(tail.defectId);
    detach(tail);
  }
};

export const getCachedAuditDetail = (defectId: number): AuditDetailPayload | null => {
  const node = map.get(defectId);
  if (!node) return null;
  moveToHead(node);
  return node.entry;
};

export const putCachedAuditDetail = (defectId: number, entry: AuditDetailPayload): void => {
  const existing = map.get(defectId);
  if (existing) {
    existing.entry = entry;
    moveToHead(existing);
    return;
  }
  const node: LruNode = { defectId, entry, prev: null, next: null };
  node.next = head;
  if (head) head.prev = node;
  head = node;
  if (tail == null) tail = node;
  map.set(defectId, node);
  evictIfNeeded();
};

export const clearAuditDetailCache = (): void => {
  map.clear();
  head = null;
  tail = null;
};

/** 拉取审计详情（缓存优先）。轻量行（无 aiAuditResult 也无 httpRequests）返回空对象。 */
export const fetchAuditDetail = async (
  defectId: number,
  getJson: <T>(url: string) => Promise<T>,
): Promise<AuditDetailPayload | null> => {
  const cached = getCachedAuditDetail(defectId);
  if (cached) return cached;
  const data = await getJson<AuditDetailPayload>(`/api/defects/${defectId}/audit-detail`);
  if (data == null) return null;
  putCachedAuditDetail(defectId, data);
  return data;
};
