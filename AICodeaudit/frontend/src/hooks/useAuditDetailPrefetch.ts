import { useEffect, useRef } from 'react';
import type { Dispatch, MutableRefObject, SetStateAction } from 'react';
import type { DefectAuditRecord } from '../types/defectAudit';
import { fetchAuditDetail } from '../utils/auditDetailCache';
import type { AuditDetailPayload } from '../utils/auditDetailCache';
import { get } from '../utils/api';

export type AuditDetailFetcher = (defectId: number) => Promise<AuditDetailPayload | null>;

type Options = {
  /** 当前选中的漏洞；没有选中时什么都不做 */
  record: DefectAuditRecord | null;
  setDefects: Dispatch<SetStateAction<DefectAuditRecord[]>>;
  setSelectedVulnerability: Dispatch<SetStateAction<DefectAuditRecord | null>>;
  /** 取详情的函数，默认走带 LRU 缓存的 fetchAuditDetail；测试里注入 */
  fetchDetail?: AuditDetailFetcher;
};

/**
 * AI 审计详情按需加载（内存整改 P2-D1）：分页列表行后端剥离了 aiAuditResult/httpRequests，
 * 选中漏洞时经 /audit-detail 补齐（LRU 16 条，缓存命中零请求）。
 * 已带全文的记录（页内审计回写/单条刷新/全量模式）跳过；无审计痕迹的行拉一次（可能有请求包）。
 *
 * 「拉一次」要落到实处：合并详情会生成一条新的选中记录，而详情里可能确实没有 AI 结论和请求包
 * （如项目关闭了 AI 审计）——合并后「是否已有全文」依旧不满足，缓存命中又让下一次拉取瞬间完成，
 * 不记住拉过哪些就是「拉一次 → 合并 → 再拉」的无限循环，页面持续重渲染。
 */
export const useAuditDetailPrefetch = ({
  record,
  setDefects,
  setSelectedVulnerability,
  fetchDetail,
}: Options): MutableRefObject<Set<number>> => {
  const inFlightRef = useRef(new Set<number>());
  /** 已补拉过详情的漏洞 id */
  const fetchedRef = useRef(new Set<number>());

  useEffect(() => {
    const defectId = record?.id;
    if (defectId == null || !Number.isFinite(defectId)) return;
    const hasFull = record.aiAuditResult != null || (record.httpRequests != null && record.httpRequests.length > 0);
    if (hasFull) return;
    if (inFlightRef.current.has(defectId) || fetchedRef.current.has(defectId)) return;
    inFlightRef.current.add(defectId);
    const fetcher = fetchDetail ?? ((id: number) => fetchAuditDetail(id, get));
    void fetcher(defectId)
      .then((detail) => {
        // 没有可补的内容也算拉过：同一条记录不再重拉
        fetchedRef.current.add(defectId);
        if (detail == null) return;
        setSelectedVulnerability((prev) => (prev?.id === defectId ? { ...prev, ...detail } : prev));
        setDefects((prev) => prev.map((d) => (d.id === defectId ? { ...d, ...detail } : d)));
      })
      .catch(() => { /* 详情拉取失败不阻断选中展示 */ })
      .finally(() => { inFlightRef.current.delete(defectId); });
  }, [record, setDefects, setSelectedVulnerability, fetchDetail]);

  // 漏洞行被服务端的新数据整体替换后不带详情字段：调用方清空它，选中的那条会重新补拉一次
  return fetchedRef;
};
