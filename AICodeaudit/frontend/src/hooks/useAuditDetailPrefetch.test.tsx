/**
 * useAuditDetailPrefetch 测试（vitest + @testing-library）：
 * 选中的漏洞没有 AI 结论和请求包时，详情只补拉一次——合并详情会生成新的选中记录，
 * 不记住「拉过」就是「拉一次 → 合并 → 再拉」的无限循环（项目关闭 AI 审计时每条都会触发）。
 */
import { act, renderHook, waitFor } from '@testing-library/react';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import type { DefectAuditRecord } from '../types/defectAudit';
import { useAuditDetailPrefetch } from './useAuditDetailPrefetch';

const fetchAuditDetail = vi.fn();
vi.mock('../utils/auditDetailCache', () => ({
  fetchAuditDetail: (...args: unknown[]) => fetchAuditDetail(...args),
}));
vi.mock('../utils/api', () => ({ get: vi.fn() }));

const row = (id: number, extra: Record<string, unknown> = {}): DefectAuditRecord =>
  ({ id, findingId: id + 1000, defectType: 'SQL注入漏洞', ...extra }) as unknown as DefectAuditRecord;

type Fetch = (id: number) => Promise<unknown>;

/** 让 promise 链（then / catch / finally）和 React 的状态更新都落地 */
const settle = async (): Promise<void> => {
  for (let i = 0; i < 6; i++) await Promise.resolve();
  await new Promise((resolve) => setTimeout(resolve, 0));
};

/**
 * 与页面同构：选中记录与详情合并后回灌给 hook（新的记录对象会再次触发副作用）；
 * select 用来选中一条漏洞（每次都是新的记录对象）。
 */
const setup = (fetchDetail?: Fetch) => {
  const selectRef: { current: ((next: DefectAuditRecord | null) => void) | null } = { current: null };
  const hook = renderHook(
    ({ fetchDetail }) => {
      const [selected, setSelected] = useState<DefectAuditRecord | null>(null);
      const [defects, setDefects] = useState<DefectAuditRecord[]>([]);
      const fetchedRef = useAuditDetailPrefetch({
        record: selected,
        setDefects,
        setSelectedVulnerability: setSelected,
        fetchDetail: fetchDetail as never,
      });
      // 与页面一致：选中的那条一定在漏洞行里
      selectRef.current = (next) => {
        setSelected(next);
        if (next) setDefects((prev) => (prev.some((item) => item.id === next.id) ? prev : [...prev, next]));
      };
      return { selected, defects, fetchedRef };
    },
    { initialProps: { fetchDetail } },
  );
  const select = (next: DefectAuditRecord | null): void => act(() => selectRef.current?.(next));
  return { ...hook, select };
};

describe('useAuditDetailPrefetch', () => {
  it('已带 AI 结论的记录不拉详情', async () => {
    const fetchDetail = vi.fn();
    const { select } = setup(fetchDetail);
    select(row(1, { aiAuditResult: '存在漏洞' }));
    await settle();
    expect(fetchDetail).not.toHaveBeenCalled();
  });

  it('详情里没有 AI 结论和请求包时只拉一次：合并出新的选中记录也不再拉（回归：此前无限循环）', async () => {
    const fetchDetail = vi.fn().mockResolvedValue({ aiAuditResult: null, httpRequests: [], routeEvidence: [] });
    const { result, select } = setup(fetchDetail);
    select(row(2));
    await waitFor(() => expect(fetchDetail).toHaveBeenCalledTimes(1));
    await settle();
    await settle();
    expect(fetchDetail).toHaveBeenCalledTimes(1);
    // 拉到的内容合并进了选中记录和漏洞行
    expect(result.current.selected).toMatchObject({ id: 2, routeEvidence: [] });
    expect(result.current.defects[0]).toMatchObject({ id: 2, routeEvidence: [] });
  });

  it('详情里有请求包：合并后记录已带全文，不再拉', async () => {
    const fetchDetail = vi.fn().mockResolvedValue({ httpRequests: [{ method: 'GET', url: '/a' }] });
    const { select } = setup(fetchDetail);
    select(row(3));
    await waitFor(() => expect(fetchDetail).toHaveBeenCalledTimes(1));
    await settle();
    expect(fetchDetail).toHaveBeenCalledTimes(1);
  });

  it('没有可补的内容（返回 null）也算拉过：同一条再次选中不重拉', async () => {
    const fetchDetail = vi.fn().mockResolvedValue(null);
    const { select } = setup(fetchDetail);
    select(row(4));
    await waitFor(() => expect(fetchDetail).toHaveBeenCalledTimes(1));
    await settle();
    select(row(4));
    await settle();
    expect(fetchDetail).toHaveBeenCalledTimes(1);
  });

  it('拉取失败不算拉过：下次再选中这条时重试，成功后不再拉', async () => {
    const fetchDetail = vi.fn().mockRejectedValueOnce(new Error('网络错误')).mockResolvedValue({});
    const { select } = setup(fetchDetail);
    select(row(5));
    await waitFor(() => expect(fetchDetail).toHaveBeenCalledTimes(1));
    await settle();
    select(row(5));
    await waitFor(() => expect(fetchDetail).toHaveBeenCalledTimes(2));
    await settle();
    select(row(5));
    await settle();
    expect(fetchDetail).toHaveBeenCalledTimes(2);
  });

  it('漏洞行被服务端数据整体替换后清空「拉过」记录：选中的那条重新拉一次', async () => {
    const fetchDetail = vi.fn().mockResolvedValue({ httpRequests: [] });
    const { result, select } = setup(fetchDetail);
    select(row(6));
    await waitFor(() => expect(fetchDetail).toHaveBeenCalledTimes(1));
    await settle();
    // 页面在漏洞行被整体替换时清空它，并用新行替换选中的记录
    act(() => result.current.fetchedRef.current.clear());
    select(row(6));
    await waitFor(() => expect(fetchDetail).toHaveBeenCalledTimes(2));
    await settle();
    expect(fetchDetail).toHaveBeenCalledTimes(2);
  });

  it('没有注入取数函数时走带缓存的 fetchAuditDetail', async () => {
    fetchAuditDetail.mockResolvedValue(null);
    const { select } = setup();
    select(row(7));
    await waitFor(() => expect(fetchAuditDetail).toHaveBeenCalledTimes(1));
    expect(fetchAuditDetail.mock.calls[0][0]).toBe(7);
  });
});
