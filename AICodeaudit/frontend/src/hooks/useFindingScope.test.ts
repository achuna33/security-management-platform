/**
 * useFindingScope 测试（vitest + @testing-library）：
 * 1. 行派生把 notifyApplicable / retestPending / vulnOpsSyncStatus 喂给 resolveNextStep，
 *    「待通报 / 待复测 / 通报后待跟进」三组据此分流；
 * 2. 列表响应层的 notifyApplicable 被记住并通过 FindingScope 暴露；
 * 3. 跨项目模式（scope='global'）走 listFindingsAcrossProjects，不调单项目接口。
 */
import { renderHook, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { FindingListResponse, ProjectFindingRow } from '../types/finding';

const listFindings = vi.fn();
const listFindingsAcrossProjects = vi.fn();
const getNextStepCounts = vi.fn();
const getAcrossProjectsNextStepCounts = vi.fn();

vi.mock('../api/findings', () => ({
  listFindings: (...args: unknown[]) => listFindings(...args),
  listFindingsAcrossProjects: (...args: unknown[]) => listFindingsAcrossProjects(...args),
  getNextStepCounts: (...args: unknown[]) => getNextStepCounts(...args),
  getAcrossProjectsNextStepCounts: (...args: unknown[]) => getAcrossProjectsNextStepCounts(...args),
}));

import { useFindingScope } from './useFindingScope';

const listResponse = (items: ProjectFindingRow[], extra: Partial<FindingListResponse> = {}): FindingListResponse => ({
  total: items.length,
  items,
  aiAuditEnabled: true,
  ...extra,
});

const row = (id: number, patch: Partial<ProjectFindingRow> = {}): ProjectFindingRow => ({
  id,
  status: 'open',
  severity: 'HIGH',
  title: `Foo.bar:L${id}.SQL_INJECTION`,
  ...patch,
});

beforeEach(() => {
  listFindings.mockReset();
  listFindingsAcrossProjects.mockReset();
  getNextStepCounts.mockReset();
  getAcrossProjectsNextStepCounts.mockReset();
});

describe('useFindingScope › 行派生（通报 / 复测 / 跟进）', () => {
  it('notifyApplicable=true 的项目里：已确认未通报 → 待通报；已通报且 retestPending → 待复测；其余已确认 → 通报后待跟进', async () => {
    listFindings.mockResolvedValue(
      listResponse(
        [
          row(1, { status: 'confirmed', vulnOpsSyncStatus: null }),
          row(2, { status: 'confirmed', vulnOpsSyncStatus: 'synced', retestPending: true }),
          row(3, { status: 'confirmed', vulnOpsSyncStatus: 'synced' }),
        ],
        { notifyApplicable: true }
      )
    );
    const { result } = renderHook(() => useFindingScope({ projectId: 1, scope: 'all' }));
    await waitFor(() => expect(result.current.loading).toBe(false));

    const steps = new Map(result.current.rows.map((item) => [item.id, item.step.step]));
    expect(steps.get(1)).toBe('pending_notify');
    expect(steps.get(2)).toBe('pending_retest');
    expect(steps.get(3)).toBe('follow_up');
    expect(result.current.notifyApplicable).toBe(true);
    expect(result.current.counts.pending_notify).toBe(1);
    expect(result.current.counts.pending_retest).toBe(1);
    expect(result.current.counts.follow_up).toBe(1);
  });

  it('响应层 notifyApplicable=false（不能通报）被记住：已确认全部落「通报后待跟进」，不冒充待通报', async () => {
    listFindings.mockResolvedValue(
      listResponse([row(1, { status: 'confirmed' }), row(2, { status: 'confirmed', retestPending: true })], { notifyApplicable: false })
    );
    const { result } = renderHook(() => useFindingScope({ projectId: 1, scope: 'all' }));
    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(result.current.notifyApplicable).toBe(false);
    const steps = new Map(result.current.rows.map((item) => [item.id, item.step.step]));
    expect(steps.get(1)).toBe('follow_up');
    // 不能通报的项目里 retestPending 仍然成立（通报不是复测的前提——不能通报也发起过复测）
    expect(steps.get(2)).toBe('pending_retest');
    expect(result.current.counts.pending_notify ?? 0).toBe(0);
  });

  it('逐行的 notifyApplicable 优先于范围层：行上说不能通报的行不进「待通报」', async () => {
    listFindings.mockResolvedValue(
      listResponse(
        [row(1, { status: 'confirmed', notifyApplicable: false }), row(2, { status: 'confirmed' })],
        { notifyApplicable: true }
      )
    );
    const { result } = renderHook(() => useFindingScope({ projectId: 1, scope: 'all' }));
    await waitFor(() => expect(result.current.loading).toBe(false));

    const steps = new Map(result.current.rows.map((item) => [item.id, item.step.step]));
    expect(steps.get(1)).toBe('follow_up');
    expect(steps.get(2)).toBe('pending_notify');
  });

  it('逐行的 aiAuditEnabled 优先于范围层：行上关闭 AI 审计的未审计行落「需人工判断」', async () => {
    listFindings.mockResolvedValue(
      listResponse([row(1, { aiAuditEnabled: false }), row(2)], { aiAuditEnabled: true })
    );
    const { result } = renderHook(() => useFindingScope({ projectId: 1, scope: 'all' }));
    await waitFor(() => expect(result.current.loading).toBe(false));

    const steps = new Map(result.current.rows.map((item) => [item.id, item.step.step]));
    expect(steps.get(1)).toBe('needs_human');
    expect(steps.get(2)).toBe('pending_ai');
  });
});

describe('useFindingScope › 跨项目模式（scope=global）', () => {
  it('走 listFindingsAcrossProjects，不调单项目接口；行上的项目信息原样保留', async () => {
    listFindingsAcrossProjects.mockResolvedValue(
      listResponse([
        row(1, { status: 'confirmed', vulnOpsSyncStatus: null, notifyApplicable: true, projectName: '订单系统', systemName: '订单中台', projectId: 11 }),
        row(2, { status: 'confirmed', notifyApplicable: false, projectName: '门户', systemName: '门户站', projectId: 12 }),
      ])
    );
    const { result } = renderHook(() => useFindingScope({ scope: 'global', active: true }));
    await waitFor(() => expect(result.current.loading).toBe(false));

    expect(listFindingsAcrossProjects).toHaveBeenCalled();
    expect(listFindings).not.toHaveBeenCalled();
    expect(getAcrossProjectsNextStepCounts).not.toHaveBeenCalled();
    expect(result.current.rows).toHaveLength(2);
    const steps = new Map(result.current.rows.map((item) => [item.id, item.step.step]));
    expect(steps.get(1)).toBe('pending_notify');
    expect(steps.get(2)).toBe('follow_up');
    expect(result.current.rows.find((item) => item.id === 1)?.projectName).toBe('订单系统');
  });

  it('单项目范围仍走 listFindings', async () => {
    listFindings.mockResolvedValue(listResponse([row(1)]));
    const { result } = renderHook(() => useFindingScope({ projectId: 3, scope: 'all' }));
    await waitFor(() => expect(result.current.loading).toBe(false));
    expect(listFindings).toHaveBeenCalled();
    expect(listFindingsAcrossProjects).not.toHaveBeenCalled();
  });
});
