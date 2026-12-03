import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ThemeProvider } from '../../../contexts/ThemeContext';
import type { ScopeRow } from '../../../hooks/useFindingScope';
import type { ProjectFindingRow } from '../../../types/finding';
import { QueueActionContext, type ActionKind, type QueueActionContextValue } from './queueActionContext';
import RowActions from './RowActions';
import { stepGroup, toScopeRow } from './queueModel';
import type { QueueGroup } from './queueTypes';

const makeRow = (id: number, patch: Partial<ProjectFindingRow> = {}): ScopeRow =>
  toScopeRow(
    {
      id,
      status: 'open',
      severity: 'HIGH',
      title: `Foo.bar:L${id}.SQL_INJECTION`,
      lastSeenFile: 'src/Foo.java',
      lastSeenLine: String(id),
      lastSeenMethod: 'bar',
      vulnType: 'SQL_INJECTION',
      ...patch,
    },
    { aiAuditEnabled: true },
  );

const renderActions = (
  row: ScopeRow,
  group: QueueGroup | null,
  overrides: Partial<QueueActionContextValue> = {},
  layout: 'table' | 'inline' = 'inline',
) => {
  const calls: { kind: ActionKind; ids: number[] }[] = [];
  const requestScan = vi.fn();
  const value: QueueActionContextValue = {
    canDispose: true,
    requestAction: (kind, rows) => {
      calls.push({ kind, ids: rows.map((item) => item.id) });
    },
    openDrawer: vi.fn(),
    openAudit: vi.fn(),
    canOpenAudit: () => ({ ok: false, reason: '这一行没有快照' }),
    startAiAudit: vi.fn(),
    auditingIds: new Set<number>(),
    confirmRow: vi.fn(),
    confirmingIds: new Set<number>(),
    acceptSuggestion: vi.fn(),
    addComment: vi.fn().mockResolvedValue({ ok: true }),
    showRankReason: false,
    requestScan,
    ...overrides,
  };
  const view = render(
    <ThemeProvider>
      <QueueActionContext.Provider value={value}>
        <RowActions row={row} group={group} layout={layout} />
      </QueueActionContext.Provider>
    </ThemeProvider>,
  );
  return { ...view, calls, requestScan };
};

afterEach(cleanup);

describe('RowActions › 抽屉动作栏（inline）：主按钮跟这条漏洞自己的下一步走', () => {
  it('待复测：主按钮是「去发起扫描」，点了去发起扫描', () => {
    // 项目不能通报 + 已确认并发起过复测 → 待复测（与实机项目 238 的形态一致）
    const row = makeRow(1, { status: 'confirmed', retestPending: true, vulnOpsSyncStatus: 'pending', notifyApplicable: false });
    expect(row.step.step).toBe('pending_retest');
    const { requestScan } = renderActions(row, stepGroup(row.step.step));
    fireEvent.click(screen.getByRole('button', { name: '去发起扫描' }));
    expect(requestScan).toHaveBeenCalledTimes(1);
  });

  it('待通报：主按钮是「通报…」，作用在这一条上', () => {
    const row = makeRow(2, { status: 'confirmed', vulnOpsSyncStatus: 'pending', notifyApplicable: true });
    expect(row.step.step).toBe('pending_notify');
    const { calls } = renderActions(row, stepGroup(row.step.step));
    fireEvent.click(screen.getByRole('button', { name: '通报…' }));
    expect(calls).toEqual([{ kind: 'notify', ids: [2] }]);
  });

  it('通报后待跟进：主按钮是「发起复测…」', () => {
    const row = makeRow(3, { status: 'confirmed', vulnOpsSyncStatus: 'synced' });
    expect(row.step.step).toBe('follow_up');
    const { calls } = renderActions(row, stepGroup(row.step.step));
    fireEvent.click(screen.getByRole('button', { name: '发起复测…' }));
    expect(calls).toEqual([{ kind: 'retest', ids: [3] }]);
  });

  it('没有「发起扫描」的去处时主按钮禁用，不假装能点', () => {
    const row = makeRow(4, { status: 'confirmed', retestPending: true, notifyApplicable: false });
    const { requestScan } = renderActions(row, stepGroup(row.step.step), { requestScan: null });
    expect((screen.getByRole('button', { name: '去发起扫描' }) as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByRole('button', { name: '去发起扫描' }));
    expect(requestScan).not.toHaveBeenCalled();
  });
});

describe('RowActions › 表格行：主按钮随所在分组变化', () => {
  it('group 为 null（没有按分组渲染）时没有分组主按钮，确认 / 指派 / 误报照常', () => {
    const row = makeRow(5, { status: 'confirmed', retestPending: true, notifyApplicable: false });
    renderActions(row, null, {}, 'table');
    expect(screen.queryByRole('button', { name: '去发起扫描' })).toBeNull();
    // 按钮名含图标 的「down」
    expect(screen.getByRole('button', { name: /^更多/ })).toBeInTheDocument();
  });

  it('待复测分组里的行有「去发起扫描」', () => {
    const row = makeRow(6, { status: 'confirmed', retestPending: true, notifyApplicable: false });
    renderActions(row, stepGroup('pending_retest'), {}, 'table');
    expect(screen.getByRole('button', { name: '去发起扫描' })).toBeInTheDocument();
  });
});
