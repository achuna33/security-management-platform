import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ThemeProvider } from '../../../contexts/ThemeContext';
import type { ScopeRow } from '../../../hooks/useFindingScope';
import type { ProjectFindingRow } from '../../../types/finding';
import FindingDrawer from './FindingDrawer';
import { QueueActionContext, type QueueActionContextValue } from './queueActionContext';
import { toScopeRow } from './queueModel';

vi.mock('../../../api/findings', () => ({
  listFindings: vi.fn(),
  listActivity: vi.fn().mockResolvedValue([]),
  listComments: vi.fn().mockResolvedValue([]),
}));

// jsdom 没有 ResizeObserver，也不实现带伪元素参数的 getComputedStyle：antd 的抽屉会用到（与 FindingDetailPanel.test 同款）
const nativeGetComputedStyle = window.getComputedStyle.bind(window);
vi.spyOn(window, 'getComputedStyle').mockImplementation(
  ((elt: Element) => nativeGetComputedStyle(elt)) as typeof window.getComputedStyle
);
vi.stubGlobal('ResizeObserver', class {
  observe() {}
  unobserve() {}
  disconnect() {}
});

const TODAY = new Date('2026-12-03T10:00:00');

const makeRow = (id: number, patch: Partial<ProjectFindingRow>, notifyApplicable: boolean): ScopeRow =>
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
    { aiAuditEnabled: false, notifyApplicable },
  );

const renderDrawer = (row: ScopeRow, overrides: Partial<QueueActionContextValue> = {}) => {
  const requestScan = vi.fn();
  const value: QueueActionContextValue = {
    canDispose: true,
    requestAction: vi.fn(),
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
        <FindingDrawer
          projectId={238}
          findingId={row.id}
          row={row}
          aiAuditEnabled={false}
          today={TODAY}
          version={0}
          onClose={vi.fn()}
        />
      </QueueActionContext.Provider>
    </ThemeProvider>,
  );
  return { ...view, requestScan };
};

afterEach(cleanup);

describe('FindingDrawer › 就地处置', () => {
  it('抽屉里的动作栏按这条漏洞自己的下一步给主按钮：待复测 → 去发起扫描', async () => {
    const row = makeRow(22797, { status: 'confirmed', retestPending: true, vulnOpsSyncStatus: 'pending' }, false);
    expect(row.step.step).toBe('pending_retest');
    const { requestScan } = renderDrawer(row);
    fireEvent.click(await screen.findByRole('button', { name: '去发起扫描' }));
    expect(requestScan).toHaveBeenCalledTimes(1);
    // 误报… / 指派… / 更多 / 看证据 仍在
    expect(screen.getByRole('button', { name: '误报…' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '指派…' })).toBeInTheDocument();
  });

  it('不能通报的项目里，已确认的条目不挂「待通报」：台账列缺省的 pending 不是待办', async () => {
    const row = makeRow(22798, { status: 'confirmed', retestPending: true, vulnOpsSyncStatus: 'pending' }, false);
    renderDrawer(row);
    await screen.findByRole('button', { name: '去发起扫描' });
    expect(screen.getByText('待复测')).toBeInTheDocument();
    expect(screen.queryByText('待通报')).toBeNull();
  });

  it('能通报的项目里照常显示：未通报且已发起复测 → 待通报，主按钮是「通报…」', async () => {
    const row = makeRow(22799, { status: 'confirmed', retestPending: true, vulnOpsSyncStatus: 'pending' }, true);
    expect(row.step.step).toBe('pending_notify');
    const { requestScan } = renderDrawer(row);
    expect(await screen.findByRole('button', { name: '通报…' })).toBeInTheDocument();
    // 下一步标签与通报状态标签各一个
    expect(screen.getAllByText('待通报')).toHaveLength(2);
    expect(screen.queryByRole('button', { name: '去发起扫描' })).toBeNull();
    expect(requestScan).not.toHaveBeenCalled();
  });
});
