import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import PatrolCoverageNotice from './PatrolCoverageNotice';

/**
 * TODO-227 / W1 覆盖漏斗：未纳入的入口要"有数量、有原因、有清单"——
 * 数量与分项常驻，清单按需展开（清单可达上百条，不默认铺开）。
 */
describe('PatrolCoverageNotice', () => {
  afterEach(() => cleanup());

  it('显示未纳入数量与分项，点击后展开各原因的入口清单', () => {
    render(<PatrolCoverageNotice coverage={{
      coverageState: 'PARTIAL', inventoryTotal: 145, selected: 107,
      excluded: [
        { reason: 'PRIORITY_FLOOR', count: 36, entries: ['Cart.java#list#2', 'Ops.java#cache#3'] },
        { reason: 'ENTRY_CAP', count: 2, entries: ['Refund.java#ticket#4'] },
      ],
    }} />);

    const notice = screen.getByTestId('patrol-coverage-notice');
    expect(notice).toHaveTextContent('未纳入 38（门槛 36 · 上限 2）');
    expect(screen.queryByText('Cart.java#list#2')).not.toBeInTheDocument();

    fireEvent.click(screen.getByText('查看清单'));
    expect(screen.getByText('Cart.java#list#2')).toBeInTheDocument();
    expect(screen.getByText('Refund.java#ticket#4')).toBeInTheDocument();
    expect(screen.getByText('上限 2')).toBeInTheDocument();
  });

  it('没有未纳入入口、或旧批次摘要无覆盖口径时不渲染', () => {
    const { container } = render(<PatrolCoverageNotice coverage={{ coverageState: 'COMPLETE', selected: 3, excluded: [] }} />);
    expect(container).toBeEmptyDOMElement();
    cleanup();
    const legacy = render(<PatrolCoverageNotice coverage={null} />);
    expect(legacy.container).toBeEmptyDOMElement();
  });
});
