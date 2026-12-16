import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import EvidencePager from './EvidencePager';

const items = [{ findingId: 1, snapshotId: 11 }, { findingId: 2, snapshotId: 12 }, { findingId: 3, snapshotId: null }];

describe('EvidencePager', () => {
  afterEach(cleanup);

  it('写明当前位置；第一条没有「上一条」，最后一条没有「下一条」；点了回调', () => {
    const onPrev = vi.fn();
    const onNext = vi.fn();
    const first = render(<EvidencePager nav={{ items, index: 0, kind: 'list' }} onPrev={onPrev} onNext={onNext} />);
    expect(screen.getByTestId('evidence-pager-position')).toHaveTextContent('第 1 / 3 条');
    expect(screen.getByRole('button', { name: '上一条' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: '下一条' }));
    expect(onNext).toHaveBeenCalledTimes(1);
    expect(onPrev).not.toHaveBeenCalled();
    first.unmount();

    render(<EvidencePager nav={{ items, index: 2, kind: 'list' }} onPrev={onPrev} onNext={onNext} />);
    expect(screen.getByTestId('evidence-pager-position')).toHaveTextContent('第 3 / 3 条');
    expect(screen.getByRole('button', { name: '下一条' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: '上一条' }));
    expect(onPrev).toHaveBeenCalledTimes(1);
  });

  it('抽样核对时写明是抽样，不写成队列位置', () => {
    render(<EvidencePager nav={{ items, index: 1, kind: 'sample' }} onPrev={vi.fn()} onNext={vi.fn()} />);
    expect(screen.getByTestId('evidence-pager-position')).toHaveTextContent('抽样核对 2/3');
  });
});
