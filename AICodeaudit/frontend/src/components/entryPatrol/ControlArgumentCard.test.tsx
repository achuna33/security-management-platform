/**
 * 控制论证卡的「采信 / 驳回」入口：此前覆盖视图没传回调，按钮永远不渲染。
 * 这里锁定：传回调才渲染、按结论决定可用动作、无权限禁用并提示、已处置显示徽标。
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import ControlArgumentCard from './ControlArgumentCard';
import type { PatrolResultRow } from './types';

const makeRow = (over: Partial<PatrolResultRow> = {}): PatrolResultRow => ({
  id: 7,
  jobId: 11,
  projectId: 3,
  logicalId: 'Cart#list',
  className: 'com.demo.Cart',
  methodName: 'list',
  verdict: 'confirmed',
  severity: 'HIGH',
  ...over,
});

// vitest 未开 globals：RTL 不会自动卸载，逐条清理避免按钮跨用例残留
afterEach(cleanup);

const adoptButton = () => screen.queryByRole('button', { name: '采信 Agent 论证' });
const rejectButton = () => screen.queryByRole('button', { name: /驳 回|驳回/ });

describe('控制论证卡的处置按钮', () => {
  it('不传回调（扫描漏洞页的只读场景）：不渲染采信 / 驳回', () => {
    render(<ControlArgumentCard row={makeRow()} compact />);
    expect(adoptButton()).toBeNull();
    expect(rejectButton()).toBeNull();
  });

  it('Agent 确认行：采信与驳回都可用，点击把行回传给调用方', () => {
    const onAdopt = vi.fn();
    const onReject = vi.fn();
    const row = makeRow();
    render(<ControlArgumentCard row={row} onAdopt={onAdopt} onReject={onReject} />);
    fireEvent.click(adoptButton()!);
    fireEvent.click(rejectButton()!);
    expect(onAdopt).toHaveBeenCalledWith(row);
    expect(onReject).toHaveBeenCalledWith(row);
  });

  it('需人工复核行：只能驳回（没有可采信的确认结论）', () => {
    render(<ControlArgumentCard row={makeRow({ verdict: 'review' })} onAdopt={vi.fn()} onReject={vi.fn()} />);
    expect(adoptButton()).toBeNull();
    expect(rejectButton()).not.toBeNull();
  });

  it('控制完备行：两个处置按钮都不出现', () => {
    render(<ControlArgumentCard row={makeRow({ verdict: 'rejected' })} onAdopt={vi.fn()} onReject={vi.fn()} />);
    expect(adoptButton()).toBeNull();
    expect(rejectButton()).toBeNull();
  });

  it('没有处置权限：按钮禁用，提示「没有处置权限」', () => {
    render(
      <ControlArgumentCard
        row={makeRow()}
        onAdopt={vi.fn()}
        onReject={vi.fn()}
        dispositionDisabled
      />,
    );
    expect(adoptButton()).toBeDisabled();
    expect(rejectButton()).toBeDisabled();
    // 常显说明（触屏 / 键盘用户悬停不到 tooltip）；悬停提示另由 Tooltip 的 title 承担
    expect(screen.getByText('没有处置权限')).toBeInTheDocument();
  });

  it('已采信 / 已驳回：显示徽标并收起处置按钮（防止重复提交）', () => {
    const { unmount } = render(
      <ControlArgumentCard row={makeRow()} onAdopt={vi.fn()} onReject={vi.fn()} disposition="adopted" />,
    );
    expect(screen.getByText('已采信')).toBeInTheDocument();
    expect(adoptButton()).toBeNull();
    expect(rejectButton()).toBeNull();
    unmount();

    render(<ControlArgumentCard row={makeRow()} onAdopt={vi.fn()} onReject={vi.fn()} disposition="rejected" />);
    expect(screen.getByText('已驳回')).toBeInTheDocument();
    expect(rejectButton()).toBeNull();
  });

  it('用户可见文案不再出现「缺陷」「safe」等内部 / 退役说法', () => {
    const { container } = render(
      <ControlArgumentCard
        row={makeRow({
          layers: ['FILTER'],
          authzPresent: '否',
          defectComponents: [
            { title: '缺少鉴权', codeRef: 'Cart.java:12', why: '入口未校验登录态' },
            { title: '越权读取', codeRef: 'Cart.java:40', why: '未绑定属主' },
          ],
        })}
        onAdopt={vi.fn()}
        onReject={vi.fn()}
      />,
    );
    const text = container.textContent ?? '';
    expect(text).toContain('问题构成（复合问题，2 个组件）');
    expect(text).toContain('存在但无效');
    expect(text).not.toContain('缺陷');
    expect(text).not.toContain('safe');
  });
});
