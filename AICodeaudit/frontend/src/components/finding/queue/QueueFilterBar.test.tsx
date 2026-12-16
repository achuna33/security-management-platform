/**
 * 筛选条的字段命名：台账 kind 筛选叫「来源」（与详情侧「发现来源」同义），
 * 输入源标记筛选叫「可达性」（与工作台筛选、REACH_LABELS 同词表）。
 */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ComponentProps } from 'react';
import { ThemeProvider } from '../../../contexts/ThemeContext';
import { EMPTY_FILTERS } from './queueTypes';
import QueueFilterBar from './QueueFilterBar';

const renderBar = (overrides: Partial<ComponentProps<typeof QueueFilterBar>> = {}) => {
  const props: ComponentProps<typeof QueueFilterBar> = {
    filters: { ...EMPTY_FILTERS },
    onChange: vi.fn(),
    assigneeOptions: [],
    serverMode: false,
    resultCount: 3,
    totalCount: 10,
    onClear: vi.fn(),
    ...overrides,
  };
  return render(
    <ThemeProvider>
      <QueueFilterBar {...props} />
    </ThemeProvider>,
  );
};

/** 打开指定字段的下拉浮层，按顺序返回选项文案。 */
const readOptions = async (name: string): Promise<string[]> => {
  const combobox = screen.getByRole('combobox', { name });
  const root = combobox.closest('.ant-select');
  if (!root) throw new Error(`找不到下拉：${name}`);
  fireEvent.mouseDown(root);
  const dropdown = await waitFor(() => {
    const node = document.querySelector('.ant-select-dropdown:not(.ant-select-dropdown-hidden)');
    if (!node) throw new Error('下拉浮层未出现');
    return node;
  });
  return Array.from(dropdown.querySelectorAll('.ant-select-item-option')).map((node) => node.textContent ?? '');
};

// jsdom 没有 ResizeObserver：FilterSelect 的 maxTagCount responsive 依赖——空实现兜底
beforeEach(() => {
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe(): void {}
      unobserve(): void {}
      disconnect(): void {}
    },
  );
});

afterEach(() => {
  vi.unstubAllGlobals();
  cleanup();
});

describe('QueueFilterBar › 字段命名与选项', () => {
  it('台账 kind 筛选叫「来源」（不再叫「类型」），选项是四条产线', async () => {
    renderBar();
    expect(screen.getByRole('combobox', { name: '来源' })).toBeTruthy();
    expect(screen.queryByRole('combobox', { name: '类型' })).toBeNull();
    expect(await readOptions('来源')).toEqual(['代码', '组件', '入口巡检', '智能审计']);
  });

  it('输入源标记筛选叫「可达性」，选项措辞与 REACH_LABELS 一致', async () => {
    renderBar();
    expect(screen.getByRole('combobox', { name: '可达性' })).toBeTruthy();
    expect(await readOptions('可达性')).toEqual(['外部可达', '有输入源', '可达性未知', '不适用']);
  });
});

describe('QueueFilterBar › simple 模式（C12：单项目队列筛选 9 变 4）', () => {
  it('只渲染 关键字 / 严重程度 / 负责人 / 逾期 四个控件，其余筛选控件不出现', () => {
    renderBar({ simple: true });
    expect(screen.getByRole('textbox', { name: '位置关键字' })).toBeTruthy();
    expect(screen.getByRole('combobox', { name: '严重程度' })).toBeTruthy();
    expect(screen.getByRole('combobox', { name: '负责人' })).toBeTruthy();
    expect(screen.getByText('仅看逾期')).toBeTruthy();
    // 完整条里剩下的控件在精简条里一律不出现
    for (const name of ['来源', '处理状态', 'AI 结论', '可达性', '仅看结论可能过期', '项目']) {
      expect(screen.queryByRole('combobox', { name })).toBeNull();
      expect(screen.queryByText(name)).toBeNull();
    }
  });

  it('隐藏的激活筛选仍以可移除标签出现：kinds / statuses / reaches / stale 逐个可见', () => {
    renderBar({
      simple: true,
      filters: { ...EMPTY_FILTERS, kinds: ['sca'], statuses: ['open'], reaches: ['WEB'], stale: true },
    });
    expect(screen.getByText('来源：组件')).toBeTruthy();
    expect(screen.getByText('处理状态：待处理')).toBeTruthy();
    expect(screen.getByText('可达性：外部可达')).toBeTruthy();
    expect(screen.getByText('仅看结论可能过期')).toBeTruthy();
    // 有隐藏激活筛选时计数与「清除筛选」仍在
    expect(screen.getByText('筛选后 3 条 / 共 10 条')).toBeTruthy();
    expect(screen.getByRole('button', { name: /清除筛选/ })).toBeTruthy();
  });

  it('点掉标签即移除对应筛选：kinds 清空、stale 关掉', () => {
    const onChange = vi.fn();
    renderBar({
      simple: true,
      onChange,
      filters: { ...EMPTY_FILTERS, kinds: ['sca', 'sast'], stale: true },
    });
    fireEvent.click(screen.getByText('来源：组件、代码').closest('.ant-tag')!.querySelector('.anticon-close')!);
    expect(onChange).toHaveBeenCalledWith(expect.objectContaining({ kinds: [] }));
    fireEvent.click(screen.getByText('仅看结论可能过期').closest('.ant-tag')!.querySelector('.anticon-close')!);
    expect(onChange).toHaveBeenLastCalledWith(expect.objectContaining({ stale: false }));
  });

  it('projectIds 激活时也以标签显示（有选项时用项目名）', () => {
    renderBar({
      simple: true,
      filters: { ...EMPTY_FILTERS, projectIds: [3] },
      projectOptions: [{ value: 3, label: '订单系统' }],
    });
    expect(screen.queryByRole('combobox', { name: '项目' })).toBeNull();
    expect(screen.getByText('项目：订单系统')).toBeTruthy();
  });

  it('无激活筛选时不渲染「清除筛选」，与完整条一致', () => {
    renderBar({ simple: true });
    expect(screen.queryByRole('button', { name: /清除筛选/ })).toBeNull();
  });
});
