import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

// 两个子表替换成会把收到的信号和回调暴露出来的占位
vi.mock('./AiConfigOverviewPanel', () => ({
  default: ({ reloadSignal, onBindingsChanged }: { reloadSignal: number; onBindingsChanged?: () => void }) => (
    <div>
      <span>overview-signal:{reloadSignal}</span>
      <button type="button" onClick={() => onBindingsChanged?.()}>overview-saved-binding</button>
    </div>
  ),
}));
vi.mock('./AiProviderRegistryPanel', () => ({
  default: ({ reloadSignal, onEntriesChanged }: { reloadSignal: number; onEntriesChanged?: () => void }) => (
    <div>
      <span>registry-signal:{reloadSignal}</span>
      <button type="button" onClick={() => onEntriesChanged?.()}>registry-changed-entry</button>
    </div>
  ),
}));

import AiModelSettingsPanel from './AiModelSettings';

describe('AiModelSettings（用途就绪表与供应商条目表同页互相刷新）', () => {
  afterEach(cleanup);

  it('两块都在同一页，用途就绪表在上、供应商条目表在下', () => {
    const { container } = render(<AiModelSettingsPanel />);
    const text = container.textContent ?? '';
    expect(text.indexOf('overview-signal:0')).toBeLessThan(text.indexOf('registry-signal:0'));
  });

  it('绑定保存后，供应商条目表收到刷新信号', () => {
    render(<AiModelSettingsPanel />);
    fireEvent.click(screen.getByRole('button', { name: 'overview-saved-binding' }));
    expect(screen.getByText('registry-signal:1')).toBeInTheDocument();
    expect(screen.getByText('overview-signal:0')).toBeInTheDocument();
  });

  it('条目新增 / 测试后，用途就绪表收到刷新信号', () => {
    render(<AiModelSettingsPanel />);
    fireEvent.click(screen.getByRole('button', { name: 'registry-changed-entry' }));
    fireEvent.click(screen.getByRole('button', { name: 'registry-changed-entry' }));
    expect(screen.getByText('overview-signal:2')).toBeInTheDocument();
    expect(screen.getByText('registry-signal:0')).toBeInTheDocument();
  });
});
