/**
 * 两个处置弹窗共用同一份误报预设词表：队列弹窗与工作台详情弹窗各渲染一次
 * false_positive 表单，打开「预设理由」下拉逐项比对，选项集合与顺序必须完全一致。
 */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ThemeProvider } from '../../contexts/ThemeContext';
import type { DefectAuditRecord } from '../../types/defectAudit';
import { FALSE_POSITIVE_PRESET_REASONS } from './dispositionPresets';
import { toScopeRow } from './queue/queueModel';
import QueueDispositionModal from './queue/DispositionModal';
import DetailDispositionModal from './detail/DispositionModal';
import type { DispositionRequest } from './detail/useFindingDisposition';

const scopeRow = toScopeRow(
  { id: 901, status: 'open', severity: 'HIGH', title: 'Foo.bar:L1.SQL_INJECTION', vulnType: 'SQL_INJECTION' },
  { aiAuditEnabled: true },
);

/** 渲染指定弹窗，打开「预设理由」下拉，按顺序返回选项文案。 */
const readPresetOptions = async (which: 'queue' | 'detail'): Promise<string[]> => {
  if (which === 'queue') {
    const onSubmit = vi.fn().mockResolvedValue({ ok: true, text: '' });
    render(
      <ThemeProvider>
        <QueueDispositionModal
          request={{ kind: 'false_positive', rows: [scopeRow] }}
          assignableUsers={[]}
          onSample={vi.fn()}
          onSubmit={onSubmit}
          onClose={vi.fn()}
        />
      </ThemeProvider>,
    );
  } else {
    const request: DispositionRequest = {
      kind: 'false_positive',
      record: { id: 501, findingId: 9, status: 'open' } as DefectAuditRecord,
      nonce: 1,
    };
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    render(
      <ThemeProvider>
        <DetailDispositionModal
          request={request}
          projectId="7"
          canUpdate
          riskAcceptanceDefaultDays={90}
          onSubmit={onSubmit}
          onClose={vi.fn()}
        />
      </ThemeProvider>,
    );
  }
  // 两个弹窗的预设下拉都以「预设理由」为无障碍名（详情侧 Form.Item 没有 name，靠 aria-label）；
  // Modal 动画期间表单可能尚未可查，用 findBy 等它就绪。
  const combobox = await screen.findByRole('combobox', { name: '预设理由' });
  const root = combobox.closest('.ant-select');
  if (!root) throw new Error('找不到预设理由下拉');
  fireEvent.mouseDown(root);
  const dropdown = await waitFor(() => {
    const node = document.querySelector('.ant-select-dropdown:not(.ant-select-dropdown-hidden)');
    if (!node) throw new Error('下拉浮层未出现');
    return node;
  });
  return Array.from(dropdown.querySelectorAll('.ant-select-item-option')).map((node) => node.textContent ?? '');
};

// jsdom 没有 ResizeObserver：antd Select 打开下拉时依赖——空实现兜底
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

describe('误报预设词表（两个处置弹窗共用）', () => {
  it('队列弹窗与工作台详情弹窗渲染完全相同的预设选项', async () => {
    const queueOptions = await readPresetOptions('queue');
    cleanup();
    const detailOptions = await readPresetOptions('detail');
    expect(queueOptions).toEqual([...FALSE_POSITIVE_PRESET_REASONS]);
    expect(detailOptions).toEqual([...FALSE_POSITIVE_PRESET_REASONS]);
    expect(detailOptions).toEqual(queueOptions);
  });

  it('每条预设都是完整句子，并覆盖「测试代码」「第三方库」两类既有口径', () => {
    expect(FALSE_POSITIVE_PRESET_REASONS.length).toBeGreaterThan(5);
    for (const preset of FALSE_POSITIVE_PRESET_REASONS) {
      expect(preset.length).toBeGreaterThan(6);
      expect(preset.endsWith('。')).toBe(false);
    }
    expect(FALSE_POSITIVE_PRESET_REASONS.some((preset) => preset.includes('测试代码'))).toBe(true);
    expect(FALSE_POSITIVE_PRESET_REASONS.some((preset) => preset.includes('第三方库'))).toBe(true);
  });

  it('没有重复条目，也没有拿「未发现输入源」当依据的条目', () => {
    expect(new Set(FALSE_POSITIVE_PRESET_REASONS).size).toBe(FALSE_POSITIVE_PRESET_REASONS.length);
    expect(FALSE_POSITIVE_PRESET_REASONS.some((preset) => preset.includes('未发现输入'))).toBe(false);
  });
});
