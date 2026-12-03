import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { ComponentProps } from 'react';
import { ThemeProvider } from '../../../contexts/ThemeContext';
import type { DefectAuditRecord } from '../../../types/defectAudit';
import type { NextStepResult } from '../../../utils/nextStep';
import FindingSummary from './FindingSummary';

const step: NextStepResult = {
  step: 'pending_ai',
  engine: 'PROVEN',
  ai: 'unaudited',
  reasonBucket: 'none',
  divergent: false,
  unverifiedFix: false,
};

// 仅 class 制品的漏洞：扫描记录行号 935 是原始源码行，反编译文本里对应的调用点在 L766
const record = {
  id: 16650,
  className: 'org.jimu.a',
  methodName: 'a',
  lineNumber: 935,
  status: 'open',
} as unknown as DefectAuditRecord;

const renderSummary = (overrides: Partial<ComponentProps<typeof FindingSummary>> = {}) => {
  const props: ComponentProps<typeof FindingSummary> = {
    record,
    step,
    resolutionType: null,
    regressionCount: null,
    overdue: null,
    stale: false,
    wide: false,
    leftCollapsed: false,
    onToggleLeft: vi.fn(),
    actionBar: <span>动作栏</span>,
    ...overrides,
  };
  return render(
    <ThemeProvider>
      <FindingSummary {...props} />
    </ThemeProvider>
  );
};

describe('FindingSummary 位置行号', () => {
  it('有反编译文本锚定行：展示锚定行并标明来源，悬停说明两个行号的含义', () => {
    renderSummary({
      lineNote: {
        displayLine: 766,
        source: 'decompiled',
        label: '反编译文本行',
        note: '反编译文本行 L766（已与代码面板的高亮对齐）；扫描记录行号 L935 是原始源码行，两者不逐行对应',
      },
    });
    const location = screen.getByTitle(/反编译文本行 L766/);
    expect(location.textContent).toBe('a.a() L766· 反编译文本行');
    expect(location.textContent).not.toContain('L935');
  });

  it('没有口径说明：照旧展示扫描记录行号', () => {
    renderSummary();
    const location = screen.getByTitle('org.jimu.a.a:L935');
    expect(location.textContent).toBe('a.a() L935');
  });
});
