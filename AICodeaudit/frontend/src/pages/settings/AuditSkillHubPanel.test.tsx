import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

// jsdom 无 ResizeObserver：antd Tabs / 文本域的自适应尺寸监听依赖
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}
vi.stubGlobal('ResizeObserver', ResizeObserverStub);

vi.mock('./AuditSkillSettings', () => ({
  default: () => <div>skills-panel</div>,
}));
vi.mock('./AiMemDocumentSettings', () => ({
  default: () => <div>docs-panel</div>,
}));

import AuditSkillHubPanel from './AuditSkillHubPanel';

describe('AuditSkillHubPanel（审计技能：技能包 / 巡检文档）', () => {
  afterEach(cleanup);

  it('默认只挂载技能包子页，未访问的巡检文档不渲染', () => {
    render(<AuditSkillHubPanel activeKey="skills" onChange={() => {}} />);
    expect(screen.getByText('skills-panel')).toBeInTheDocument();
    expect(screen.queryByText('docs-panel')).not.toBeInTheDocument();
    expect(screen.getByRole('tab', { name: '技能包' })).toHaveAttribute('aria-selected', 'true');
  });

  it('深链到巡检文档时选中并渲染文档子页', () => {
    render(<AuditSkillHubPanel activeKey="docs" onChange={() => {}} />);
    expect(screen.getByText('docs-panel')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: '巡检文档' })).toHaveAttribute('aria-selected', 'true');
  });

  it('点击子页标签时把子页 key 交给上层（上层据此同步地址栏）', () => {
    const onChange = vi.fn();
    render(<AuditSkillHubPanel activeKey="skills" onChange={onChange} />);
    fireEvent.click(screen.getByRole('tab', { name: '巡检文档' }));
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(onChange).toHaveBeenCalledWith('docs');
  });
});
