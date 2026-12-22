import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./TaskMonitor', () => ({ default: () => <div>monitor:tasks</div> }));
vi.mock('./ResourceMonitor', () => ({ default: () => <div>monitor:service</div> }));
vi.mock('./HostResourceMonitor', () => ({ default: () => <div>monitor:host</div> }));
vi.mock('./ConnectionStatusMonitor', () => ({ default: () => <div>monitor:links</div> }));
vi.mock('./EngineStatusMonitor', () => ({ default: () => <div>monitor:engines</div> }));
vi.mock('./AlertPanel', () => ({ default: () => <div>monitor:alerts</div> }));
vi.mock('./TokenUsagePanel', () => ({ default: () => <div>monitor:tokens</div> }));
vi.mock('./settings/AiAuditLogsPanel', () => ({ default: () => <div>panel:ai-logs</div> }));
vi.mock('./settings/SystemLogViewerPanel', () => ({ default: () => <div>panel:logs</div> }));

const perms = vi.hoisted(() => ({ systemLogs: true, aiLogs: true, menus: [] as string[] }));
vi.mock('../utils/authz', () => ({
  hasMenu: (key: string) => perms.menus.includes(key),
  canViewSystemLogs: () => perms.systemLogs,
  canViewAiAuditLogs: () => perms.aiLogs,
}));

import OpsMonitor from './OpsMonitor';

const LocationProbe = () => {
  const location = useLocation();
  return <div>location:{location.search}</div>;
};

const renderAt = (entry: string) =>
  render(
    <MemoryRouter initialEntries={[entry]}>
      <OpsMonitor />
      <LocationProbe />
    </MemoryRouter>,
  );

const tabNames = () => screen.getAllByRole('tab').map((tab) => tab.textContent ?? '');

describe('OpsMonitor 的「系统日志」通道', () => {
  beforeEach(() => {
    perms.systemLogs = true;
    perms.aiLogs = false;
    perms.menus = [];
  });
  afterEach(cleanup);

  it('有系统日志权限：出现「系统日志」通道，选中后渲染日志查看器', () => {
    renderAt('/system-monitor');
    expect(tabNames().some((name) => name.includes('系统日志'))).toBe(true);
    expect(screen.getByRole('tab', { name: /系统日志/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('panel:logs')).toBeInTheDocument();
  });

  it('没有系统日志权限：不出现该通道', () => {
    perms.systemLogs = false;
    perms.menus = ['system_monitor'];
    renderAt('/system-monitor');
    expect(screen.queryByRole('tab', { name: /系统日志/ })).not.toBeInTheDocument();
    expect(screen.queryByText('panel:logs')).not.toBeInTheDocument();
  });

  it('两个日志通道的权限各管各的：有 AI 日志权限不代表能看到系统日志', () => {
    perms.systemLogs = false;
    perms.aiLogs = true;
    renderAt('/system-monitor');
    expect(screen.queryByRole('tab', { name: /系统日志/ })).not.toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /AI 审计日志/ })).toBeInTheDocument();
  });

  it('通道超过 7 个（8 个）时折成两行：每行 4 个，行末与带底线的通道标出来', () => {
    perms.systemLogs = true;
    perms.aiLogs = true;
    perms.menus = ['system_monitor', 'system_monitor_task', 'system_monitor_resource', 'system_monitor_host', 'system_monitor_connection'];
    renderAt('/system-monitor');
    const tabs = screen.getAllByRole('tab');
    expect(tabs).toHaveLength(8);
    expect(screen.getByRole('tablist')).toHaveStyle({ '--ops-channel-cols': '4', '--ops-channel-count': '8' });
    // 第 4 个是第一行的行末，第 8 个是第二行的行末
    expect(tabs[3]).toHaveClass('ops-channel--row-end');
    expect(tabs[7]).toHaveClass('ops-channel--row-end');
    expect(tabs[0]).not.toHaveClass('ops-channel--row-end');
    // 第一行（前 4 个）下面还有通道，带底线；第二行不带
    tabs.slice(0, 4).forEach((tab) => expect(tab).toHaveClass('ops-channel--row-below'));
    tabs.slice(4).forEach((tab) => expect(tab).not.toHaveClass('ops-channel--row-below'));
  });

  it('通道不超过 7 个时保持单行：列数等于通道数，没有行末 / 底线标记', () => {
    perms.systemLogs = false;
    perms.aiLogs = true;
    perms.menus = ['system_monitor', 'system_monitor_task', 'system_monitor_resource', 'system_monitor_host', 'system_monitor_connection'];
    renderAt('/system-monitor');
    expect(screen.getAllByRole('tab')).toHaveLength(7);
    expect(screen.getByRole('tablist')).toHaveStyle({ '--ops-channel-cols': '7' });
    expect(screen.queryByRole('tab', { name: /系统日志/ })).not.toBeInTheDocument();
    const tabs = screen.getAllByRole('tab');
    tabs.forEach((tab) => expect(tab).not.toHaveClass('ops-channel--row-below'));
    // 单行只有最后一个是行末
    tabs.slice(0, -1).forEach((tab) => expect(tab).not.toHaveClass('ops-channel--row-end'));
    expect(tabs[tabs.length - 1]).toHaveClass('ops-channel--row-end');
  });

  it('深链 ?tab=logs 直达系统日志；点击另一通道时切换并把 tab 写进地址栏', () => {
    perms.aiLogs = true;
    renderAt('/system-monitor?tab=logs');
    expect(screen.getByText('panel:logs')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /AI 审计日志/ }));
    expect(screen.getByText('panel:ai-logs')).toBeInTheDocument();
    expect(screen.queryByText('panel:logs')).not.toBeInTheDocument();
    expect(screen.getByText('location:?tab=ai-logs')).toBeInTheDocument();
  });
});
