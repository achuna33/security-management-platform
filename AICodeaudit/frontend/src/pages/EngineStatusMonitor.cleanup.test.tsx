/**
 * EngineStatusMonitor「清理离线记录」测试（vitest + @testing-library）：
 * 1. 弹窗默认值对齐页面 KPI 所见（0 天 + 不保留 GRACEFUL_SHUTDOWN），打开即覆盖全部离线；
 * 2. matched=0 时按 groups 数据拆解原因（多少条被保留项/天数窗口挡住），不再只有一句"无匹配"；
 * 3. matched>0 且勾选保留时，提示被保留的 GRACEFUL_SHUTDOWN 条数；
 * 4. 确认后 POST /api/system-monitor/engines/instances/cleanup 并刷新列表。
 */
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import React from 'react';

const getMock = vi.fn();
const postMock = vi.fn();

vi.mock('../utils/api', () => ({
  get: (...args: unknown[]) => getMock(...args),
  post: (...args: unknown[]) => postMock(...args),
  del: vi.fn(),
}));

vi.mock('../hooks/useThemeTokens', () => ({
  useThemeTokens: () => ({
    color: {
      primary: '#1677ff',
      text: { primary: '#222', secondary: '#888', tertiary: '#aaa' },
      status: { error: '#ff4d4f', info: '#1677ff', success: '#52c41a', warning: '#faad14' },
    },
  }),
}));

import EngineStatusMonitor from './EngineStatusMonitor';

const DAY = 86400;

const ENGINES = {
  summary: { total: 4, online: 1, offline: 3 },
  groups: [
    {
      engineCode: 'PYTHON_SAST',
      engineName: 'Python 静态分析引擎',
      instances: [
        { instanceKey: 'py-graceful:18090', status: 'OFFLINE', offlineReason: 'GRACEFUL_SHUTDOWN', heartbeatAgeSeconds: 30 * DAY },
        { instanceKey: 'py-timeout:18090', status: 'OFFLINE', offlineReason: 'HEARTBEAT_TIMEOUT', heartbeatAgeSeconds: 3600 },
        { instanceKey: 'py-live:18090', status: 'ONLINE', heartbeatAgeSeconds: 5 },
      ],
    },
    {
      engineCode: 'JAVA_DEEP',
      engineName: 'Java 高精度引擎',
      instances: [
        { instanceKey: 'java-graceful:18083', status: 'OFFLINE', offlineReason: 'GRACEFUL_SHUTDOWN', heartbeatAgeSeconds: 20 * DAY },
      ],
    },
  ],
};

/** 与后端 cleanupOfflineInstances 同口径：按 query 参数计算 matched（用于 preview mock）。 */
function previewMatched(query: string): number {
  const params = new URLSearchParams(query);
  const engineCode = params.get('engineCode') || undefined;
  const days = Number(params.get('offlineBeforeDays') ?? '7');
  const keepGraceful = params.get('keepGraceful') !== 'false';
  let matched = 0;
  for (const group of ENGINES.groups) {
    if (engineCode && group.engineCode !== engineCode) continue;
    for (const instance of group.instances) {
      if (instance.status !== 'OFFLINE') continue;
      if (keepGraceful && instance.offlineReason === 'GRACEFUL_SHUTDOWN') continue;
      if (days > 0 && instance.heartbeatAgeSeconds != null && instance.heartbeatAgeSeconds < days * DAY) continue;
      matched += 1;
    }
  }
  return matched;
}

function stubApis() {
  getMock.mockImplementation((url: string) => {
    if (url === '/api/system-monitor/engines') return Promise.resolve(ENGINES);
    if (url.startsWith('/api/system-monitor/engines/instances/cleanup/preview')) {
      const matched = previewMatched(url.slice(url.indexOf('?') + 1));
      return Promise.resolve({ matched, deleted: 0, dryRun: true, byEngine: matched > 0 ? { PYTHON_SAST: matched } : {} });
    }
    if (url.startsWith('/api/system-monitor/engines/install-commands')) return Promise.resolve([]);
    return Promise.resolve({});
  });
}

async function openCleanupDialog() {
  render(<EngineStatusMonitor embedded />);
  const button = await screen.findByRole('button', { name: /清理离线记录/ });
  await waitFor(() => expect(button).not.toBeDisabled());
  await userEvent.click(button);
  await screen.findByText('清理离线实例记录');
}

beforeEach(() => {
  getMock.mockReset();
  postMock.mockReset();
  stubApis();
});

afterEach(() => {
  cleanup();
  document.body.innerHTML = '';
});

describe('EngineStatusMonitor 清理离线记录', () => {
  it('默认 0 天 + 不保留 GRACEFUL_SHUTDOWN，打开即覆盖全部离线（预览参数与按钮计数）', async () => {
    await openCleanupDialog();
    await waitFor(() => {
      expect(screen.getByRole('button', { name: '删除 3 条' })).toBeInTheDocument();
    });
    const previewCall = getMock.mock.calls.find(([url]) => String(url).includes('cleanup/preview'));
    expect(String(previewCall?.[0])).toContain('offlineBeforeDays=0');
    expect(String(previewCall?.[0])).toContain('keepGraceful=false');
  });

  it('matched=0 时拆解原因：保留项挡住的条数 + 天数窗口挡住的条数，并给出取消勾选引导', async () => {
    await openCleanupDialog();
    // 复现旧默认：离线超过 7 天 + 保留 GRACEFUL_SHUTDOWN → 0 条匹配
    const daysInput = screen.getByRole('spinbutton');
    await userEvent.clear(daysInput);
    await userEvent.type(daysInput, '7');
    await userEvent.click(screen.getByRole('checkbox'));

    const explain = await screen.findByText(/当前条件无匹配记录/);
    expect(explain.textContent).toContain('离线 3 条中');
    expect(explain.textContent).toContain('2 条为 GRACEFUL_SHUTDOWN（勾选了保留）');
    expect(explain.textContent).toContain('1 条离线不足 7 天');
    expect(explain.textContent).toContain('取消勾选「保留 GRACEFUL_SHUTDOWN 记录」');
    // 0 条匹配时删除按钮禁用
    expect(screen.getByRole('button', { name: '删除 0 条' })).toBeDisabled();
  });

  it('勾选保留且仍有匹配时，预览行提示被保留的 GRACEFUL_SHUTDOWN 条数', async () => {
    await openCleanupDialog();
    // 默认 0 天 + 勾选保留 → 仅剩 HEARTBEAT_TIMEOUT 1 条匹配，2 条被保留
    await userEvent.click(screen.getByRole('checkbox'));
    const preview = await screen.findByText(/预览：将匹配 1 条/);
    expect(preview.textContent).toContain('另有 2 条 GRACEFUL_SHUTDOWN 记录被保留');
  });

  it('确认清理后 POST cleanup 并刷新引擎列表、关闭弹窗', async () => {
    await openCleanupDialog();
    const enginesCallsBefore = getMock.mock.calls.filter(([url]) => url === '/api/system-monitor/engines').length;
    postMock.mockResolvedValueOnce({ matched: 3, deleted: 3, dryRun: false, byEngine: { PYTHON_SAST: 2, JAVA_DEEP: 1 } });

    await userEvent.click(await screen.findByRole('button', { name: '删除 3 条' }));

    await waitFor(() => {
      expect(postMock).toHaveBeenCalledWith('/api/system-monitor/engines/instances/cleanup', {
        engineCode: undefined,
        offlineBeforeDays: 0,
        keepGraceful: false,
      });
    });
    await waitFor(() => {
      const enginesCallsAfter = getMock.mock.calls.filter(([url]) => url === '/api/system-monitor/engines').length;
      expect(enginesCallsAfter).toBeGreaterThan(enginesCallsBefore);
    });
    // jsdom 不跑 Modal 关闭动画，DOM 不会卸载；以成功 toast 断言走完 handleCleanup
    //（其中已含 setCleanupOpen(false) 关闭弹窗）
    expect(await screen.findByText(/已清理 3 条离线实例记录/)).toBeInTheDocument();
  });
});
