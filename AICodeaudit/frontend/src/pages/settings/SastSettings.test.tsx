import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// jsdom 无 ResizeObserver：antd 表格 / 自适应文本域的尺寸监听依赖
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}
vi.stubGlobal('ResizeObserver', ResizeObserverStub);

vi.mock('../../hooks/useThemeTokens', async () => {
  const { SKIN_REGISTRY } = await import('../../themes');
  return { useThemeTokens: () => SKIN_REGISTRY['default-light'].tokens };
});

const api = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn(), post: vi.fn() }));
vi.mock('../../utils/api', () => api);

import SastSettingsPanel from './SastSettings';

const expandDiagnostics = async () => {
  fireEvent.click(screen.getByText('断链诊断'));
  return screen.findByRole('button', { name: /执行诊断/ });
};

describe('SAST 设置（断链诊断折叠、CodeQL 说明）', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.get.mockImplementation(async (url: string) =>
      url === '/api/system/sast/settings' ? { unpackMaxDepth: 2, defaultScanMode: 'full' } : {},
    );
  });
  afterEach(cleanup);

  it('默认只展示设置项：断链诊断是排障工具，收起不显示', async () => {
    render(<SastSettingsPanel />);
    await waitFor(() => expect(api.get).toHaveBeenCalledWith('/api/system/sast/settings'));
    expect(await screen.findByDisplayValue('2')).toBeInTheDocument();
    expect(screen.getByText('JAR/WAR 嵌套解包')).toBeInTheDocument();
    expect(screen.getByText('断链诊断')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /执行诊断/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /保存设置/ })).toBeInTheDocument();
  });

  it('展开后才出现「执行诊断」，展开本身不发起诊断请求', async () => {
    render(<SastSettingsPanel />);
    await waitFor(() => expect(api.get).toHaveBeenCalledWith('/api/system/sast/settings'));
    const diagnose = await expandDiagnostics();
    expect(diagnose).toBeInTheDocument();
    const urls = api.get.mock.calls.map((call) => String(call[0]));
    expect(urls.some((url) => url.startsWith('/api/sast/chain-diagnostics'))).toBe(false);
  });

  it('原 CodeQL 页的说明并入本页：CLI 不可用，规则去「SAST 规则中心」', async () => {
    render(<SastSettingsPanel />);
    await waitFor(() => expect(api.get).toHaveBeenCalled());
    expect(screen.getByText(/CodeQL CLI 的状态查询与安装在当前版本不提供/)).toBeInTheDocument();
    expect(screen.getByText(/SAST 规则中心/)).toBeInTheDocument();
  });

  it('保存时仍调用 SAST 设置接口', async () => {
    api.put.mockResolvedValue({ unpackMaxDepth: 2, defaultScanMode: 'full' });
    render(<SastSettingsPanel />);
    await waitFor(() => expect(screen.getByDisplayValue('2')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: /保存设置/ }));
    await waitFor(() => expect(api.put).toHaveBeenCalledWith('/api/system/sast/settings', expect.anything()));
  });
});
