import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// jsdom 无 ResizeObserver：antd Tabs / 文本域的自适应尺寸监听依赖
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
vi.mock('../../utils/api', () => ({ createAuthHeaders: () => ({ Authorization: 'Bearer test' }) }));

import SystemLogViewerPanel from './SystemLogViewerPanel';

const logResponse = (content: string, extra: Record<string, unknown> = {}) => ({
  ok: true,
  status: 200,
  json: async () => ({ content, resolvedFiles: ['/logs/error.log'], source: 'platform', ...extra }),
});

const requestedUrl = (call: unknown[]) => String(call[0]);

describe('SystemLogViewerPanel（系统日志查看器，现挂在运维监控）', () => {
  const fetchMock = vi.fn();
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal('fetch', fetchMock);
  });
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('挂载即按默认条件读取一次：error.log、今天、500 行，并带上鉴权头', async () => {
    fetchMock.mockResolvedValue(logResponse('line-1\nline-2'));
    render(<SystemLogViewerPanel />);

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const url = new URL(requestedUrl(fetchMock.mock.calls[0]), 'http://localhost');
    expect(url.pathname).toBe('/api/system/logs');
    expect(url.searchParams.get('type')).toBe('error');
    expect(url.searchParams.get('lines')).toBe('500');
    expect(url.searchParams.get('date')).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(fetchMock.mock.calls[0][1]).toEqual({ headers: { Authorization: 'Bearer test' } });

    await waitFor(() => expect(screen.getByRole('textbox', { name: '日志内容' })).toHaveValue('line-1\nline-2'));
    expect(screen.getByText(/已读文件：\/logs\/error\.log/)).toBeInTheDocument();
  });

  it('切换筛选条件不自动请求，点「刷新」才按新条件读取', async () => {
    fetchMock.mockResolvedValue(logResponse('content'));
    render(<SystemLogViewerPanel />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));

    // 行数下拉改成 100（antd Select：展开后点选项）
    fireEvent.mouseDown(screen.getByRole('combobox', { name: '日志行数' }));
    await waitFor(() => expect(document.querySelector('.ant-select-item-option[title="100"]')).not.toBeNull());
    fireEvent.click(document.querySelector('.ant-select-item-option[title="100"]') as HTMLElement);
    expect(fetchMock).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: /刷 新/ }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    const url = new URL(requestedUrl(fetchMock.mock.calls[1]), 'http://localhost');
    expect(url.searchParams.get('lines')).toBe('100');
    expect(url.searchParams.get('type')).toBe('error');
  });

  it('接口返回错误时不抛出，清空内容并给出提示', async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 400, json: async () => ({ message: '不支持的日志类型' }) });
    render(<SystemLogViewerPanel />);

    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    await waitFor(() => expect(screen.getByText('不支持的日志类型')).toBeInTheDocument());
    expect(screen.getByRole('textbox', { name: '日志内容' })).toHaveValue('');
  });
});
