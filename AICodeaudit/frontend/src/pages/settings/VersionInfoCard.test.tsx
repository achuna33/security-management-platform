import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../hooks/useThemeTokens', async () => {
  const { SKIN_REGISTRY } = await import('../../themes');
  return { useThemeTokens: () => SKIN_REGISTRY['default-light'].tokens };
});

const api = vi.hoisted(() => ({ get: vi.fn() }));
vi.mock('../../utils/api', () => api);

import VersionInfoCard from './VersionInfoCard';

describe('VersionInfoCard（关于页的版本信息）', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });
  afterEach(cleanup);

  it('展示打包时固化的前端版本，以及后端返回的版本与构建时间', async () => {
    api.get.mockResolvedValue({ artifact: 'code-audit-backend', version: '2026.11-SNAPSHOT', buildTime: '2026-12-21T10:00:00' });
    render(<VersionInfoCard />);

    expect(screen.getByText(__APP_VERSION__)).toBeInTheDocument();
    expect(await screen.findByText('2026.11-SNAPSHOT')).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith('/api/system/version');
    expect(screen.getByText(/后端 2026\/12\/21/)).toBeInTheDocument();
  });

  it('后端是旧版本没有该接口：显示未获取到，不报错、不遮挡同页其他内容', async () => {
    api.get.mockRejectedValue(new Error('404 Not Found'));
    render(<VersionInfoCard />);

    expect(await screen.findByText(/未获取到/)).toBeInTheDocument();
    expect(screen.getByText(__APP_VERSION__)).toBeInTheDocument();
  });

  it('后端返回空字段时显示未知版本而不是空白', async () => {
    api.get.mockResolvedValue({});
    render(<VersionInfoCard />);

    expect(await screen.findByText('未知版本')).toBeInTheDocument();
  });
});
