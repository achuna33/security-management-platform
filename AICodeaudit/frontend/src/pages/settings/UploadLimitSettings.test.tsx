import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// jsdom 无 ResizeObserver：antd 自适应文本域等组件的尺寸监听依赖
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

const api = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn() }));
vi.mock('../../utils/api', () => api);

const usage = vi.hoisted(() => ({ toastSettingsSuccess: vi.fn(), toastSettingsError: vi.fn() }));
vi.mock('../../utils/settingsUsage', () => usage);

import UploadLimitSettingsPanel from './UploadLimitSettings';

const HARD_LIMIT = {
  settingKey: 'upload.max-size-mb',
  maxSizeMb: 2048,
  maxSizeBytes: 2147483648,
  hardLimitMb: 2048,
};

const changeLimitTo = async (value: string) => {
  const input = await screen.findByDisplayValue(String(HARD_LIMIT.maxSizeMb));
  fireEvent.change(input, { target: { value } });
  fireEvent.blur(input);
};

const clickSave = () => fireEvent.click(screen.getByRole('button', { name: /保存设置/ }));

describe('平台设置 → 扫描 → 上传限制', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.get.mockResolvedValue(HARD_LIMIT);
  });
  afterEach(cleanup);

  it('回显当前生效上限与可调范围', async () => {
    render(<UploadLimitSettingsPanel />);

    expect(await screen.findByDisplayValue('2048')).toBeInTheDocument();
    expect(api.get).toHaveBeenCalledWith('/api/system/upload-limit');
    expect(screen.getByText(/可设范围 1–2048 MB/)).toBeInTheDocument();
  });

  it('保存走通用设置通道，成功后提示已生效', async () => {
    api.put.mockResolvedValue({ 'upload.max-size-mb': true });
    render(<UploadLimitSettingsPanel />);
    await changeLimitTo('512');

    clickSave();

    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith('/api/system-settings/batch', { 'upload.max-size-mb': '512' }),
    );
    await waitFor(() =>
      expect(usage.toastSettingsSuccess).toHaveBeenCalledWith('upload-limit', 'save', '代码包大小上限已设为 512MB'),
    );
    expect(usage.toastSettingsError).not.toHaveBeenCalled();
  });

  it('服务端拒绝（越界 / 无权限）：按失败提示，不报成功', async () => {
    api.put.mockResolvedValue({ 'upload.max-size-mb': false });
    render(<UploadLimitSettingsPanel />);
    await changeLimitTo('512');

    clickSave();

    await waitFor(() =>
      expect(usage.toastSettingsError).toHaveBeenCalledWith('upload-limit', 'save', expect.stringContaining('保存失败')),
    );
    expect(usage.toastSettingsSuccess).not.toHaveBeenCalled();
  });

  it('超出可调范围的输入在输入框里就被夹回硬上限，不会发出越界值', async () => {
    api.put.mockResolvedValue({ 'upload.max-size-mb': true });
    render(<UploadLimitSettingsPanel />);
    await changeLimitTo('4096');
    await waitFor(() => expect(screen.getByDisplayValue('2048')).toBeInTheDocument());

    clickSave();

    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith('/api/system-settings/batch', { 'upload.max-size-mb': '2048' }),
    );
  });

  it('恢复默认 = 把上限保存为硬上限', async () => {
    api.get.mockResolvedValue({ ...HARD_LIMIT, maxSizeMb: 500, maxSizeBytes: 500 * 1024 * 1024 });
    api.put.mockResolvedValue({ 'upload.max-size-mb': true });
    render(<UploadLimitSettingsPanel />);
    await screen.findByDisplayValue('500');

    fireEvent.click(screen.getByRole('button', { name: /恢复默认/ }));
    // antd 给两个汉字的按钮自动插空格（「恢 复」），按钮名用正则匹配
    fireEvent.click(await screen.findByRole('button', { name: /^恢\s*复$/ }));

    await waitFor(() =>
      expect(api.put).toHaveBeenCalledWith('/api/system-settings/batch', { 'upload.max-size-mb': '2048' }),
    );
  });
});
