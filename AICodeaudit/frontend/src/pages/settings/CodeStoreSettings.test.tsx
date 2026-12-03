import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import CodeStoreSettingsPanel from './CodeStoreSettings';
import { get, put } from '../../utils/api';
import { SENSITIVE_MASKED_VALUE } from '../../constants/sensitiveValue';

// 面板只用主题 token 取卡片底色；测试不挂 ThemeProvider，给一组最小桩值
vi.mock('../../hooks/useThemeTokens', () => ({
  useThemeTokens: () => ({ color: { bg: { muted: '#fafafa' } } }),
}));

vi.mock('../../utils/api', () => ({ get: vi.fn(), put: vi.fn() }));
vi.mock('../../utils/settingsUsage', () => ({
  toastSettingsError: vi.fn(),
  toastSettingsSuccess: vi.fn(),
}));

const SECRET_KEY = 'ai.audit.code-store-blob-secret-key';

function mockSettings(values: Record<string, string>) {
  vi.mocked(get).mockImplementation(async (url: string) => {
    if (url.includes('/blob-status')) {
      return { blobStore: { endpoint: '', probe: null } };
    }
    const key = url.split('/key/')[1];
    return { settingKey: key, settingValue: values[key] ?? '' };
  });
}

describe('CodeStoreSettings SecretKey 不回显（TODO-241 / OPS-28）', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(put).mockResolvedValue({});
  });
  afterEach(cleanup);

  it('读到占位符时提示「已配置」，表单不回填占位符本身', async () => {
    mockSettings({
      'ai.audit.code-store-blob-backend': 'object',
      [SECRET_KEY]: SENSITIVE_MASKED_VALUE,
      'ai.audit.code-store-blob-access-key': 'AKIA-example',
    });
    render(<CodeStoreSettingsPanel />);

    expect(
      await screen.findByText('已配置。出于安全考虑不回显，留空保持不变；输入新值即替换'),
    ).toBeInTheDocument();
    expect(screen.queryByDisplayValue(SENSITIVE_MASKED_VALUE)).not.toBeInTheDocument();
    expect(screen.getByDisplayValue('AKIA-example')).toBeInTheDocument();
  });

  it('已配置时留空保存不会被必填校验拦住，密钥以空值提交（服务端保持原值）', async () => {
    mockSettings({
      'ai.audit.code-store-blob-backend': 'object',
      'ai.audit.code-store-blob-bucket': 'aicodeaudit-derived',
      [SECRET_KEY]: SENSITIVE_MASKED_VALUE,
      'ai.audit.code-store-blob-access-key': 'AKIA-example',
    });
    render(<CodeStoreSettingsPanel />);
    await screen.findByText('已配置。出于安全考虑不回显，留空保持不变；输入新值即替换');

    fireEvent.click(screen.getByRole('button', { name: /保存/ }));

    await waitFor(() => expect(put).toHaveBeenCalledTimes(1));
    const [url, body] = vi.mocked(put).mock.calls[0] as unknown as [string, Record<string, string>];
    expect(url).toBe('/api/system-settings/batch');
    expect(body[SECRET_KEY]).toBe('');
    expect(body['ai.audit.code-store-blob-access-key']).toBe('AKIA-example');
  });

  it('未配置时仍然是必填', async () => {
    mockSettings({
      'ai.audit.code-store-blob-backend': 'object',
      'ai.audit.code-store-blob-bucket': 'aicodeaudit-derived',
      'ai.audit.code-store-blob-access-key': 'AKIA-example',
      [SECRET_KEY]: '',
    });
    render(<CodeStoreSettingsPanel />);
    await screen.findByDisplayValue('AKIA-example');

    fireEvent.click(screen.getByRole('button', { name: /保存/ }));

    expect(await screen.findByText('私有桶需要 SecretKey')).toBeInTheDocument();
    expect(put).not.toHaveBeenCalled();
  });
});
