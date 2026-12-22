import { describe, expect, it, vi } from 'vitest';
import { getPublic } from '../utils/api';
import { DEFAULT_SYSTEM_ICON, DEFAULT_SYSTEM_ICON_PATH, fetchUiConfig, resolveSystemIconUrl } from './themePreferences';

vi.mock('../utils/api', () => ({
  getPublic: vi.fn(),
  put: vi.fn(),
  get: vi.fn(),
}));

const getPublicMock = vi.mocked(getPublic);

describe('默认系统图标地址归一', () => {
  it('后端回传不带版本号的默认路径 → 用带版本号的地址', () => {
    expect(resolveSystemIconUrl(DEFAULT_SYSTEM_ICON_PATH)).toBe(DEFAULT_SYSTEM_ICON);
    expect(resolveSystemIconUrl('  /system-icon.png?v=1  ')).toBe(DEFAULT_SYSTEM_ICON);
    expect(DEFAULT_SYSTEM_ICON).toBe('/system-icon.png?v=2');
  });

  it('自定义图标原样保留', () => {
    expect(resolveSystemIconUrl('/api/system/ui-icon?v=1734900000000')).toBe('/api/system/ui-icon?v=1734900000000');
    expect(resolveSystemIconUrl(' https://cdn.example.com/logo.svg ')).toBe('https://cdn.example.com/logo.svg');
  });

  it('空值回退默认', () => {
    expect(resolveSystemIconUrl('')).toBe(DEFAULT_SYSTEM_ICON);
    expect(resolveSystemIconUrl('   ')).toBe(DEFAULT_SYSTEM_ICON);
    expect(resolveSystemIconUrl(undefined)).toBe(DEFAULT_SYSTEM_ICON);
  });
});

describe('fetchUiConfig 的图标地址', () => {
  it('库里存着旧默认值时也归一到带版本号的地址', async () => {
    getPublicMock.mockResolvedValueOnce({
      defaultSkin: 'default-dark',
      systemTitle: '',
      systemIconUrl: DEFAULT_SYSTEM_ICON_PATH,
    } as never);
    await expect(fetchUiConfig()).resolves.toEqual({
      defaultSkin: 'default-dark',
      systemTitle: '随影·代码审计系统',
      systemIconUrl: DEFAULT_SYSTEM_ICON,
    });
  });

  it('已上传自定义图标时不改动', async () => {
    getPublicMock.mockResolvedValueOnce({
      defaultSkin: '',
      systemTitle: ' 审计平台 ',
      systemIconUrl: '/api/system/ui-icon?v=7',
    } as never);
    await expect(fetchUiConfig()).resolves.toEqual({
      defaultSkin: 'default-light',
      systemTitle: '审计平台',
      systemIconUrl: '/api/system/ui-icon?v=7',
    });
  });

  it('接口不可用时回退默认', async () => {
    getPublicMock.mockRejectedValueOnce(new Error('network'));
    await expect(fetchUiConfig()).resolves.toMatchObject({ systemIconUrl: DEFAULT_SYSTEM_ICON });
  });
});
