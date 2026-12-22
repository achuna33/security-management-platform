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

const api = vi.hoisted(() => ({ get: vi.fn(), put: vi.fn(), post: vi.fn(), postForm: vi.fn(), del: vi.fn() }));
vi.mock('../../utils/api', () => api);

import ScaSettingsPanel from './ScaSettings';
import VulnIntelLibrarySettingsPanel from './VulnIntelLibrarySettings';

const settings = {
  scanEnabled: true,
  failSoft: true,
  maxPackages: 2000,
  jarUnpackMaxDepth: 3,
  includeTestScope: false,
  requireResolvedVersion: true,
  reachabilityEnabled: true,
  syncToAiQueue: false,
  vulnIntelEnabled: true,
  localFirst: true,
  onlineFallback: false,
  syftEnabled: false,
  syftBinary: 'syft',
  syftTimeoutSeconds: 180,
  nexusEnabled: false,
  nexusVersion: 'AUTO',
  nexusBaseUrl: '',
  nexusRepository: 'maven-public',
  nexusUsername: '',
  nexusPasswordConfigured: false,
  nexusTimeoutSeconds: 15,
};

const INTEL_URLS = ['/api/vuln-intel/sync-settings', '/api/vuln-intel/sync/history', '/api/vuln-intel/status'];

describe('SCA 设置（拆分后只剩扫描行为）', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.get.mockImplementation(async (url: string) =>
      url === '/api/system/sca/settings' ? { ...settings, intelStatus: null } : {},
    );
  });
  afterEach(cleanup);

  it('只读取 SCA 设置接口，不再请求漏洞情报库的同步设置与记录', async () => {
    render(<ScaSettingsPanel />);
    await waitFor(() => expect(api.get).toHaveBeenCalledWith('/api/system/sca/settings'));
    await waitFor(() => expect(screen.getByDisplayValue('2000')).toBeInTheDocument());
    const urls = api.get.mock.calls.map((call) => String(call[0]));
    INTEL_URLS.forEach((url) => expect(urls).not.toContain(url));
  });

  it('页面上不再有同步 / 导入 / 同步记录这些漏洞情报库的内容', async () => {
    render(<ScaSettingsPanel />);
    await waitFor(() => expect(screen.getByDisplayValue('2000')).toBeInTheDocument());
    ['检查并同步', '强制全量同步', '保存网络设置', '漏洞库同步记录', '手动上传导入'].forEach((text) =>
      expect(screen.queryByText(text)).not.toBeInTheDocument(),
    );
  });

  it('展开「漏洞情报匹配」后有直达漏洞情报库的入口', async () => {
    const onOpenIntelLibrary = vi.fn();
    render(<ScaSettingsPanel onOpenIntelLibrary={onOpenIntelLibrary} />);
    await waitFor(() => expect(screen.getByDisplayValue('2000')).toBeInTheDocument());

    fireEvent.click(screen.getByText('漏洞情报匹配'));
    fireEvent.click(await screen.findByRole('button', { name: /管理本地漏洞库/ }));
    expect(onOpenIntelLibrary).toHaveBeenCalledTimes(1);
  });

  it('本地漏洞库过期时给出提示并可一键前往漏洞情报库', async () => {
    const onOpenIntelLibrary = vi.fn();
    api.get.mockImplementation(async () => ({
      ...settings,
      intelStatus: { enabled: true, syncing: false, totalEntries: 1200, cveMetadataCount: 0, entriesByEcosystem: {}, lastSuccessSync: {}, stale: true, daysSinceLastSuccessSync: 12, staleThresholdDays: 7 },
    }));
    render(<ScaSettingsPanel onOpenIntelLibrary={onOpenIntelLibrary} />);

    const alert = await screen.findByText('本地漏洞库：漏洞库已 12 天未更新');
    expect(alert).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: /前往漏洞情报库/ }));
    expect(onOpenIntelLibrary).toHaveBeenCalledTimes(1);
  });

  it('漏洞库状态正常时不显示过期提示', async () => {
    api.get.mockImplementation(async () => ({
      ...settings,
      intelStatus: { enabled: true, syncing: false, totalEntries: 1200, cveMetadataCount: 0, entriesByEcosystem: {}, lastSuccessSync: {}, stale: false, daysSinceLastSuccessSync: 1 },
    }));
    render(<ScaSettingsPanel />);
    await waitFor(() => expect(screen.getByDisplayValue('2000')).toBeInTheDocument());
    await waitFor(() => expect(api.get).toHaveBeenCalled());
    expect(screen.queryByText(/本地漏洞库：/)).not.toBeInTheDocument();
  });

  it('保存时仍调用 SCA 设置接口（接口与字段未变）', async () => {
    api.put.mockResolvedValue({ ...settings, intelStatus: null });
    render(<ScaSettingsPanel />);
    await waitFor(() => expect(screen.getByDisplayValue('2000')).toBeInTheDocument());
    fireEvent.click(screen.getByRole('button', { name: /保存设置/ }));
    await waitFor(() => expect(api.put).toHaveBeenCalledTimes(1));
    const [url, body] = api.put.mock.calls[0] as unknown as [string, Record<string, unknown>];
    expect(url).toBe('/api/system/sca/settings');
    expect(body).toMatchObject({ scanEnabled: true, maxPackages: 2000, jarUnpackMaxDepth: 3, nexusPassword: undefined });
  });
});

const intelCtx = vi.hoisted(() => ({
  status: null as unknown,
  syncing: false,
  loading: false,
  canSync: true,
  startSync: vi.fn(async () => undefined),
  refreshStatus: vi.fn(async () => null),
}));

vi.mock('../../contexts/VulnIntelSyncContext', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../contexts/VulnIntelSyncContext')>()),
  useVulnIntelSync: () => intelCtx,
}));

describe('漏洞情报库（从 SCA 拆出的独立页）', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    intelCtx.canSync = true;
    intelCtx.syncing = false;
    intelCtx.loading = false;
    intelCtx.status = {
      enabled: true,
      syncing: false,
      totalEntries: 123456,
      cveMetadataCount: 789,
      entriesByEcosystem: { Maven: 1000 },
      lastSuccessSync: {},
      lastSuccessSyncAt: '2026-12-20T08:00:00',
      daysSinceLastSuccessSync: 2,
      stale: false,
      scheduledSyncEnabled: true,
    };
    api.get.mockImplementation(async (url: string) => {
      if (url === '/api/vuln-intel/sync-settings') {
        return { ignoreSystemProxy: true, proxyEnabled: false, proxyHost: '', proxyPort: 7891, proxyUsername: '', proxyPasswordConfigured: false, osvBucketBase: '', downloadUrls: [] };
      }
      if (url.startsWith('/api/vuln-intel/sync/history')) {
        return { content: [{ id: 7, operation: 'sync', ecosystem: 'Maven', status: 'success', filesProcessed: 3, entriesUpserted: 1000, durationSeconds: 42 }], totalElements: 1, totalPages: 1, currentPage: 0, size: 10 };
      }
      return {};
    });
  });
  afterEach(cleanup);

  it('三块内容都在：数据库条目、同步与离线导入、同步记录', async () => {
    const { container } = render(<VulnIntelLibrarySettingsPanel />);
    expect(await screen.findByText('本地漏洞库 · 数据库条目')).toBeInTheDocument();
    expect(screen.getByText('漏洞库同步 · 网络与离线导入')).toBeInTheDocument();
    expect(screen.getByText('漏洞库同步记录')).toBeInTheDocument();
    // Statistic 按位分段渲染，这里按整块文本断言
    expect(container.textContent).toContain('123,456');
    expect(await screen.findByText('在线同步')).toBeInTheDocument();
    expect(screen.getByText(/42 秒/)).toBeInTheDocument();
  });

  it('进入页面读取同步设置、同步记录，并刷新一次漏洞库状态', async () => {
    render(<VulnIntelLibrarySettingsPanel />);
    await waitFor(() => expect(api.get).toHaveBeenCalledWith('/api/vuln-intel/sync-settings'));
    expect(intelCtx.refreshStatus).toHaveBeenCalled();
    const urls = api.get.mock.calls.map((call) => String(call[0]));
    expect(urls.some((url) => url.startsWith('/api/vuln-intel/sync/history?page=0&size=10'))).toBe(true);
    // 不再读取 SCA 设置
    expect(urls).not.toContain('/api/system/sca/settings');
  });

  it('点「检查并同步」与「强制全量同步」分别以 false / true 调用同步', async () => {
    render(<VulnIntelLibrarySettingsPanel />);
    fireEvent.click(await screen.findByRole('button', { name: /检查并同步/ }));
    fireEvent.click(screen.getByRole('button', { name: /强制全量同步/ }));
    expect(intelCtx.startSync).toHaveBeenCalledTimes(2);
    expect(intelCtx.startSync).toHaveBeenNthCalledWith(1, false);
    expect(intelCtx.startSync).toHaveBeenNthCalledWith(2, true);
  });

  it('没有同步权限时只看得到条目统计，同步按钮与网络 / 记录区块不渲染', async () => {
    intelCtx.canSync = false;
    const { container } = render(<VulnIntelLibrarySettingsPanel />);
    await waitFor(() => expect(container.textContent).toContain('123,456'));
    expect(screen.queryByRole('button', { name: /检查并同步/ })).not.toBeInTheDocument();
    expect(screen.queryByText('漏洞库同步 · 网络与离线导入')).not.toBeInTheDocument();
    expect(screen.queryByText('漏洞库同步记录')).not.toBeInTheDocument();
  });
});
