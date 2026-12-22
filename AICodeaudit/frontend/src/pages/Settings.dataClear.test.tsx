import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// jsdom 无 ResizeObserver：antd 弹窗 / 输入框的尺寸监听依赖
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}
vi.stubGlobal('ResizeObserver', ResizeObserverStub);

// 各设置面板替换成带名字的占位：这里只验证「数据清理」的破坏性确认与任务监控跳转过来的深链
vi.mock('./settings/AboutLicenseSettings', () => ({ default: () => <div>panel:license</div> }));
vi.mock('./settings/BrandingAppearanceSettings', () => ({ default: () => <div>panel:system-info</div> }));
vi.mock('./settings/AuthSettings', () => ({ default: () => <div>panel:auth-security</div> }));
vi.mock('./settings/SastSettings', () => ({ default: () => <div>panel:sast</div> }));
vi.mock('./settings/ScaSettings', () => ({ default: () => <div>panel:sca</div> }));
vi.mock('./settings/VulnIntelLibrarySettings', () => ({ default: () => <div>panel:vuln-intel</div> }));
vi.mock('./settings/ComponentIgnoreRulesPanel', () => ({ default: () => <div>panel:component-ignore</div> }));
vi.mock('./settings/AiModelSettings', () => ({ default: () => <div>panel:ai-providers</div> }));
vi.mock('./settings/AuditSkillHubPanel', () => ({ default: () => <div>panel:audit-skills</div> }));
vi.mock('./settings/RuntimeParamsSettings', () => ({ default: () => <div>panel:ai-patrol</div> }));
vi.mock('./settings/WebhookSettings', () => ({ default: () => <div>panel:webhooks</div> }));
vi.mock('./settings/VulnOpsSettings', () => ({ default: () => <div>panel:vuln-ops</div> }));
vi.mock('./settings/CodeStoreSettings', () => ({ default: () => <div>panel:code-store</div> }));
vi.mock('../components/WorkbenchPageHeader', () => ({ default: () => <div>page-header</div> }));

vi.mock('../hooks/useThemeTokens', async () => {
  const { SKIN_REGISTRY } = await import('../themes');
  return { useThemeTokens: () => SKIN_REGISTRY['default-light'].tokens };
});

const authz = vi.hoisted(() => ({ canClear: true }));
vi.mock('../utils/authz', () => ({
  canClearSystemData: () => authz.canClear,
}));

const api = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn(), put: vi.fn(), del: vi.fn() }));
vi.mock('../utils/api', () => ({ ...api, createAuthHeaders: () => ({ Authorization: 'Bearer test' }) }));

vi.mock('../utils/settingsUsage', () => ({
  reportSettingsPanelView: vi.fn(),
  toastSettingsSuccess: vi.fn(),
  toastSettingsError: vi.fn(),
  toastSettingsWarning: vi.fn(),
}));

import Settings from './Settings';

const LocationProbe = () => {
  const location = useLocation();
  return <div>location:{location.pathname}{location.search}</div>;
};

const renderAt = (entry: string, canClear = true) => {
  authz.canClear = canClear;
  return render(
    <MemoryRouter initialEntries={[entry]}>
      <Routes>
        <Route
          path="/settings"
          element={
            <>
              <Settings />
              <LocationProbe />
            </>
          }
        />
      </Routes>
    </MemoryRouter>,
  );
};

const fetchMock = vi.fn();

const openConfirmFromPanel = async () => {
  fireEvent.click(screen.getByRole('button', { name: '清除审计任务数据' }));
  return screen.findByRole('button', { name: '确认执行' });
};

describe('Settings 数据清理：清除审计任务数据（破坏性确认只在这里实现）', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authz.canClear = true;
    api.get.mockImplementation(async (url: string) =>
      url === '/api/audit-tasks/metrics' ? { totalCount: 412, runningCount: 1 } : [],
    );
    fetchMock.mockResolvedValue({ ok: true });
    vi.stubGlobal('fetch', fetchMock);
  });
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('打开确认：不可恢复警告 + 数量预览；短语未输入时不可确认，取消不发请求', async () => {
    renderAt('/settings?tab=neo4j');
    const okButton = (await openConfirmFromPanel()) as HTMLButtonElement;

    expect(screen.getAllByText(/不可恢复/).length).toBeGreaterThan(0);
    expect(await screen.findByText(/当前共有/)).toHaveTextContent('412');
    expect(screen.getByText(/1 个任务正在运行/)).toBeInTheDocument();
    expect(okButton.disabled).toBe(true);
    fireEvent.click(okButton);
    expect(fetchMock).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole('button', { name: '取 消' }));
    await waitFor(() => expect(screen.queryByPlaceholderText('清除审计任务')).not.toBeInTheDocument());
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('输入不匹配的短语仍不可确认；输入确认短语后才 POST /api/clear/audit-tasks', async () => {
    renderAt('/settings?tab=neo4j');
    await openConfirmFromPanel();
    const input = screen.getByPlaceholderText('清除审计任务');

    fireEvent.change(input, { target: { value: '清空' } });
    expect((screen.getByRole('button', { name: '确认执行' }) as HTMLButtonElement).disabled).toBe(true);
    expect(fetchMock).not.toHaveBeenCalled();

    fireEvent.change(input, { target: { value: '清除审计任务' } });
    fireEvent.click(screen.getByRole('button', { name: '确认执行' }));

    await waitFor(() => {
      expect(fetchMock).toHaveBeenCalledWith('/api/clear/audit-tasks', {
        method: 'POST',
        headers: { Authorization: 'Bearer test' },
      });
    });
  });

  it('任务监控「清空数据」跳转过来（op=audit-tasks）：直接打开同一个确认弹窗，并把 op 从地址栏移除', async () => {
    renderAt('/settings?tab=neo4j&op=audit-tasks');

    expect(await screen.findByPlaceholderText('清除审计任务')).toBeInTheDocument();
    expect(await screen.findByText(/当前共有/)).toHaveTextContent('412');
    expect((screen.getByRole('button', { name: '确认执行' }) as HTMLButtonElement).disabled).toBe(true);
    // 一次性参数：留在地址栏的话刷新会再弹一次
    expect(screen.getByText('location:/settings?tab=neo4j')).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('没有权限的用户带着 op=audit-tasks 进入：不弹窗，只清掉参数', async () => {
    renderAt('/settings?tab=neo4j&op=audit-tasks', false);

    expect(await screen.findByText('数据清理仅超级管理员可用')).toBeInTheDocument();
    expect(screen.queryByPlaceholderText('清除审计任务')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: '清除审计任务数据' })).not.toBeInTheDocument();
    expect(screen.getByText('location:/settings?tab=neo4j')).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
