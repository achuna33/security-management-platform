import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// 各设置面板替换成带名字的占位：这里只验证导航、深链和页面级行为，面板内部由各自的测试覆盖
vi.mock('./settings/AboutLicenseSettings', () => ({ default: () => <div>panel:license</div> }));
vi.mock('./settings/BrandingAppearanceSettings', () => ({ default: () => <div>panel:system-info</div> }));
vi.mock('./settings/AuthSettings', () => ({ default: () => <div>panel:auth-security</div> }));
vi.mock('./settings/UploadLimitSettings', () => ({ default: () => <div>panel:upload-limit</div> }));
vi.mock('./settings/SastSettings', () => ({ default: () => <div>panel:sast</div> }));
vi.mock('./settings/ScaSettings', () => ({
  default: ({ onOpenIntelLibrary }: { onOpenIntelLibrary?: () => void }) => (
    <button type="button" onClick={onOpenIntelLibrary}>sca:open-intel</button>
  ),
}));
vi.mock('./settings/VulnIntelLibrarySettings', () => ({ default: () => <div>panel:vuln-intel</div> }));
vi.mock('./settings/ComponentIgnoreRulesPanel', () => ({ default: () => <div>panel:component-ignore</div> }));
vi.mock('./settings/AiModelSettings', () => ({ default: () => <div>panel:ai-providers</div> }));
vi.mock('./settings/AuditSkillHubPanel', () => ({
  default: ({ activeKey, onChange }: { activeKey: string; onChange: (next: 'skills' | 'docs') => void }) => (
    <div>
      <span>hub:{activeKey}</span>
      <button type="button" onClick={() => onChange(activeKey === 'skills' ? 'docs' : 'skills')}>hub:switch</button>
    </div>
  ),
}));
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

const api = vi.hoisted(() => ({
  get: vi.fn(),
  post: vi.fn(),
  put: vi.fn(),
  del: vi.fn(),
}));
vi.mock('../utils/api', () => ({ ...api, createAuthHeaders: () => ({}) }));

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
        <Route path="/system-monitor" element={<LocationProbe />} />
      </Routes>
    </MemoryRouter>,
  );
};

const navLabels = (container: HTMLElement) =>
  Array.from(container.querySelectorAll('li[role="menuitem"]')).map((item) => item.textContent ?? '');

const selectedLabel = (container: HTMLElement) =>
  container.querySelector('li[role="menuitem"].ant-menu-item-selected')?.textContent ?? '';

const groupTitles = (container: HTMLElement) =>
  Array.from(container.querySelectorAll('.ant-menu-item-group-title')).map((node) => node.textContent ?? '');

const clickNav = (label: string) => {
  const item = screen.getAllByRole('menuitem').find((node) => node.textContent === label);
  if (!item) throw new Error(`导航里没有「${label}」`);
  fireEvent.click(item);
};

describe('Settings 导航与深链', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.get.mockResolvedValue([]);
    api.post.mockResolvedValue({ success: true, message: 'ok' });
  });
  afterEach(cleanup);

  it('直接进入设置页：落在「关于与授权」，导航是 5 组 16 项', () => {
    const { container } = renderAt('/settings');
    expect(screen.getByText('panel:license')).toBeInTheDocument();
    expect(selectedLabel(container)).toBe('关于与授权');
    expect(groupTitles(container)).toEqual(['通用', '扫描', 'AI 审计', '集成', '维护']);
    expect(navLabels(container)).toEqual([
      '关于与授权', '外观与品牌', '登录会话',
      '上传限制', 'SAST 设置', 'SCA 设置', '漏洞情报库', '组件忽略名单',
      'AI 模型', '审计技能', '运行参数',
      '仓库凭证', 'Webhook 通知', '漏洞运营集成', '对象存储',
      '数据清理',
    ]);
    expect(screen.queryByText(/CodeQL/)).not.toBeInTheDocument();
    expect(screen.queryByText('AI 日志')).not.toBeInTheDocument();
    expect(screen.queryByText('系统日志')).not.toBeInTheDocument();
  });

  it('点击导航项切换面板并把 tab 写进地址栏', () => {
    const { container } = renderAt('/settings');
    clickNav('漏洞情报库');
    expect(screen.getByText('panel:vuln-intel')).toBeInTheDocument();
    expect(selectedLabel(container)).toBe('漏洞情报库');
    expect(screen.getByText('location:/settings?tab=vuln-intel')).toBeInTheDocument();
  });

  it('回到默认页时清掉地址栏里的 tab', () => {
    const { container } = renderAt('/settings?tab=sast');
    expect(screen.getByText('panel:sast')).toBeInTheDocument();
    expect(selectedLabel(container)).toBe('SAST 设置');
    clickNav('关于与授权');
    expect(screen.getByText('location:/settings')).toBeInTheDocument();
  });

  it.each([
    ['?tab=ai-model', 'AI 模型', 'panel:ai-providers'],
    ['?tab=ai-config-overview', 'AI 模型', 'panel:ai-providers'],
    ['?tab=appearance', '外观与品牌', 'panel:system-info'],
    ['?tab=skill-engine', '运行参数', 'panel:ai-patrol'],
    ['?tab=codeql', 'SAST 设置', 'panel:sast'],
    ['?tab=upload-limit', '上传限制', 'panel:upload-limit'],
    ['?tab=ai-mem-docs', '审计技能', 'hub:docs'],
    ['?tab=audit-skills', '审计技能', 'hub:skills'],
    ['?tab=not-a-tab', '关于与授权', 'panel:license'],
  ])('深链 %s → 「%s」', (entry, label, content) => {
    const { container } = renderAt(`/settings${entry}`);
    expect(screen.getByText(content)).toBeInTheDocument();
    expect(selectedLabel(container)).toBe(label);
  });

  it('审计技能页内切换子页时，地址栏在 audit-skills 与 ai-mem-docs 之间切换', () => {
    renderAt('/settings?tab=audit-skills');
    fireEvent.click(screen.getByRole('button', { name: 'hub:switch' }));
    expect(screen.getByText('hub:docs')).toBeInTheDocument();
    expect(screen.getByText('location:/settings?tab=ai-mem-docs')).toBeInTheDocument();
  });

  it.each([
    ['?tab=ai-logs', '/system-monitor?tab=ai-logs'],
    ['?tab=logs', '/system-monitor?tab=logs'],
  ])('日志深链 %s 跨页跳到 %s', (entry, target) => {
    renderAt(`/settings${entry}`);
    expect(screen.getByText(`location:${target}`)).toBeInTheDocument();
  });

  it('SCA 页里的「前往漏洞情报库」切到漏洞情报库', () => {
    renderAt('/settings?tab=sca');
    fireEvent.click(screen.getByRole('button', { name: 'sca:open-intel' }));
    expect(screen.getByText('panel:vuln-intel')).toBeInTheDocument();
    expect(screen.getByText('location:/settings?tab=vuln-intel')).toBeInTheDocument();
  });

  it('没有数据清理权限时导航只有 15 项，没有「维护」分组', () => {
    const { container } = renderAt('/settings', false);
    expect(navLabels(container)).toHaveLength(15);
    expect(groupTitles(container)).toEqual(['通用', '扫描', 'AI 审计', '集成']);
    expect(screen.queryByText('数据清理')).not.toBeInTheDocument();
  });

  it('切换标签页时上报面板访问埋点', async () => {
    const { reportSettingsPanelView } = await import('../utils/settingsUsage');
    renderAt('/settings?tab=sca');
    clickNav('AI 模型');
    await waitFor(() =>
      expect(vi.mocked(reportSettingsPanelView).mock.calls.map((call) => call[0])).toContain('ai-providers'),
    );
  });
});

describe('仓库凭证的「测试连接」', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    authz.canClear = true;
    api.get.mockImplementation(async (url: string) =>
      url === '/api/credentials'
        ? [
            { id: 1, purpose: '有默认地址', kind: 'PASSWORD', username: 'u', password: 'secret-password', defaultRepositoryUrl: 'git@example.com:a.git' },
            { id: 2, purpose: '没有默认地址', kind: 'KEY', accessKey: 'token-value', defaultRepositoryUrl: '' },
          ]
        : [],
    );
    api.post.mockResolvedValue({ success: true, message: '连接成功' });
  });
  afterEach(cleanup);

  it('有默认仓库地址：直接发起测试，不弹窗', async () => {
    renderAt('/settings?tab=credentials');
    const row = (await screen.findByText('有默认地址')).closest('tr') as HTMLElement;
    fireEvent.click(within(row).getByRole('button', { name: '测试连接' }));
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1));
    expect(api.post).toHaveBeenCalledWith('/api/credentials/1/test-git-connection', {
      repositoryUrl: 'git@example.com:a.git',
    });
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('没有默认仓库地址：弹窗收集地址，不再调用浏览器原生 prompt', async () => {
    const promptSpy = vi.spyOn(window, 'prompt').mockImplementation(() => 'should-not-be-used');
    renderAt('/settings?tab=credentials');
    const row = (await screen.findByText('没有默认地址')).closest('tr') as HTMLElement;
    fireEvent.click(within(row).getByRole('button', { name: '测试连接' }));

    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByText(/没有设置默认仓库地址/)).toBeInTheDocument();
    expect(promptSpy).not.toHaveBeenCalled();
    // 未填地址时确认按钮不可用
    expect(within(dialog).getByRole('button', { name: '测 试' })).toBeDisabled();

    fireEvent.change(screen.getByRole('textbox', { name: 'Git 仓库地址' }), {
      target: { value: 'https://example.com/org/repo.git' },
    });
    fireEvent.click(within(dialog).getByRole('button', { name: '测 试' }));
    await waitFor(() => expect(api.post).toHaveBeenCalledTimes(1));
    expect(api.post).toHaveBeenCalledWith('/api/credentials/2/test-git-connection', {
      repositoryUrl: 'https://example.com/org/repo.git',
    });
    // 测试通过后弹窗关闭
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument());
    expect(promptSpy).not.toHaveBeenCalled();
    promptSpy.mockRestore();
  });
});
