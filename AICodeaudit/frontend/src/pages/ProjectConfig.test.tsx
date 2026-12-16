/**
 * 扫描配置页的页面级测试（vitest + @testing-library）：
 * 1. 新建态 / 编辑态的渲染差异（空卡片、一次性勾选、契约入口、复核范围）；
 * 2. 保存前校验：按顺序报错并滚到第一个出错字段；
 * 3. Git↔SVN 切换时分支默认值（main / trunk）；
 * 4. 依赖选项：Java 专属选项随语言出现，勾「连依赖代码一起分析」自动拉取依赖；
 * 5. 模型下拉打开即自动拉取，没有「获取列表」按钮；
 * 6. 新建态草稿：写入、恢复、放弃；
 * 7. 保存成功后的落点与提交内容。
 */
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import React from 'react';
import { message } from 'antd';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router-dom';

// antd 的下拉与自适应文本域依赖 ResizeObserver，jsdom 没有
class ResizeObserverStub {
  observe() {}
  unobserve() {}
  disconnect() {}
}
vi.stubGlobal('ResizeObserver', ResizeObserverStub);

const getMock = vi.fn();
const postMock = vi.fn();

vi.mock('../utils/api', () => ({
  get: (...args: unknown[]) => getMock(...args),
  post: (...args: unknown[]) => postMock(...args),
}));

vi.mock('../hooks/useThemeTokens', () => ({
  useThemeTokens: () => ({
    mode: 'light',
    color: {
      primary: '#1677ff',
      primaryHover: '#4096ff',
      secondary: '#888',
      bg: { page: '#f5f5f5', surface: '#fff', elevated: '#fff', overlay: '#fff', muted: '#fafafa' },
      text: { primary: '#222', secondary: '#888', tertiary: '#aaa', inverse: '#fff' },
      border: { default: '#d9d9d9', subtle: '#f0f0f0', divider: '#f0f0f0' },
      status: { error: '#ff4d4f', warning: '#faad14', success: '#52c41a', info: '#1677ff' },
      risk: {
        critical: { fg: '#a8071a', bg: '#fff1f0', border: '#ffa39e' },
        high: { fg: '#cf1322', bg: '#fff1f0', border: '#ffa39e' },
        medium: { fg: '#d48806', bg: '#fffbe6', border: '#ffe58f' },
        low: { fg: '#389e0d', bg: '#f6ffed', border: '#b7eb8f' },
      },
      accent: { warning: '#faad14', success: '#52c41a' },
      interactive: { selectedBg: '#e6f4ff', selectedBorder: '#91caff', hoverBg: '#f5f5f5' },
    },
    effect: { glassBlur: 'none', shadowSm: 'none', shadowMd: 'none', gradientPrimary: 'none', gradientBg: 'none', gradientAccent: 'none' },
    code: { theme: 'oneLight', bg: '#fff', lineHighlight: { primary: { bg: '', border: '', inset: '' }, secondary: { bg: '', border: '', inset: '' } } },
    graph: { nodeBg: '#fff', edgeColor: '#ccc', bg: '#fff', border: '#ddd', panelBg: '#fff', gridColor: '#eee' },
    radius: { sm: 6, md: 8, lg: 12 },
  }),
}));

const capabilitiesMock = { value: null as unknown };
vi.mock('../hooks/useEngineCapabilities', () => ({
  useEngineCapabilities: () => ({ capabilities: capabilitiesMock.value, loading: false, error: null }),
}));

vi.mock('../hooks/usePageStyles', () => ({
  usePageStyles: () => ({ card: {} }),
}));

vi.mock('../components/RagKnowledgeBaseSection', () => ({
  default: () => <div>知识库区块（测试桩）</div>,
}));
vi.mock('../components/ProjectKnowledgeSection', () => ({
  default: () => <div>项目知识区块（测试桩）</div>,
}));

import ProjectConfig from './ProjectConfig';

const NEW_URL = '/system/338/projects/new/config?systemName=sub2api&version=v1.0.1';
const EDIT_URL = '/system/338/projects/77/config';

const LANGUAGE_CAPABILITIES = {
  registryOperational: true,
  checkedAt: '2026-12-15T00:00:00Z',
  engines: [],
  languages: [
    { language: 'java源码', engineCode: 'INTERNAL', engineName: '内置引擎', state: 'BUILT_IN', available: true },
    { language: 'go', engineCode: 'GO_DEEP', engineName: 'Go AST 引擎', state: 'ONLINE', available: true },
    { language: 'php', engineCode: 'PHP_SAST', engineName: 'PHP 内置引擎', state: 'LOCAL', available: true },
    { language: 'javascript', engineCode: 'NODE_SAST', engineName: 'Node 内置引擎', state: 'LOCAL', available: true },
    { language: 'csharp', engineCode: 'CSHARP_SAST', engineName: 'C# 内置引擎', state: 'UNREGISTERED', available: false },
    { language: 'python', engineCode: 'PYTHON_SAST', engineName: 'Python 内置引擎', state: 'UNREGISTERED', available: false },
    { language: 'cpp', engineCode: 'CPP_SAST', engineName: 'C/C++ 内置引擎', state: 'LOCAL', available: true },
  ],
};

const MODEL_OPTIONS = {
  audit: { defaultModel: 'glm-4.5', options: [{ model: 'glm-4.5', entryName: 'GLM', label: 'GLM · glm-4.5' }] },
  rag: { defaultModel: 'glm-5.3', options: [{ model: 'glm-5.3', entryName: 'GLM', label: 'GLM · glm-5.3' }] },
  embedding: { defaultModel: '', options: [] },
};

const PROJECT = {
  id: 77,
  name: 'sub2api',
  version: 'v1.0.1',
  description: '',
  language: 'go',
  status: 'active',
  createTime: '',
  updateTime: '',
};

const LocationProbe: React.FC = () => {
  const location = useLocation();
  return <div data-testid="location">{`${location.pathname}${location.search}`}</div>;
};

const renderAt = (url: string) => render(
  <MemoryRouter initialEntries={[url]}>
    <Routes>
      <Route path="/system/:systemId/projects/:projectId/config" element={<ProjectConfig />} />
      <Route path="*" element={<LocationProbe />} />
    </Routes>
  </MemoryRouter>,
);

/** 默认的 GET 桩：新建态只用到系统信息、凭证、模型候选 */
const stubGet = (overrides: Record<string, () => unknown> = {}) => {
  getMock.mockImplementation(async (url: string) => {
    for (const [prefix, impl] of Object.entries(overrides)) {
      if (url.startsWith(prefix)) return impl();
    }
    if (url.startsWith('/api/systems/')) return { id: 338, repositoryUrl: '' };
    if (url === '/api/credentials') return [];
    if (url === '/api/ai-audit/model-config/model-options') return MODEL_OPTIONS;
    throw new Error(`未预期的 GET ${url}`);
  });
};

/** 打开 antd Select / AutoComplete（按无障碍名称找到对应下拉框），返回随后出现的浮层 */
const openSelect = async (comboboxName: string): Promise<HTMLElement> => {
  const combobox = screen.getByRole('combobox', { name: comboboxName });
  const root = combobox.closest('.ant-select');
  if (!root) throw new Error(`找不到下拉：${comboboxName}`);
  fireEvent.mouseDown(root);
  const dropdown = await waitFor(() => {
    const node = document.querySelector<HTMLElement>('.ant-select-dropdown:not(.ant-select-dropdown-hidden)');
    if (!node) throw new Error('下拉浮层未出现');
    return node;
  });
  return dropdown;
};

/** 关闭指定下拉框的浮层，并等它真正收起 */
const closeSelect = async (comboboxName: string) => {
  fireEvent.keyDown(screen.getByRole('combobox', { name: comboboxName }), { key: 'Escape', keyCode: 27, which: 27 });
  await waitFor(() => {
    const open = document.querySelector('.ant-select-dropdown:not(.ant-select-dropdown-hidden)');
    if (open) throw new Error('下拉浮层未关闭');
  });
};

/** 向供应商实时拉取模型列表的请求次数 */
const liveModelFetchCount = () => getMock.mock.calls
  .filter(([url]) => String(url).includes('/model-options/live')).length;

/** Git 分支 / SVN 版本路径输入框（AutoComplete） */
const branchInput = (svn = false): HTMLInputElement =>
  screen.getByRole('combobox', { name: svn ? 'SVN 版本路径' : 'Git 分支' }) as HTMLInputElement;

/** 表单卡片内部（不含飘在卡片之外的全局提示） */
const form = () => within(document.querySelector('.ant-card-body') as HTMLElement);

const inputNamed = (name: string): HTMLInputElement => {
  const node = document.querySelector<HTMLInputElement>(`input[name="${name}"]`);
  if (!node) throw new Error(`找不到输入框 ${name}`);
  return node;
};

const summaryText = () => screen.getByTestId('project-config-scan-summary').textContent ?? '';

const INTERNAL_CODE_NAMES = /LEGACY|SHADOW_V2|ENFORCE_V2|plan-mode|Unzip_file_blackList|Neo4j|入场券|PROJECT CONFIGURATION/;

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.clear();
  localStorage.setItem('user', JSON.stringify({
    username: 'tester', role: 'SUPER_ADMIN', permissions: [], menus: ['ai_audit', 'defect_audit'],
  }));
  capabilitiesMock.value = null;
  Element.prototype.scrollIntoView = vi.fn();
  stubGet();
});

afterEach(() => {
  // 全局提示（message）挂在组件树之外，要用 antd 自己的接口清，免得它的定时器回头去找已删除的节点
  message.destroy();
  cleanup();
});

describe('新建态首屏', () => {
  it('标题是「新建扫描」，首屏有上传按钮，没有英文小标、空卡片、契约入口、获取列表', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    expect(screen.getByRole('button', { name: '上传代码包' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '保存并开始扫描' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '返 回' })).toBeInTheDocument();
    expect(screen.queryByText('知识库区块（测试桩）')).toBeNull();
    expect(screen.queryByText('保存时重新拉取源码')).toBeNull();
    expect(screen.queryByText('入口审计契约')).toBeNull();
    expect(screen.queryByText('获取列表')).toBeNull();
    expect(screen.queryByText('发送邮件')).toBeNull();
    expect(screen.queryByText('信任边界声明')).toBeNull();
    expect(document.body.textContent ?? '').not.toMatch(INTERNAL_CODE_NAMES);
    expect(screen.getByRole('checkbox', { name: '检查第三方组件的已知漏洞' })).toBeChecked();
  });

  it('语言下拉：引擎不可用的语言不列出来，命名统一为 Java 源码 / Java 字节码', async () => {
    capabilitiesMock.value = LANGUAGE_CAPABILITIES;
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    const dropdown = await openSelect('编程语言类型');
    const options = within(dropdown).getAllByText(/./).map((node) => node.textContent ?? '');
    const texts = options.join('|');
    expect(texts).toContain('Java 源码');
    expect(texts).toContain('Java 字节码');
    expect(texts).toContain('Go');
    expect(texts).not.toContain('C#');
    expect(texts).not.toContain('Python');
    expect(texts).not.toContain('JAVA');
    await closeSelect('编程语言类型');
  });

  it('白话摘要随选项变化；关闭 AI 审计后相关设置收起', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    expect(summaryText()).toBe('首次为全量扫描静态检测结果由 AI 逐条复核检查第三方组件的已知漏洞不分析第三方依赖代码');
    expect(screen.getByText('代码审计模型（默认：glm-4.5）')).toBeInTheDocument();
    // 嵌入模型没有系统默认：给出去处
    const link = screen.getByRole('link', { name: '去平台设置配置' });
    expect(link).toHaveAttribute('href', '/settings?tab=ai-providers');

    fireEvent.click(screen.getByRole('switch'));
    await waitFor(() => expect(screen.queryByText('代码审计模型（默认：glm-4.5）')).toBeNull());
    expect(summaryText()).toContain('仅静态检测，不调用 AI');
  });
});

describe('保存前校验', () => {
  it('名称、版本、语言、代码包缺失时：按顺序标红并滚到第一个出错字段，不发请求', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');

    fireEvent.change(inputNamed('systemName'), { target: { value: '   ' } });
    fireEvent.change(inputNamed('version'), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: '保存并开始扫描' }));

    // 字段旁的红字 + 一条全局提示，两处说的是同一句话
    expect(await form().findByText('请填写系统名称')).toBeInTheDocument();
    expect(await screen.findAllByText('请填写系统名称')).toHaveLength(2);
    expect(form().getByText('请填写版本号')).toBeInTheDocument();
    expect(form().getByText('请选择编程语言')).toBeInTheDocument();
    expect(form().getByText('开始扫描前请先上传代码包')).toBeInTheDocument();
    expect(inputNamed('systemName').className).toMatch(/status-error/);
    expect(Element.prototype.scrollIntoView).toHaveBeenCalledTimes(1);
    expect(Element.prototype.scrollIntoView).toHaveBeenCalledWith(
      expect.objectContaining({ block: 'center' }),
    );
    expect(postMock).not.toHaveBeenCalled();
  });

  it('改正一个字段后，它的红字随之消失', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    fireEvent.change(inputNamed('version'), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: '保存并开始扫描' }));
    await form().findByText('请填写版本号');
    fireEvent.change(inputNamed('version'), { target: { value: 'v2' } });
    await waitFor(() => expect(form().queryByText('请填写版本号')).toBeNull());
    expect(form().getByText('请选择编程语言')).toBeInTheDocument();
  });

  it('选 Git 却没填地址：提示填写 Git 仓库地址', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    fireEvent.click(screen.getByText('Git拉取'));
    fireEvent.click(screen.getByRole('button', { name: '保存并开始扫描' }));
    expect(await form().findByText('请填写 Git 仓库地址')).toBeInTheDocument();
    expect(inputNamed('gitUrl').className).toMatch(/status-error/);
  });

  it('只缺代码包时：滚到上传区，焦点给「上传代码包」按钮', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    const dropdown = await openSelect('编程语言类型');
    fireEvent.click(within(dropdown).getByText('Go'));

    fireEvent.click(screen.getByRole('button', { name: '保存并开始扫描' }));

    expect(await form().findByText('开始扫描前请先上传代码包')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '上传代码包' })).toHaveFocus();
  });
});

describe('检测方式与分支默认值', () => {
  it('Git 默认 main；切到 SVN 默认 trunk；再切回 Git 恢复 main；仓库地址就在检测方式下方', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    fireEvent.click(screen.getByText('Git拉取'));
    const gitInput = await screen.findByPlaceholderText(/支持 https:\/\/\.\.\./);
    expect(inputNamed('gitUrl')).toBe(gitInput);
    expect(branchInput().value).toBe('main');

    fireEvent.click(screen.getByText('SVN拉取'));
    expect(branchInput(true).value).toBe('trunk');
    expect(screen.getByText('SVN 暂只支持用户名密码凭证；密钥凭证仅适用于 Git。')).toBeInTheDocument();

    fireEvent.click(screen.getByText('Git拉取'));
    expect(branchInput().value).toBe('main');

    // 代码来源紧跟在「检测方式」之后，而不是页面底部
    const detection = screen.getByText('检测方式');
    const sourceLabel = screen.getByText('代码来源');
    expect(detection.compareDocumentPosition(sourceLabel) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    const summary = screen.getByTestId('project-config-scan-summary');
    expect(sourceLabel.compareDocumentPosition(summary) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('用户自己填的分支在切换方式时保留', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    fireEvent.click(screen.getByText('SVN拉取'));
    fireEvent.change(branchInput(true), { target: { value: 'branches/1.0' } });
    fireEvent.click(screen.getByText('Git拉取'));
    expect(branchInput().value).toBe('branches/1.0');
  });
});

describe('依赖与源码', () => {
  const chooseLanguage = async (optionText: string) => {
    const dropdown = await openSelect('编程语言类型');
    fireEvent.click(within(dropdown).getByText(optionText));
    await waitFor(() => expect(dropdown).toHaveClass('ant-select-dropdown-hidden'));
  };

  it('选 Go：不出现 Java 专属的 JAR 源码选项；勾「连依赖代码一起分析」后出现「调整分析范围」', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    await chooseLanguage('Go');
    expect(await screen.findByText('Go AST 引擎')).toBeInTheDocument();
    expect(screen.queryByText('查看代码时可检索依赖 JAR 的源码')).toBeNull();
    expect(screen.queryByText('调整分析范围')).toBeNull();

    fireEvent.click(screen.getByRole('checkbox', { name: '连第三方依赖代码一起分析' }));
    expect(await screen.findByText('调整分析范围')).toBeInTheDocument();
    expect(summaryText()).toContain('连第三方依赖代码一起分析');
    expect(screen.getByText(/开启后会自动下载依赖到代码包里/)).toBeInTheDocument();
    expect(document.body.textContent ?? '').not.toMatch(INTERNAL_CODE_NAMES);
  });

  it('依赖范围弹窗：只有扫描方式和去平台设置的入口，没有名单表', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    fireEvent.click(screen.getByRole('checkbox', { name: '连第三方依赖代码一起分析' }));
    fireEvent.click(await screen.findByText('调整分析范围'));

    const title = await screen.findByText('依赖代码的扫描范围');
    const dialog = title.closest('.ant-modal') as HTMLElement;
    expect(within(dialog).getByRole('radio', { name: /除忽略名单外全部扫描/ })).toBeChecked();
    expect(within(dialog).queryByRole('table')).toBeNull();
    // 新标签打开：还在填表的用户不会丢掉当前页
    const link = within(dialog).getByRole('link', { name: '去平台设置维护名单' });
    expect(link).toHaveAttribute('href', '/settings?tab=component-ignore');
    expect(link).toHaveAttribute('target', '_blank');
  });

  it('选 Java 源码：出现 JAR 源码选项', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    await chooseLanguage('Java 源码');
    expect(await screen.findByText('查看代码时可检索依赖 JAR 的源码')).toBeInTheDocument();
  });

  it('取消勾选组件漏洞检查：摘要随之变化', async () => {
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    fireEvent.click(screen.getByRole('checkbox', { name: '检查第三方组件的已知漏洞' }));
    expect(summaryText()).toContain('不检查第三方组件漏洞');
  });
});

describe('模型下拉', () => {
  it('没有「获取列表」按钮；打开下拉即自动从供应商拉取，成功后同一个下拉不再重复拉', async () => {
    stubGet({
      '/api/ai-audit/model-config/model-options/live': () => ({
        success: true,
        entryName: 'GLM',
        models: ['glm-4.5', 'glm-4-plus'],
      }),
    });
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    expect(screen.queryByText('获取列表')).toBeNull();
    expect(liveModelFetchCount()).toBe(0);

    const dropdown = await openSelect('代码审计模型');
    await within(dropdown).findByText('GLM · glm-4-plus');
    expect(getMock).toHaveBeenCalledWith('/api/ai-audit/model-config/model-options/live?slot=audit');
    expect(liveModelFetchCount()).toBe(1);
    // 自动拉取不弹「已获取 N 个模型」这类提示
    expect(document.body.textContent ?? '').not.toContain('已获取');
    await closeSelect('代码审计模型');

    // 关掉再打开：同一个下拉不重复请求
    await openSelect('代码审计模型');
    await within(await openSelect('代码审计模型')).findByText('GLM · glm-4-plus');
    expect(liveModelFetchCount()).toBe(1);
    await closeSelect('代码审计模型');
  });

  it('拉取失败不弹错误提示，下次打开会再试', async () => {
    stubGet({
      '/api/ai-audit/model-config/model-options/live': () => Promise.reject(new Error('provider down')),
    });
    const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    try {
      renderAt(NEW_URL);
      await screen.findByText('sub2api v1.0.1 · 新建扫描');
      await openSelect('代码审计模型');
      await waitFor(() => expect(liveModelFetchCount()).toBe(1));
      await waitFor(() => expect(warnSpy).toHaveBeenCalled());
      expect(document.body.textContent ?? '').not.toContain('provider down');
      expect(document.body.textContent ?? '').not.toContain('获取模型列表失败');
      await closeSelect('代码审计模型');

      await openSelect('代码审计模型');
      await waitFor(() => expect(liveModelFetchCount()).toBe(2));
      await closeSelect('代码审计模型');
    } finally {
      warnSpy.mockRestore();
    }
  });
});

describe('新建态草稿', () => {
  it('改过的内容离开后还在；再进来提示恢复并可放弃', async () => {
    const first = renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');
    expect(screen.queryByText('已恢复上次未保存的内容')).toBeNull();

    fireEvent.change(inputNamed('systemName'), { target: { value: '我改过的名字' } });
    fireEvent.click(screen.getByText('SVN拉取'));
    await waitFor(() => expect(localStorage.getItem('project-config-draft:v1:338:new')).toContain('我改过的名字'));
    expect(screen.queryByText('已恢复上次未保存的内容')).toBeNull();
    first.unmount();

    renderAt(NEW_URL);
    await screen.findByText('已恢复上次未保存的内容');
    // 用户改过的名称也恢复，其余选项同样恢复
    expect(inputNamed('systemName').value).toBe('我改过的名字');
    expect(branchInput(true).value).toBe('trunk');

    fireEvent.click(screen.getByRole('button', { name: '放弃草稿' }));
    await waitFor(() => expect(localStorage.getItem('project-config-draft:v1:338:new')).toBeNull());
    await waitFor(() => expect(screen.queryByText('已恢复上次未保存的内容')).toBeNull());
    expect(screen.getByRole('button', { name: '上传代码包' })).toBeInTheDocument();
  });

  it('草稿里的名称在地址栏没带名称时生效', async () => {
    localStorage.setItem('project-config-draft:v1:338:new', JSON.stringify({
      version: 1,
      savedAt: 'x',
      formData: { systemName: '草稿里的名字', language: 'go' },
      uploadedFile: null,
      detectionMethodTouched: true,
    }));
    renderAt('/system/338/projects/new/config');
    await screen.findByText('已恢复上次未保存的内容');
    expect(inputNamed('systemName').value).toBe('草稿里的名字');
    expect(screen.getByText('Go AST 引擎')).toBeInTheDocument();
  });

  it('草稿里的代码包已被服务端清理：如实提示并要求重新上传', async () => {
    localStorage.setItem('project-config-draft:v1:338:new', JSON.stringify({
      version: 1,
      savedAt: 'x',
      formData: { systemName: 'sub2api', version: 'v1.0.1', language: 'go', fileUuid: 'abc123.zip' },
      uploadedFile: { name: 'abc123.zip', size: 10 },
      detectionMethodTouched: false,
    }));
    stubGet({ '/api/files/info': () => Promise.reject(new Error('gone')) });
    renderAt(NEW_URL);
    await screen.findByText('已恢复上次未保存的内容；上次的代码包已失效，请重新上传');
    expect(screen.queryByRole('button', { name: '移 除' })).toBeNull();
  });
});

describe('保存并开始扫描', () => {
  it('创建项目 → 保存配置 → 清除草稿 → 进入 AI 审计页；提交内容带上默认开启的组件检查', async () => {
    postMock.mockImplementation(async (url: string) => {
      if (url === '/api/url-source/pull') return { filename: 'f-1.zip', originalFilename: 'sub2api.zip', size: 2048 };
      if (url === '/api/projects') return { id: 77 };
      if (url === '/api/project-configs') return { fileUuid: 'f-1.zip' };
      throw new Error(`未预期的 POST ${url}`);
    });
    renderAt(NEW_URL);
    await screen.findByText('sub2api v1.0.1 · 新建扫描');

    // 从 URL 导入代码包
    fireEvent.change(screen.getByPlaceholderText(/也可以从内网制品库的直链导入/), {
      target: { value: 'http://nexus/sub2api.zip' },
    });
    fireEvent.click(screen.getByRole('button', { name: '从 URL 导入' }));
    expect(await screen.findByText('sub2api.zip')).toBeInTheDocument();
    expect(postMock).toHaveBeenCalledWith('/api/url-source/pull', {
      url: 'http://nexus/sub2api.zip',
      credentialId: null,
      projectId: undefined,
    });

    // 选语言
    const dropdown = await openSelect('编程语言类型');
    fireEvent.click(within(dropdown).getByText('Go'));
    await screen.findByText('Go AST 引擎');
    localStorage.setItem('project-config-draft:v1:338:new', '{"version":1,"formData":{}}');

    fireEvent.click(screen.getByRole('button', { name: '保存并开始扫描' }));

    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent('/ai-audit?projectId=77'));
    expect(screen.getByTestId('location')).toHaveTextContent('projectName=sub2api');
    expect(screen.getByTestId('location')).toHaveTextContent('systemId=338');
    expect(localStorage.getItem('project-config-draft:v1:338:new')).toBeNull();

    const [configUrl, payload] = postMock.mock.calls.find(([url]) => url === '/api/project-configs') ?? [];
    expect(configUrl).toBe('/api/project-configs');
    expect(payload).toMatchObject({
      projectId: 77,
      projectName: 'sub2api',
      version: 'v1.0.1',
      language: 'go',
      fileUuid: 'f-1.zip',
      aiAuditEnabled: true,
      scanComponentVulnerabilities: true,
      scanDependencies: true,
      fetchDependencies: false,
      analyzeDependencyCode: false,
      sendEmail: '否',
    });
  });

  it('关闭 AI 审计时落到静态检测结果页并带上 fileUuid', async () => {
    localStorage.setItem('project-config-draft:v1:338:new', JSON.stringify({
      version: 1,
      savedAt: 'x',
      formData: { systemName: 'sub2api', version: 'v1.0.1', language: 'go', fileUuid: 'old.zip', aiAuditEnabled: false },
      uploadedFile: { name: 'old.zip', size: 5 },
      detectionMethodTouched: false,
    }));
    stubGet({ '/api/files/info': () => ({ originalFilename: 'old.zip', fileSize: 5120 }) });
    postMock.mockImplementation(async (url: string) => {
      if (url === '/api/projects') return { id: 78 };
      if (url === '/api/project-configs') return {};
      throw new Error(`未预期的 POST ${url}`);
    });
    renderAt(NEW_URL);
    await screen.findByText('已恢复上次未保存的内容');
    fireEvent.click(screen.getByRole('button', { name: '保存并开始扫描' }));
    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent('/defect-audit?projectId=78'));
    expect(screen.getByTestId('location')).toHaveTextContent('fileUuid=old.zip');
  });

  it('没有审计页权限时回到版本列表', async () => {
    localStorage.setItem('user', JSON.stringify({ username: 'tester', role: 'DEV', permissions: [], menus: [] }));
    localStorage.setItem('project-config-draft:v1:338:new', JSON.stringify({
      version: 1,
      savedAt: 'x',
      formData: { systemName: 'sub2api', version: 'v1.0.1', language: 'go', fileUuid: 'old.zip' },
      uploadedFile: { name: 'old.zip', size: 5 },
      detectionMethodTouched: false,
    }));
    stubGet({ '/api/files/info': () => ({ originalFilename: 'old.zip', fileSize: 5120 }) });
    postMock.mockImplementation(async (url: string) => (url === '/api/projects' ? { id: 79 } : {}));
    renderAt(NEW_URL);
    await screen.findByText('已恢复上次未保存的内容');
    fireEvent.click(screen.getByRole('button', { name: '保存并开始扫描' }));
    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/system\/338\/projects$/));
  });
});

describe('编辑态', () => {
  const SAVED_RECORD = {
    projectName: 'sub2api',
    version: 'v1.0.1',
    language: 'go',
    engine: 'Go高精度引擎',
    detectionMethod: 'Git拉取',
    gitUrl: 'http://git/sub2api.git',
    gitBranch: 'main',
    fileUuid: null,
    firstScanCompleted: true,
    scanComponentVulnerabilities: false,
    aiAuditEnabled: true,
    aiAuditContractMode: 'LEGACY',
    unzipFileBlacklist: '',
  };

  const stubEdit = (record: Record<string, unknown> = {}) => stubGet({
    '/api/projects/77': () => PROJECT,
    '/api/project-configs/project/77': () => ({ ...SAVED_RECORD, ...record }),
  });

  it('标题是「扫描设置」；有知识库区块；Git 面板保留「保存时重新拉取源码」', async () => {
    stubEdit();
    renderAt(EDIT_URL);
    await screen.findByText('sub2api v1.0.1 · 扫描设置');
    expect(screen.getByText('知识库区块（测试桩）')).toBeInTheDocument();
    expect(screen.getByText('项目知识区块（测试桩）')).toBeInTheDocument();
    expect(screen.getByText('保存时重新拉取源码')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '取 消' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: '保 存' })).toBeInTheDocument();
    // 已保存的 false 不被新建默认值覆盖
    expect((screen.getByRole('checkbox', { name: '检查第三方组件的已知漏洞' }) as HTMLInputElement).checked).toBe(false);
    // 摘要按「已扫过」口径
    expect(summaryText()).toContain('只扫描有变化的部分');
  });

  it('「更多设置」默认折叠，展开后有 AI 复核范围与审计方式，且没有内部代号', async () => {
    stubEdit();
    renderAt(EDIT_URL);
    await screen.findByText('sub2api v1.0.1 · 扫描设置');
    expect(screen.queryByText('AI 复核范围')).toBeNull();
    fireEvent.click(screen.getByText('更多设置'));
    expect(await screen.findByText('AI 复核范围')).toBeInTheDocument();
    expect(screen.getByText('AI 审计方式')).toBeInTheDocument();
    expect(screen.getByText('解压时忽略的目录')).toBeInTheDocument();
    expect(screen.getByText('所有漏洞候选都会进入 AI 复核')).toBeInTheDocument();
    expect(screen.getByText('现行方式（默认）')).toBeInTheDocument();
    expect(document.body.textContent ?? '').not.toMatch(INTERNAL_CODE_NAMES);
  });

  it('已调整过的设置在折叠标题上显示数量；已存的审计方式回显为白话', async () => {
    stubEdit({ aiAuditContractMode: 'ENFORCE_V2', unzipFileBlacklist: 'docs/' });
    renderAt(EDIT_URL);
    await screen.findByText('sub2api v1.0.1 · 扫描设置');
    expect(screen.getByText('已调整 2 项')).toBeInTheDocument();
    fireEvent.click(screen.getByText('更多设置'));
    expect(await screen.findByText('新版 · 以新版结论为准')).toBeInTheDocument();
    expect(screen.getByText('新版审计方式为灰度功能')).toBeInTheDocument();
  });

  it('已存的新版审计方式保存时原样回传', async () => {
    stubEdit({ aiAuditContractMode: 'SHADOW_V2', aiAuditShadowTokenBudget: 5000 });
    postMock.mockResolvedValue({});
    renderAt(EDIT_URL);
    await screen.findByText('sub2api v1.0.1 · 扫描设置');
    fireEvent.click(screen.getByRole('button', { name: '保 存' }));
    await waitFor(() => expect(postMock).toHaveBeenCalledWith('/api/project-configs', expect.anything()));
    const payload = postMock.mock.calls.find(([url]) => url === '/api/project-configs')?.[1];
    expect(payload).toMatchObject({
      aiAuditContractMode: 'SHADOW_V2',
      aiAuditShadowTokenBudget: 5000,
      scanComponentVulnerabilities: false,
      gitUrl: 'http://git/sub2api.git',
      gitBranch: 'main',
      forceGitRefresh: false,
    });
    await waitFor(() => expect(screen.getByTestId('location')).toHaveTextContent(/^\/system\/338\/projects$/));
  });

  it('审计方式下拉打开时，读屏文本里也只有白话；换成「以新版结论为准」后保存回传存储值', async () => {
    stubEdit({ aiAuditContractMode: 'SHADOW_V2', aiAuditShadowTokenBudget: 5000 });
    postMock.mockResolvedValue({});
    renderAt(EDIT_URL);
    await screen.findByText('sub2api v1.0.1 · 扫描设置');
    fireEvent.click(screen.getByText('更多设置'));
    await screen.findByText('AI 审计方式');

    const dropdown = await openSelect('AI 审计方式');
    expect(within(dropdown).getByText('新版 · 试运行（只对比，不发布结论）')).toBeInTheDocument();
    // 下拉控件会把选项值渲染成读屏文本：值也不能是内部代号
    expect(document.body.textContent ?? '').not.toMatch(INTERNAL_CODE_NAMES);
    fireEvent.click(within(dropdown).getByText('新版 · 以新版结论为准'));

    fireEvent.click(screen.getByRole('button', { name: '保 存' }));
    await waitFor(() => expect(postMock).toHaveBeenCalledWith('/api/project-configs', expect.anything()));
    const payload = postMock.mock.calls.find(([url]) => url === '/api/project-configs')?.[1];
    expect(payload).toMatchObject({ aiAuditContractMode: 'ENFORCE_V2' });
  });

  it('旧数据里 SVN 项目存成了 main：回显为 trunk', async () => {
    stubEdit({ detectionMethod: 'SVN拉取', gitUrl: 'http://svn/sub2api' });
    renderAt(EDIT_URL);
    await screen.findByText('sub2api v1.0.1 · 扫描设置');
    expect(branchInput(true).value).toBe('trunk');
  });

  it('编辑态没有草稿提示，也不写草稿', async () => {
    stubEdit();
    renderAt(EDIT_URL);
    await screen.findByText('sub2api v1.0.1 · 扫描设置');
    fireEvent.change(inputNamed('gitUrl'), { target: { value: 'http://git/other.git' } });
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(screen.queryByText('已恢复上次未保存的内容')).toBeNull();
    expect(localStorage.getItem('project-config-draft:v1:338:new')).toBeNull();
  });
});
