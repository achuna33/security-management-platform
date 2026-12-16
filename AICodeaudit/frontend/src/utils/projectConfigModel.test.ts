import { describe, expect, it } from 'vitest';
import type { EngineCapabilitiesResponse, LanguageCapability } from '../services/engineCapability';
import {
  AUDIT_MODE_SELECT_OPTIONS,
  auditModeSelectValue,
  auditModeStoredValue,
  branchForMethodSwitch,
  buildAuditEntry,
  buildScanSummary,
  clearProjectConfigDraft,
  createDefaultFormData,
  createProjectConfigDraft,
  defaultBranchFor,
  engineDisplayLabel,
  formDataFromRecord,
  isJavaLanguage,
  mergeModelOptions,
  parseProjectConfigDraft,
  projectConfigDraftStorageKey,
  projectLanguageLabel,
  readProjectConfigDraft,
  restoreFormDataFromDraft,
  selectableLanguageOptions,
  validateProjectConfig,
  writeProjectConfigDraft,
} from './projectConfigModel';

const language = (code: string, available: boolean): LanguageCapability => ({
  language: code,
  engineCode: `${code.toUpperCase()}_ENGINE`,
  engineName: `${code} 引擎`,
  state: available ? 'ONLINE' : 'UNREGISTERED',
  available,
});

/** 与本地环境一致的快照：C#、Python 的引擎未注册，其余可用 */
const CAPABILITIES: EngineCapabilitiesResponse = {
  registryOperational: true,
  checkedAt: '2026-12-15T00:00:00Z',
  engines: [],
  languages: [
    language('java源码', true),
    language('go', true),
    language('php', true),
    language('javascript', true),
    language('csharp', false),
    language('python', false),
    language('cpp', true),
  ],
};

const newForm = (overrides = {}) => createDefaultFormData({
  systemName: 'sub2api',
  version: 'v1.0.1',
  language: 'go',
  ...overrides,
});

describe('新建默认值', () => {
  it('什么都不改时：组件漏洞检查默认开，依赖代码分析默认关，AI 复核默认开', () => {
    const form = createDefaultFormData();
    expect(form.scanComponentVulnerabilities).toBe(true);
    expect(form.scanDependencies).toBe(true);
    expect(form.analyzeDependencyCode).toBe(false);
    expect(form.fetchDependencies).toBe(false);
    expect(form.aiAuditEnabled).toBe(true);
    expect(form.aiAuditModel).toBe('');
    expect(form.detectionMethod).toBe('本地上传');
  });
});

describe('语言选项', () => {
  it('引擎不可用的语言不列出来', () => {
    const values = selectableLanguageOptions(CAPABILITIES).map((option) => option.value);
    expect(values).toEqual(['java源码', 'java字节码', 'go', 'php', 'javascript', 'cpp']);
  });

  it('已选中的语言即使引擎不可用也保留（编辑存量项目不丢配置）', () => {
    const values = selectableLanguageOptions(CAPABILITIES, 'python').map((option) => option.value);
    expect(values).toContain('python');
    expect(values).not.toContain('csharp');
  });

  it('引擎状态未知时全部放行', () => {
    expect(selectableLanguageOptions(null)).toHaveLength(8);
  });

  it('命名统一为「Java 源码 / Java 字节码」', () => {
    expect(projectLanguageLabel('java源码')).toBe('Java 源码');
    expect(projectLanguageLabel('java字节码')).toContain('Java 字节码');
    expect(projectLanguageLabel('go')).toBe('Go');
    expect(projectLanguageLabel('unknown-lang')).toBe('unknown-lang');
  });

  it('只有两种 Java 语言算 Java（决定是否显示 SDK/JAR 源码选项）', () => {
    expect(isJavaLanguage('java源码')).toBe(true);
    expect(isJavaLanguage('java字节码')).toBe(true);
    expect(isJavaLanguage('go')).toBe(false);
    expect(isJavaLanguage('')).toBe(false);
  });
});

describe('分支默认值', () => {
  it('Git 默认 main，SVN 默认 trunk', () => {
    expect(defaultBranchFor('Git拉取')).toBe('main');
    expect(defaultBranchFor('SVN拉取')).toBe('trunk');
  });

  it('切换方式：空值或另一种方式的占位换成新方式的默认值', () => {
    expect(branchForMethodSwitch('SVN拉取', '')).toBe('trunk');
    expect(branchForMethodSwitch('SVN拉取', 'main')).toBe('trunk');
    expect(branchForMethodSwitch('Git拉取', 'trunk')).toBe('main');
    expect(branchForMethodSwitch('Git拉取', '')).toBe('main');
  });

  it('用户自己填的分支一律保留', () => {
    expect(branchForMethodSwitch('SVN拉取', 'branches/1.0')).toBe('branches/1.0');
    expect(branchForMethodSwitch('Git拉取', 'release/2.0')).toBe('release/2.0');
    expect(branchForMethodSwitch('Git拉取', 'main')).toBe('main');
  });
});

describe('已保存配置回填', () => {
  it('缺少的字段按新建默认值，已保存的 false 不被默认值覆盖', () => {
    const form = formDataFromRecord(
      { projectName: 'sub2api', version: 'v1.0.1', language: 'go', scanComponentVulnerabilities: false },
      { name: 'fallback' },
    );
    expect(form.systemName).toBe('sub2api');
    expect(form.scanComponentVulnerabilities).toBe(false);
    expect(form.scanDependencies).toBe(false);
    expect(form.aiAuditEnabled).toBe(true);
    expect(form.aiAuditContractMode).toBe('LEGACY');
  });

  it('回填以项目名兜底，并拆开逗号分隔的过滤项', () => {
    const form = formDataFromRecord(
      {
        language: 'java源码',
        detectionMethod: '本地上传',
        aiAuditFilterVulnTypes: 'SQL_INJECTION, XSS,',
        aiAuditFilterSeverities: 'HIGH,CRITICAL',
        aiAuditFilterWebSource: 'ONLY_WEB',
        securityAgentModules: 'CONFIG,AUTHZ',
        aiAuditContractMode: 'ENFORCE_V2',
      },
      { name: 'ops-toolkit', version: 'v2' },
    );
    expect(form.systemName).toBe('ops-toolkit');
    expect(form.version).toBe('v2');
    expect(form.aiAuditVulnTypes).toEqual(['SQL_INJECTION', 'XSS']);
    expect(form.aiAuditSeverities).toEqual(['HIGH', 'CRITICAL']);
    expect(form.aiAuditWebSource).toBe('ONLY_WEB');
    expect(form.securityAgentModules).toEqual(['CONFIG', 'AUTHZ']);
    expect(form.aiAuditContractMode).toBe('ENFORCE_V2');
  });

  it('旧界面上 SVN 项目留下的 Git 默认值 main，回填时换回 trunk', () => {
    const svn = formDataFromRecord(
      { language: 'java源码', detectionMethod: 'SVN拉取', gitUrl: 'http://svn/x', gitBranch: 'main' },
      { name: 'a' },
    );
    expect(svn.gitBranch).toBe('trunk');
    const git = formDataFromRecord(
      { language: 'go', detectionMethod: 'Git拉取', gitUrl: 'http://git/x', gitBranch: 'trunk' },
      { name: 'a' },
    );
    expect(git.gitBranch).toBe('main');
  });

  it('SVN 自己填过的版本路径原样保留', () => {
    const form = formDataFromRecord(
      { language: 'go', detectionMethod: 'SVN拉取', gitBranch: 'branches/1.0' },
      { name: 'a' },
    );
    expect(form.gitBranch).toBe('branches/1.0');
  });
});

describe('保存前校验', () => {
  it('按页面顺序返回错误，第一项就是最上面的那个字段', () => {
    const errors = validateProjectConfig(
      newForm({ systemName: '  ', version: '', language: '', fileUuid: null }),
      { requireCodePackage: true },
    );
    expect(errors.map((error) => error.field)).toEqual(['systemName', 'version', 'language', 'codePackage']);
    expect(errors[0].message).toBe('请填写系统名称');
    expect(errors[1].message).toBe('请填写版本号');
    expect(errors[2].message).toBe('请选择编程语言');
    expect(errors[3].message).toBe('开始扫描前请先上传代码包');
  });

  it('新建项目必须带代码包；编辑存量项目可以先存别的设置', () => {
    const form = newForm({ fileUuid: null });
    expect(validateProjectConfig(form, { requireCodePackage: true })).toEqual([
      { field: 'codePackage', message: '开始扫描前请先上传代码包' },
    ]);
    expect(validateProjectConfig(form, { requireCodePackage: false })).toEqual([]);
    expect(validateProjectConfig(form)).toEqual([]);
  });

  it('Git / SVN 必须填仓库地址，提示里写明是哪一种', () => {
    expect(validateProjectConfig(newForm({ detectionMethod: 'Git拉取' }), { requireCodePackage: true }))
      .toEqual([{ field: 'gitUrl', message: '请填写 Git 仓库地址' }]);
    expect(validateProjectConfig(newForm({ detectionMethod: 'SVN拉取' }), { requireCodePackage: true }))
      .toEqual([{ field: 'gitUrl', message: '请填写 SVN 仓库地址' }]);
  });

  it('都填好的表单没有错误', () => {
    expect(validateProjectConfig(newForm({ fileUuid: 'a.zip' }), { requireCodePackage: true })).toEqual([]);
  });
});

describe('这次扫描会做什么（白话摘要）', () => {
  const base = {
    language: 'go',
    firstScan: true,
    defaultScanMode: 'incremental' as const,
    aiAuditEnabled: true,
    scanComponentVulnerabilities: true,
    analyzeDependencyCode: false,
  };

  it('新建项目：首次全量 + AI 复核 + 查组件漏洞', () => {
    expect(buildScanSummary(base)).toEqual([
      'Go 项目',
      '首次为全量扫描',
      '静态检测结果由 AI 逐条复核',
      '检查第三方组件的已知漏洞',
      '不分析第三方依赖代码',
    ]);
  });

  it('选项变化即时反映', () => {
    expect(buildScanSummary({ ...base, aiAuditEnabled: false })[2]).toBe('仅静态检测，不调用 AI');
    expect(buildScanSummary({ ...base, scanComponentVulnerabilities: false })[3]).toBe('不检查第三方组件漏洞');
    expect(buildScanSummary({ ...base, analyzeDependencyCode: true })[4]).toBe('连第三方依赖代码一起分析');
    expect(buildScanSummary({ ...base, firstScan: false })[1]).toBe('只扫描有变化的部分');
    expect(buildScanSummary({ ...base, firstScan: false, defaultScanMode: 'full' })[1]).toBe('每次全量扫描');
  });

  it('还没选语言时不硬造一个「 项目」', () => {
    expect(buildScanSummary({ ...base, language: '' })[0]).toBe('首次为全量扫描');
  });
});

describe('保存后的落点', () => {
  it('开启 AI 审计 → AI 审计工作台，带项目定位参数', () => {
    const entry = buildAuditEntry({
      projectId: 338, systemId: '7', systemName: '大数据 平台', projectName: 'sub2api', aiAuditEnabled: true,
    });
    expect(entry.kind).toBe('ai-audit');
    expect(entry.path).toBe('/ai-audit?projectId=338&systemName=%E5%A4%A7%E6%95%B0%E6%8D%AE%20%E5%B9%B3%E5%8F%B0&projectName=sub2api&systemId=7');
  });

  it('未开启（或后端回 null）→ 静态检测结果页，带 fileUuid', () => {
    for (const aiAuditEnabled of [false, null, undefined]) {
      const entry = buildAuditEntry({
        projectId: 1, systemId: '7', systemName: 's', projectName: 'p', fileUuid: 'abc.zip', aiAuditEnabled,
      });
      expect(entry.kind).toBe('defect-audit');
      expect(entry.path).toBe('/defect-audit?projectId=1&systemName=s&projectName=p&systemId=7&fileUuid=abc.zip');
    }
  });
});

describe('草稿', () => {
  const createStorage = () => {
    const store = new Map<string, string>();
    return {
      getItem: (key: string) => store.get(key) ?? null,
      setItem: (key: string, value: string) => { store.set(key, value); },
      removeItem: (key: string) => { store.delete(key); },
      dump: () => store,
    };
  };

  it('写入后能读回，内容一致', () => {
    const storage = createStorage();
    const form = newForm({ detectionMethod: 'Git拉取', gitUrl: 'http://git/x', aiAuditVulnTypes: ['XSS'] });
    const draft = createProjectConfigDraft(form, { name: 'a.zip', size: 10 }, true, new Date('2026-12-15T08:00:00Z'));
    expect(writeProjectConfigDraft(storage, '338', draft)).toBe(true);
    const restored = readProjectConfigDraft(storage, '338');
    expect(restored?.savedAt).toBe('2026-12-15T08:00:00.000Z');
    expect(restored?.formData).toEqual(form);
    expect(restored?.uploadedFile).toEqual({ name: 'a.zip', size: 10 });
    expect(restored?.detectionMethodTouched).toBe(true);
  });

  it('清除后再读为空；不同系统互不影响', () => {
    const storage = createStorage();
    writeProjectConfigDraft(storage, '338', createProjectConfigDraft(newForm(), null, false));
    writeProjectConfigDraft(storage, '999', createProjectConfigDraft(newForm({ language: 'php' }), null, false));
    expect(readProjectConfigDraft(storage, '338')?.formData.language).toBe('go');
    expect(readProjectConfigDraft(storage, '999')?.formData.language).toBe('php');
    clearProjectConfigDraft(storage, '338');
    expect(readProjectConfigDraft(storage, '338')).toBeNull();
    expect(readProjectConfigDraft(storage, '999')).not.toBeNull();
    expect(projectConfigDraftStorageKey('338')).not.toBe(projectConfigDraftStorageKey('999'));
  });

  it('坏掉的、版本不对的草稿当作没有', () => {
    expect(parseProjectConfigDraft(null)).toBeNull();
    expect(parseProjectConfigDraft('')).toBeNull();
    expect(parseProjectConfigDraft('{not json')).toBeNull();
    expect(parseProjectConfigDraft(JSON.stringify({ version: 99 }))).toBeNull();
    expect(parseProjectConfigDraft(JSON.stringify({ version: 1, formData: 'garbage' }))).toBeNull();
  });

  it('草稿里的未知键、类型不对的值、不在允许范围内的枚举一律丢弃', () => {
    const draft = parseProjectConfigDraft(JSON.stringify({
      version: 1,
      savedAt: 'x',
      formData: {
        language: 'go',
        gitUrl: 'http://git/x',
        detectionMethod: 'svn!!',
        aiAuditEnabled: 'yes',
        credentialId: 'not-a-number',
        aiAuditVulnTypes: ['XSS', 42, null],
        aiAuditContractMode: 'V9',
        forceGitRefresh: true,
        hackerKey: 'pwned',
      },
      uploadedFile: { name: 7 },
    }));
    expect(draft).not.toBeNull();
    const form = draft!.formData;
    expect(form.language).toBe('go');
    expect(form.gitUrl).toBe('http://git/x');
    expect(form.detectionMethod).toBe('本地上传');
    expect(form.aiAuditEnabled).toBe(true);
    expect(form.credentialId).toBeNull();
    expect(form.aiAuditVulnTypes).toEqual(['XSS']);
    expect(form.aiAuditContractMode).toBe('LEGACY');
    expect(draft!.uploadedFile).toBeNull();
    expect('hackerKey' in form).toBe(false);
  });

  it('可为空的字段（代码包、凭证）按声明的类型恢复，类型不对的丢弃', () => {
    const good = parseProjectConfigDraft(JSON.stringify({
      version: 1,
      savedAt: 'x',
      formData: { fileUuid: 'f-1.zip', credentialId: 12 },
      uploadedFile: { name: 'f-1.zip', size: 10 },
    }));
    expect(good?.formData.fileUuid).toBe('f-1.zip');
    expect(good?.formData.credentialId).toBe(12);
    expect(good?.uploadedFile).toEqual({ name: 'f-1.zip', size: 10 });

    const bad = parseProjectConfigDraft(JSON.stringify({
      version: 1,
      savedAt: 'x',
      formData: { fileUuid: 42, credentialId: 'abc' },
    }));
    expect(bad?.formData.fileUuid).toBeNull();
    expect(bad?.formData.credentialId).toBeNull();
  });

  it('恢复时名称和版本以用户填过的为准，不被地址栏的新值冲掉；一次性动作不从草稿恢复', () => {
    const draft = parseProjectConfigDraft(JSON.stringify({
      version: 1,
      savedAt: 'x',
      formData: { systemName: '草稿里的名字', version: '草稿版本', language: 'php', forceGitRefresh: true },
    }));
    const fresh = createDefaultFormData({ systemName: 'sub2api', version: 'v1.0.2', language: '' });
    const restored = restoreFormDataFromDraft(draft!, fresh, { systemName: 'sub2api', version: 'v1.0.999' });
    expect(restored.systemName).toBe('草稿里的名字');
    expect(restored.version).toBe('草稿版本');
    expect(restored.language).toBe('php');
    expect(restored.forceGitRefresh).toBe(false);
  });

  it('草稿里没填名称或版本时才用地址栏的', () => {
    const draft = createProjectConfigDraft(newForm({ systemName: '', version: '' }), null, false);
    const restored = restoreFormDataFromDraft(draft, createDefaultFormData(), { systemName: 'sub2api', version: 'v9' });
    expect(restored.systemName).toBe('sub2api');
    expect(restored.version).toBe('v9');
  });

  it('本地存储不可用（隐私模式 / 配额满）不抛错', () => {
    const broken = {
      getItem: () => { throw new Error('denied'); },
      setItem: () => { throw new Error('quota'); },
      removeItem: () => { throw new Error('denied'); },
    };
    expect(readProjectConfigDraft(broken, '338')).toBeNull();
    expect(writeProjectConfigDraft(broken, '338', createProjectConfigDraft(newForm(), null, false))).toBe(false);
    expect(() => clearProjectConfigDraft(broken, '338')).not.toThrow();
  });
});

describe('模型候选合并', () => {
  it('已保存的在前、实时拉取的在后，按模型名去重', () => {
    const merged = mergeModelOptions(
      [{ model: 'glm-4.5', entryName: 'GLM', label: 'GLM · glm-4.5' }],
      [
        { model: 'glm-4.5', entryName: 'GLM', label: 'GLM · glm-4.5' },
        { model: 'glm-5.3', entryName: 'GLM', label: 'GLM · glm-5.3' },
        { model: '', entryName: 'x', label: 'x' },
      ],
    );
    expect(merged.map((row) => row.model)).toEqual(['glm-4.5', 'glm-5.3']);
    expect(mergeModelOptions(undefined, [])).toEqual([]);
  });
});

describe('分析引擎展示名', () => {
  it('Java 的引擎名是泛称，补上语言名', () => {
    expect(engineDisplayLabel('java源码')).toBe('Java 默认引擎');
    expect(engineDisplayLabel('java字节码')).toBe('Java 默认引擎');
  });

  it('其余语言沿用引擎自己的名字；没选语言时保持原样', () => {
    expect(engineDisplayLabel('go')).toBe('Go AST 引擎');
    expect(engineDisplayLabel('php')).toBe('PHP 内置引擎');
    expect(engineDisplayLabel('')).toBe('默认引擎');
    expect(engineDisplayLabel(null)).toBe('默认引擎');
  });
});

describe('审计方式下拉的白话选项值', () => {
  it('存储值与下拉值互转；认不出的旧值按现行方式显示', () => {
    expect(auditModeSelectValue('LEGACY')).toBe('现行方式');
    expect(auditModeSelectValue('SHADOW_V2')).toBe('试运行');
    expect(auditModeSelectValue('ENFORCE_V2')).toBe('以新版为准');
    expect(auditModeSelectValue(null)).toBe('现行方式');
    expect(auditModeSelectValue('WHATEVER')).toBe('现行方式');
    expect(auditModeStoredValue('试运行')).toBe('SHADOW_V2');
    expect(auditModeStoredValue('以新版为准')).toBe('ENFORCE_V2');
    expect(auditModeStoredValue('现行方式')).toBe('LEGACY');
    expect(auditModeStoredValue('别的')).toBe('LEGACY');
  });

  it('选项值与标签里都不出现存储用的内部代号', () => {
    const text = AUDIT_MODE_SELECT_OPTIONS.map((option) => option.value + option.label).join(' ');
    expect(text).not.toMatch(/LEGACY|SHADOW_V2|ENFORCE_V2/);
  });
});
