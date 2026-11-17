/**
 * SAST 规则中心（统一规则工作台）：
 * 一个页面完成 Java / Go / PHP / JavaScript / C# / CodeQL 全部检测规则的查询、启停、调优、
 * 验证（试跑）与导入导出，外加漏洞类型字典管理。
 * 页面壳负责数据加载、筛选编排与各子组件组装。
 */
import React, { useEffect, useMemo, useState } from 'react';
import { Button, Card, Dropdown, Popconfirm, Segmented, Space, Typography, message } from 'antd';
import {
  DownOutlined,
  PlusOutlined,
  ReloadOutlined,
  SecurityScanOutlined,
  ThunderboltOutlined,
} from '@ant-design/icons';
import { usePageStyles } from '../../hooks/usePageStyles';
import { useThemeTokens } from '../../hooks/useThemeTokens';
import {
  deleteCodeQlRule,
  deleteSastRule,
  fetchCodeQlRules,
  fetchSastRules,
  fetchVulnerabilityTypes,
  initializeDefaultCodeQlRules,
  initializeDefaultCsharpRules,
  initializeDefaultGoRules,
  initializeDefaultJavaRules,
  initializeDefaultJavascriptRules,
  updateCodeQlRuleStatus,
  updateSastRuleStatus,
} from '../../services/sastRuleService';
import type {
  CodeQlRule,
  RuleFilterParams,
  RuleLanguageCode,
  SastRule,
  UnifiedRuleRow,
  VulnerabilityType,
} from '../../types/sastRule';
import RuleOverviewCards from './RuleOverviewCards';
import RuleFilters from './RuleFilters';
import RuleTable from './RuleTable';
import RuleDetailDrawer from './RuleDetailDrawer';
import RuleEditModal, { type RuleEditScope } from './RuleEditModal';
import PhpRuleEditModal from './PhpRuleEditModal';
import ImportExportActions from './ImportExportActions';
import VulnerabilityTypePanel from './VulnerabilityTypePanel';
import RuleHelpCard from './RuleHelpCard';
import {
  goRuleTypeLabel,
  isEngineSeedLanguage,
  normalizeSeverity,
  phpRuleTypeLabel,
  phpVulnTypeLabel,
  seedRuleVulnType,
  vulnerabilityTypeOptionLabel,
} from './constants';

const { Title, Text } = Typography;

interface EditModalState {
  open: boolean;
  scope: RuleEditScope;
  mode: 'create' | 'edit';
  language: 'java' | 'go';
  rule: SastRule | CodeQlRule | null;
}

const INITIAL_FILTERS: RuleFilterParams = {
  keyword: '',
  language: '',
  ruleType: '',
  severity: '',
  enabled: '',
};

const INITIAL_EDIT_STATE: EditModalState = {
  open: false,
  scope: 'builtin',
  mode: 'create',
  language: 'java',
  rule: null,
};

const SastRuleCenter: React.FC = () => {
  const ps = usePageStyles();
  const tokens = useThemeTokens();
  const [messageApi, messageHolder] = message.useMessage();

  const [view, setView] = useState<'rules' | 'types'>('rules');
  const [javaRules, setJavaRules] = useState<SastRule[]>([]);
  const [goRules, setGoRules] = useState<SastRule[]>([]);
  const [phpRules, setPhpRules] = useState<SastRule[]>([]);
  const [javascriptRules, setJavascriptRules] = useState<SastRule[]>([]);
  const [csharpRules, setCsharpRules] = useState<SastRule[]>([]);
  const [pythonRules, setPythonRules] = useState<SastRule[]>([]);
  const [cppRules, setCppRules] = useState<SastRule[]>([]);
  const [codeQlRules, setCodeQlRules] = useState<CodeQlRule[]>([]);
  const [vulnerabilityTypes, setVulnerabilityTypes] = useState<VulnerabilityType[]>([]);
  const [loading, setLoading] = useState(false);
  const [filters, setFilters] = useState<RuleFilterParams>(INITIAL_FILTERS);

  const [detailOpen, setDetailOpen] = useState(false);
  const [detailRow, setDetailRow] = useState<UnifiedRuleRow | null>(null);
  const [editState, setEditState] = useState<EditModalState>(INITIAL_EDIT_STATE);
  const [phpEdit, setPhpEdit] = useState<{ open: boolean; rule: SastRule | null; language: 'php' | 'javascript' | 'csharp' | 'python' | 'cpp' }>({
    open: false,
    rule: null,
    language: 'php',
  });

  /** 后端一次只能按单语言查询，统一视图并行拉取各语言 SAST 规则 + CodeQL 规则 */
  const loadRules = async () => {
    setLoading(true);
    try {
      const [javaResult, goResult, phpResult, jsResult, csharpResult, pythonResult, cppResult, codeQlResult] = await Promise.allSettled([
        fetchSastRules('java'),
        fetchSastRules('go'),
        fetchSastRules('php'),
        fetchSastRules('javascript'),
        fetchSastRules('csharp'),
        fetchSastRules('python'),
        fetchSastRules('cpp'),
        fetchCodeQlRules(),
      ]);
      if (javaResult.status === 'fulfilled' && Array.isArray(javaResult.value)) {
        setJavaRules(javaResult.value);
      }
      if (goResult.status === 'fulfilled' && Array.isArray(goResult.value)) {
        setGoRules(goResult.value);
      }
      if (phpResult.status === 'fulfilled' && Array.isArray(phpResult.value)) {
        setPhpRules(phpResult.value);
      }
      if (jsResult.status === 'fulfilled' && Array.isArray(jsResult.value)) {
        setJavascriptRules(jsResult.value);
      }
      if (csharpResult.status === 'fulfilled' && Array.isArray(csharpResult.value)) {
        setCsharpRules(csharpResult.value);
      }
      if (pythonResult.status === 'fulfilled' && Array.isArray(pythonResult.value)) {
        setPythonRules(pythonResult.value);
      }
      if (cppResult.status === 'fulfilled' && Array.isArray(cppResult.value)) {
        setCppRules(cppResult.value);
      }
      if (codeQlResult.status === 'fulfilled' && Array.isArray(codeQlResult.value)) {
        setCodeQlRules(codeQlResult.value);
      }
      if (
        javaResult.status === 'rejected' ||
        goResult.status === 'rejected' ||
        phpResult.status === 'rejected' ||
        jsResult.status === 'rejected' ||
        csharpResult.status === 'rejected' ||
        cppResult.status === 'rejected' ||
        codeQlResult.status === 'rejected'
      ) {
        messageApi.error('部分规则列表加载失败');
      }
    } finally {
      setLoading(false);
    }
  };

  const loadVulnerabilityTypes = async () => {
    try {
      const data = await fetchVulnerabilityTypes();
      if (data.success) {
        setVulnerabilityTypes(data.data || []);
      } else {
        messageApi.error('获取漏洞类型失败');
      }
    } catch {
      messageApi.error('获取漏洞类型失败');
    }
  };

  useEffect(() => {
    loadRules();
    loadVulnerabilityTypes();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  /** 统一规则行：SAST 各语言（空 language 按 java 语义归组）+ CodeQL 虚拟语言 */
  const allRows = useMemo<UnifiedRuleRow[]>(() => {
    const mapSast = (rules: SastRule[], fallback: RuleLanguageCode): UnifiedRuleRow[] =>
      rules.map((rule) => {
        const raw = String(rule.language || '').toLowerCase();
        const language: RuleLanguageCode =
          raw === 'go' || raw === 'php' || raw === 'javascript' || raw === 'csharp' || raw === 'python' || raw === 'cpp' ? raw : fallback;
        // PHP 台账 rule_type 存引擎种类（TAINT/PATTERN），映射为漏洞类型码与其它语言对齐；
        // 原始种类保留在 rule.ruleType（详情抽屉展示），编辑保存回传原始对象不受影响。
        const ruleType = seedRuleVulnType(language, rule.ruleName) ?? rule.ruleType;
        return {
          key: `sast-${rule.id}`,
          kind: 'sast',
          language,
          id: rule.id,
          ruleName: rule.ruleName,
          ruleDescription: rule.ruleDescription,
          ruleType,
          severity: rule.severity,
          enabled: rule.enabled,
          updateTime: rule.updateTime,
          rule,
        };
      });
    const codeQlRows: UnifiedRuleRow[] = codeQlRules.map((rule) => ({
      key: `codeql-${rule.id}`,
      kind: 'codeql',
      language: 'codeql',
      id: rule.id,
      ruleName: rule.ruleName,
      ruleDescription: rule.ruleDescription,
      ruleType: rule.ruleType,
      severity: rule.severity,
      enabled: rule.enabled,
      updateTime: rule.updateTime,
      rule,
    }));
    return [
      ...mapSast(javaRules, 'java'),
      ...mapSast(goRules, 'go'),
      ...mapSast(phpRules, 'php'),
      ...mapSast(javascriptRules, 'javascript'),
      ...mapSast(csharpRules, 'csharp'),
      ...mapSast(pythonRules, 'python'),
      ...mapSast(cppRules, 'cpp'),
      ...codeQlRows,
    ];
  }, [javaRules, goRules, phpRules, javascriptRules, csharpRules, pythonRules, cppRules, codeQlRules]);

  const filteredRows = useMemo<UnifiedRuleRow[]>(() => {
    const keyword = filters.keyword.trim().toLowerCase();
    return allRows.filter((row) => {
      if (keyword) {
        const haystack = `${row.ruleName || ''}\n${row.ruleDescription || ''}`.toLowerCase();
        if (!haystack.includes(keyword)) {
          return false;
        }
      }
      if (filters.language && row.language !== filters.language) {
        return false;
      }
      if (filters.ruleType && (row.ruleType || '') !== filters.ruleType) {
        return false;
      }
      if (filters.severity && normalizeSeverity(row.severity) !== filters.severity) {
        return false;
      }
      if (filters.enabled === 'true' && row.enabled !== true) {
        return false;
      }
      if (filters.enabled === 'false' && row.enabled === true) {
        return false;
      }
      return true;
    });
  }, [allRows, filters]);

  /** 规则类型筛选项：值域从数据动态提取，展示名优先漏洞类型字典 / Go / PHP 映射 */
  const ruleTypeOptions = useMemo(() => {
    const seen = new Map<string, { value: string; label: string }>();
    for (const row of allRows) {
      const raw = row.ruleType;
      if (raw == null || String(raw).trim() === '' || seen.has(raw)) {
        continue;
      }
      const known = vulnerabilityTypes.find((type) => type.typeName === raw);
      const label = known
        ? vulnerabilityTypeOptionLabel(known)
        : row.language === 'go'
          ? goRuleTypeLabel(raw)
          : isEngineSeedLanguage(row.language)
            ? phpVulnTypeLabel(raw) || phpRuleTypeLabel(String(raw).toUpperCase())
            : raw;
      seen.set(raw, { value: raw, label });
    }
    return Array.from(seen.values()).sort((a, b) => a.label.localeCompare(b.label));
  }, [allRows, vulnerabilityTypes]);

  // ---------------- 行级操作 ----------------

  const handleToggleStatus = async (row: UnifiedRuleRow, enabled: boolean) => {
    try {
      setLoading(true);
      if (row.kind === 'codeql') {
        await updateCodeQlRuleStatus(row.id, enabled);
        messageApi.success(enabled ? 'CodeQL规则已启用' : 'CodeQL规则已禁用');
      } else {
        await updateSastRuleStatus(row.id, enabled);
        messageApi.success(enabled ? '规则已启用' : '规则已禁用');
      }
      await loadRules();
    } catch {
      messageApi.error('状态更新失败');
    } finally {
      setLoading(false);
    }
  };

  const handleDelete = async (row: UnifiedRuleRow) => {
    try {
      setLoading(true);
      if (row.kind === 'codeql') {
        await deleteCodeQlRule(row.id);
        messageApi.success('CodeQL规则删除成功');
      } else {
        await deleteSastRule(row.id);
        messageApi.success('规则删除成功');
      }
      await loadRules();
    } catch {
      messageApi.error(row.kind === 'codeql' ? 'CodeQL规则删除失败' : '规则删除失败');
    } finally {
      setLoading(false);
    }
  };

  /** 批量启停：按 kind 分流到对应接口，CodeQL 不受 SAST 批量操作影响 */
  const handleBulkToggle = async (rows: UnifiedRuleRow[], enabled: boolean) => {
    if (rows.length === 0) {
      return;
    }
    try {
      setLoading(true);
      const sastRows = rows.filter((row) => row.kind === 'sast');
      const codeQlRowsToToggle = rows.filter((row) => row.kind === 'codeql');
      await Promise.all([
        ...sastRows.map((row) => updateSastRuleStatus(row.id, enabled)),
        ...codeQlRowsToToggle.map((row) => updateCodeQlRuleStatus(row.id, enabled)),
      ]);
      messageApi.success(enabled ? `已启用 ${rows.length} 条规则` : `已停用 ${rows.length} 条规则`);
      await loadRules();
    } catch {
      messageApi.error('批量更新规则状态失败');
    } finally {
      setLoading(false);
    }
  };

  /** 全部开启/关闭：作用于当前筛选结果的 SAST 规则（不含 CodeQL） */
  const handleToggleAllSast = async (enabled: boolean) => {
    const targets = filteredRows.filter((row) => row.kind === 'sast' && row.enabled !== enabled);
    if (targets.length === 0) {
      messageApi.info(enabled ? '当前筛选下所有 SAST 规则已处于开启状态' : '当前筛选下所有 SAST 规则已处于关闭状态');
      return;
    }
    try {
      setLoading(true);
      await Promise.all(targets.map((row) => updateSastRuleStatus(row.id, enabled)));
      messageApi.success(enabled ? `已开启 ${targets.length} 条 SAST 规则` : `已关闭 ${targets.length} 条 SAST 规则`);
      await loadRules();
    } catch {
      messageApi.error('批量更新规则状态失败');
    } finally {
      setLoading(false);
    }
  };

  // ---------------- 初始化默认 ----------------

  const handleInitialize = async (target: 'java' | 'go' | 'javascript' | 'csharp' | 'codeql') => {
    try {
      setLoading(true);
      const data =
        target === 'java'
          ? await initializeDefaultJavaRules()
          : target === 'go'
            ? await initializeDefaultGoRules()
            : target === 'javascript'
              ? await initializeDefaultJavascriptRules()
              : target === 'csharp'
                ? await initializeDefaultCsharpRules()
                : await initializeDefaultCodeQlRules();
      if (data.success) {
        const labels: Record<typeof target, string> = {
          java: '默认规则',
          go: '默认Go规则',
          javascript: '默认 JavaScript 规则',
          csharp: '默认 C# 规则',
          codeql: '默认CodeQL规则',
        };
        messageApi.success(`${labels[target]}初始化成功`);
        await loadRules();
      } else {
        messageApi.error('初始化失败');
      }
    } catch {
      messageApi.error('初始化失败');
    } finally {
      setLoading(false);
    }
  };

  // ---------------- 新增 / 编辑 ----------------

  const handleAddRule = (target: 'java' | 'go' | 'codeql') => {
    if (target === 'codeql') {
      setEditState({ open: true, scope: 'codeql', mode: 'create', language: 'java', rule: null });
      return;
    }
    setEditState({ open: true, scope: 'builtin', mode: 'create', language: target, rule: null });
  };

  const handleEditRow = (row: UnifiedRuleRow) => {
    if (isEngineSeedLanguage(row.language)) {
      setPhpEdit({
        open: true,
        rule: row.rule as SastRule,
        language: row.language as 'php' | 'javascript' | 'csharp' | 'python' | 'cpp',
      });
      return;
    }
    if (row.kind === 'codeql') {
      setEditState({
        open: true,
        scope: 'codeql',
        mode: 'edit',
        language: 'java',
        rule: row.rule as CodeQlRule,
      });
      return;
    }
    setEditState({
      open: true,
      scope: 'builtin',
      mode: 'edit',
      language: row.language === 'go' ? 'go' : 'java',
      rule: row.rule as SastRule,
    });
  };

  const openDetail = (row: UnifiedRuleRow) => {
    setDetailRow(row);
    setDetailOpen(true);
  };

  // ---------------- 渲染 ----------------

  const toolbar = (
    <Space wrap>
      <Button
        icon={<ReloadOutlined />}
        loading={loading}
        onClick={() => {
          loadRules();
          loadVulnerabilityTypes();
        }}
      >
        刷新
      </Button>
      <Dropdown
        menu={{
          items: [
            { key: 'java', label: 'Java 规则' },
            { key: 'go', label: 'Go 规则' },
            { key: 'codeql', label: 'CodeQL 规则' },
          ],
          onClick: ({ key }) => handleAddRule(key as 'java' | 'go' | 'codeql'),
        }}
      >
        <Button type="primary" icon={<PlusOutlined />}>
          新增规则 <DownOutlined />
        </Button>
      </Dropdown>
      <Dropdown
        menu={{
          items: [
            { key: 'java', label: '默认 Java 规则（27 条）' },
            { key: 'go', label: '默认 Go 规则（20 条）' },
            { key: 'javascript', label: '默认 JavaScript 规则（11 条）' },
            { key: 'csharp', label: '默认 C# 规则（10 条）' },
            { key: 'codeql', label: '默认 CodeQL 规则' },
          ],
          onClick: ({ key }) => handleInitialize(key as 'java' | 'go' | 'javascript' | 'csharp' | 'codeql'),
        }}
      >
        <Button icon={<ThunderboltOutlined />}>
          初始化默认 <DownOutlined />
        </Button>
      </Dropdown>
      <ImportExportActions messageApi={messageApi} onImported={loadRules} />
      <Button loading={loading} onClick={() => handleToggleAllSast(true)}>
        全部开启
      </Button>
      <Popconfirm
        title="确认全部关闭？"
        description="将关闭当前筛选结果中所有 SAST 规则，不影响 CodeQL 规则。"
        onConfirm={() => handleToggleAllSast(false)}
        okText="确认"
        cancelText="取消"
      >
        <Button loading={loading}>全部关闭</Button>
      </Popconfirm>
    </Space>
  );

  return (
    <div>
      {messageHolder}
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 16 }}>
        <div style={ps.pageHeaderIcon}>
          <SecurityScanOutlined style={{ fontSize: 20, color: tokens.color.primary }} />
        </div>
        <div>
          <Title
            level={4}
            style={{
              fontWeight: 600,
              color: tokens.color.text.primary,
              lineHeight: 1.4,
              fontSize: '1.125rem',
              margin: 0,
            }}
          >
            SAST 规则中心
          </Title>
          <Text type="secondary" style={{ fontSize: 12 }}>
            统一管理 Java / Go / PHP / JavaScript / C# / CodeQL 检测规则与漏洞类型字典
          </Text>
        </div>
        <span style={{ flex: 1 }} />
        <Segmented
          value={view}
          onChange={(value) => setView(value as 'rules' | 'types')}
          options={[
            { label: '规则', value: 'rules' },
            { label: '漏洞类型', value: 'types' },
          ]}
        />
      </div>

      {view === 'rules' && (
        <>
          <RuleOverviewCards
            rows={allRows}
            activeLanguage={filters.language}
            onLanguageClick={(language) => setFilters((prev) => ({ ...prev, language }))}
          />
          <Card style={ps.card} title={<Text strong>规则列表</Text>} extra={toolbar}>
            <RuleFilters
              params={filters}
              ruleTypeOptions={ruleTypeOptions}
              onChange={(patch) => setFilters((prev) => ({ ...prev, ...patch }))}
              onReset={() => setFilters(INITIAL_FILTERS)}
            />
            <RuleTable
              rows={filteredRows}
              loading={loading}
              vulnerabilityTypes={vulnerabilityTypes}
              onToggleStatus={handleToggleStatus}
              onDelete={handleDelete}
              onDetail={openDetail}
              onEdit={handleEditRow}
              onBulkToggle={handleBulkToggle}
            />
          </Card>
          <RuleHelpCard />
        </>
      )}

      {view === 'types' && (
        <VulnerabilityTypePanel
          types={vulnerabilityTypes}
          loading={loading}
          messageApi={messageApi}
          onRefresh={loadVulnerabilityTypes}
        />
      )}

      <RuleDetailDrawer
        open={detailOpen}
        row={detailRow}
        onClose={() => setDetailOpen(false)}
        onEdit={handleEditRow}
      />

      <RuleEditModal
        open={editState.open}
        scope={editState.scope}
        mode={editState.mode}
        language={editState.language}
        rule={editState.rule}
        vulnerabilityTypes={vulnerabilityTypes}
        messageApi={messageApi}
        onCancel={() => setEditState((prev) => ({ ...prev, open: false }))}
        onSaved={() => {
          setEditState((prev) => ({ ...prev, open: false }));
          loadRules();
        }}
      />

      <PhpRuleEditModal
        open={phpEdit.open}
        rule={phpEdit.rule}
        language={phpEdit.language}
        messageApi={messageApi}
        onCancel={() => setPhpEdit((prev) => ({ ...prev, open: false }))}
        onSaved={() => {
          setPhpEdit((prev) => ({ ...prev, open: false }));
          loadRules();
        }}
      />
    </div>
  );
};

export default SastRuleCenter;
