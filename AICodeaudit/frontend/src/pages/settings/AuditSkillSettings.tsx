import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Col,
  Descriptions,
  Drawer,
  Input,
  Modal,
  Popconfirm,
  Row,
  Select,
  Space,
  Statistic,
  Switch,
  Table,
  Tag,
  Tooltip,
  Typography,
  Upload,
  message,
} from 'antd';
import type { UploadRequestOption } from '@rc-component/upload/lib/interface';
import {
  CheckCircleOutlined,
  CodeOutlined,
  DeleteOutlined,
  EyeOutlined,
  PlayCircleOutlined,
  ReloadOutlined,
  ThunderboltOutlined,
  UploadOutlined,
  WarningOutlined,
} from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';
import { del, get, post, postForm, put } from '../../utils/api';
import { toastSettingsError, toastSettingsSuccess } from '../../utils/settingsUsage';

const { Text, Paragraph } = Typography;

interface SkillToolView {
  name: string;
  description?: string;
  endpoint?: string;
}

interface ScriptDeclView {
  name: string;
  entry: string;
  description?: string;
  language?: string;
  timeoutSeconds?: number;
  hook?: string;
  preAudit?: boolean;
}

interface ImportedMetaView {
  importedAt?: string;
  zipSha256?: string;
  fileCount?: number;
  originalFilename?: string;
}

type SkillReviewStatus = 'BUILTIN' | 'PENDING' | 'CONFIRMED';

interface SkillView {
  id: string;
  name: string;
  version: string;
  tier: 'PROMPT' | 'TOOL' | 'FLOW';
  tierLabel: string;
  description: string;
  author?: string;
  source: 'BUILTIN' | 'IMPORTED';
  enabledByDefault: boolean;
  order: number;
  promptSection: string;
  promptSectionChars: number;
  triggersLanguages: string[];
  triggersDefectTypes: string[];
  triggersEngines: string[];
  tools: SkillToolView[];
  scripts: ScriptDeclView[];
  importedMeta?: ImportedMetaView;
  globalOverride: boolean;
  effectiveEnabled: boolean;
  resolved: boolean;
  reviewStatus?: SkillReviewStatus;
  reviewedBy?: string | null;
  reviewedAt?: string | null;
  wildcardWarn?: boolean;
}

interface ScriptRuntimeView {
  enabled: boolean;
  pythonCommand: string;
  defaultTimeoutSeconds: number;
  maxTimeoutSeconds: number;
}

interface SkillsResponse {
  success: boolean;
  count: number;
  skills: SkillView[];
  scriptRuntime?: ScriptRuntimeView;
}

interface PreviewResponse {
  success: boolean;
  skillIds: string[];
  resolvedCount: number;
  section: string;
  sectionChars: number;
  manifestJson: string | null;
}

interface ScriptRunResponse {
  success: boolean;
  skillId: string;
  script: string;
  outcome: {
    status: string;
    hints: string[];
    dataJson?: string;
    message?: string;
    exitCode?: number;
    durationMs: number;
    timedOut: boolean;
    stderrPreview?: string;
  };
}

const TIER_COLORS: Record<string, string> = {
  PROMPT: 'blue',
  TOOL: 'orange',
  FLOW: 'purple',
};

/** 审核状态兜底：内置技能恒为 BUILTIN；导入技能后端未返回（旧版本）时按待审核处理 */
const reviewStatusOf = (skill: SkillView): SkillReviewStatus =>
  skill.source === 'BUILTIN' ? 'BUILTIN' : (skill.reviewStatus ?? 'PENDING');

const preStyle: React.CSSProperties = {
  margin: 0,
  padding: 12,
  background: 'rgba(128, 128, 128, 0.08)',
  borderRadius: 6,
  fontSize: 12,
  lineHeight: 1.7,
  whiteSpace: 'pre-wrap',
  wordBreak: 'break-word',
  maxHeight: 420,
  overflow: 'auto',
};

const DEFAULT_SCRIPT_INPUT = `{
  "defectType": "SQL注入",
  "language": "java",
  "slink": "String sql = \\"SELECT * FROM t WHERE id=\\" + id;",
  "stack": "",
  "codeBlocks": ""
}`;

/**
 * 审计技能（可插拔能力包）管理面板：
 * - 技能清单查看（层级/触发条件/工具/规则全文/脚本声明）
 * - ZIP 技能包导入与卸载（含 Python 脚本，pre_audit 钩子自动注入审计）
 * - 人工审核闸门：导入一律待审核（不参与审计解析），管理员确认放行（确认即启用）；内置技能随平台发布即受信
 * - 平台级开关：单个开关 + 批量启停 + 还原默认（全项目统一生效，适用范围由触发条件自动匹配）
 * - 命中试算、注入预览、脚本试运行
 * 详见 docs/ai-skill-framework-design.md。
 */
const AuditSkillSettings: React.FC = () => {
  const [loading, setLoading] = useState(false);
  const [language, setLanguage] = useState<string>('java');
  const [defectType, setDefectType] = useState<string>('');
  const [tierFilter, setTierFilter] = useState<string>('ALL');
  const [reviewFilter, setReviewFilter] = useState<string>('ALL');
  const [keyword, setKeyword] = useState<string>('');
  const [skills, setSkills] = useState<SkillView[]>([]);
  const [scriptRuntime, setScriptRuntime] = useState<ScriptRuntimeView | null>(null);
  const [detailSkill, setDetailSkill] = useState<SkillView | null>(null);
  const [previewOpen, setPreviewOpen] = useState(false);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [batching, setBatching] = useState(false);
  const [importForce, setImportForce] = useState(false);
  const [importing, setImporting] = useState(false);
  const [runScript, setRunScript] = useState<{ skill: SkillView; script: ScriptDeclView } | null>(null);
  const [runInput, setRunInput] = useState(DEFAULT_SCRIPT_INPUT);
  const [runLoading, setRunLoading] = useState(false);
  const [runResult, setRunResult] = useState<ScriptRunResponse | null>(null);

  const loadSkills = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (language) params.set('language', language);
      if (defectType.trim()) params.set('defectType', defectType.trim());
      const query = params.toString();
      const resp = await get<SkillsResponse>(`/api/ai-audit/skills${query ? `?${query}` : ''}`);
      setSkills(resp.skills ?? []);
      setScriptRuntime(resp.scriptRuntime ?? null);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载审计技能失败');
    } finally {
      setLoading(false);
    }
  }, [language, defectType]);

  useEffect(() => {
    loadSkills();
  }, [loadSkills]);

  const filteredSkills = useMemo(
    () =>
      skills.filter((skill) => {
        if (tierFilter !== 'ALL' && skill.tier !== tierFilter) return false;
        if (reviewFilter !== 'ALL' && reviewStatusOf(skill) !== reviewFilter) return false;
        if (keyword.trim()) {
          const kw = keyword.trim().toLowerCase();
          if (!skill.id.toLowerCase().includes(kw) && !skill.name.toLowerCase().includes(kw)) {
            return false;
          }
        }
        return true;
      }),
    [skills, tierFilter, reviewFilter, keyword],
  );

  const stats = useMemo(
    () => ({
      total: skills.length,
      effectiveEnabled: skills.filter((skill) => skill.effectiveEnabled).length,
      pendingReview: skills.filter((skill) => reviewStatusOf(skill) === 'PENDING').length,
      resolved: skills.filter((skill) => skill.resolved).length,
    }),
    [skills],
  );

  const updateConfig = async (skillId: string, enabled: boolean | null) => {
    try {
      await put(`/api/ai-audit/skills/${encodeURIComponent(skillId)}/config`, { enabled });
      toastSettingsSuccess(
        'audit-skills',
        'toggle',
        enabled === null ? `已还原 ${skillId} 默认开关` : `已${enabled ? '启用' : '停用'} ${skillId}`,
      );
      loadSkills();
    } catch (err) {
      toastSettingsError('audit-skills', 'toggle', err instanceof Error ? err.message : '更新技能开关失败');
    }
  };

  const batchUpdate = async (enabled: boolean) => {
    // 待审核技能不参与批量开关：其生效与否由人工确认决定，开关写了也不会生效
    const targets = filteredSkills
      .filter((skill) => !((skill.reviewStatus ?? 'PENDING') === 'PENDING' && skill.source === 'IMPORTED'))
      .map((skill) => skill.id);
    if (!targets.length) {
      message.warning('当前筛选下没有可操作的技能');
      return;
    }
    setBatching(true);
    try {
      await put('/api/ai-audit/skills/configs/batch', {
        skillIds: targets,
        enabled,
      });
      toastSettingsSuccess('audit-skills', 'batch-toggle', `已批量${enabled ? '启用' : '停用'} ${targets.length} 个技能`);
      loadSkills();
    } catch (err) {
      toastSettingsError('audit-skills', 'batch-toggle', err instanceof Error ? err.message : '批量操作失败');
    } finally {
      setBatching(false);
    }
  };

  const openPreview = async () => {
    setPreviewOpen(true);
    setPreviewLoading(true);
    try {
      const params = new URLSearchParams();
      if (language) params.set('language', language);
      if (defectType.trim()) params.set('defectType', defectType.trim());
      const query = params.toString();
      setPreview(
        await get<PreviewResponse>(`/api/ai-audit/skills/preview${query ? `?${query}` : ''}`),
      );
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载注入预览失败');
      setPreviewOpen(false);
    } finally {
      setPreviewLoading(false);
    }
  };

  const customUpload = async (options: UploadRequestOption) => {
    const { file } = options;
    const formData = new FormData();
    formData.append('file', file as File);
    setImporting(true);
    try {
      const resp = await postForm<{ success: boolean; message?: string }>(
        `/api/ai-audit/skills/import?force=${importForce}`,
        formData,
      );
      if (resp.success) {
        toastSettingsSuccess('audit-skills', 'import', resp.message ?? '技能包导入成功');
        loadSkills();
      } else {
        toastSettingsError('audit-skills', 'import', resp.message ?? '技能包导入失败');
      }
    } catch (err) {
      toastSettingsError('audit-skills', 'import', err instanceof Error ? err.message : '技能包导入失败');
    } finally {
      setImporting(false);
    }
  };

  const reviewSkill = async (skillId: string) => {
    try {
      await put(`/api/ai-audit/skills/${encodeURIComponent(skillId)}/review`, {});
      toastSettingsSuccess('audit-skills', 'review', `已确认并启用 ${skillId}`);
      loadSkills();
    } catch (err) {
      toastSettingsError('audit-skills', 'review', err instanceof Error ? err.message : '确认技能失败');
    }
  };

  const uninstallSkill = async (skillId: string) => {
    try {
      await del(`/api/ai-audit/skills/${encodeURIComponent(skillId)}/import`);
      toastSettingsSuccess('audit-skills', 'uninstall', `技能包已卸载: ${skillId}`);
      loadSkills();
    } catch (err) {
      toastSettingsError('audit-skills', 'uninstall', err instanceof Error ? err.message : '卸载失败');
    }
  };

  const openRunScript = (skill: SkillView, script: ScriptDeclView) => {
    setRunScript({ skill, script });
    setRunInput(DEFAULT_SCRIPT_INPUT);
    setRunResult(null);
  };

  const executeScript = async () => {
    if (!runScript) return;
    let inputJson: Record<string, unknown>;
    try {
      inputJson = runInput.trim() ? JSON.parse(runInput) : {};
    } catch {
      message.error('输入不是合法 JSON');
      return;
    }
    setRunLoading(true);
    try {
      const resp = await post<ScriptRunResponse>(
        `/api/ai-audit/skills/${encodeURIComponent(runScript.skill.id)}/scripts/${encodeURIComponent(
          runScript.script.name,
        )}/run`,
        inputJson,
      );
      setRunResult(resp);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '脚本运行失败');
    } finally {
      setRunLoading(false);
    }
  };

  const reviewBadge = (record: SkillView) => {
    const status = reviewStatusOf(record);
    if (status === 'BUILTIN') return <Tag>内置·已审核</Tag>;
    if (status === 'CONFIRMED') {
      return (
        <Tag color="green" icon={<CheckCircleOutlined />} title={record.reviewedBy ? `审核人: ${record.reviewedBy}` : undefined}>
          已确认
        </Tag>
      );
    }
    return <Tag color="orange">待审核</Tag>;
  };

  const columns = [
    {
      title: '技能',
      dataIndex: 'name',
      key: 'name',
      render: (_: unknown, record: SkillView) => (
        <Space direction="vertical" size={0}>
          <Space size={6} wrap>
            <Text strong>{record.name}</Text>
            <Tag color={TIER_COLORS[record.tier] ?? 'default'}>{record.tierLabel}</Tag>
            {reviewBadge(record)}
            {record.wildcardWarn ? (
              <Tooltip title="提示词技能未声明任何触发条件（语言/类型/引擎），确认后将对所有审计注入——请重点核对规则内容">
                <Tag color="red" icon={<WarningOutlined />}>
                  全通配
                </Tag>
              </Tooltip>
            ) : null}
            {record.resolved ? (
              <Tag color="green" icon={<ThunderboltOutlined />}>
                命中
              </Tag>
            ) : null}
          </Space>
          <Text type="secondary" style={{ fontSize: 12 }}>
            {record.id} · v{record.version}
          </Text>
        </Space>
      ),
    },
    {
      title: '触发条件',
      key: 'triggers',
      render: (_: unknown, record: SkillView) => {
        const parts: string[] = [];
        if (record.triggersLanguages?.length) parts.push(`语言: ${record.triggersLanguages.join('/')}`);
        if (record.triggersDefectTypes?.length) parts.push(`类型: ${record.triggersDefectTypes.join('/')}`);
        if (record.triggersEngines?.length) parts.push(`引擎: ${record.triggersEngines.join('/')}`);
        return (
          <Text type="secondary" style={{ fontSize: 12 }}>
            {parts.length ? parts.join('；') : '全部（通配）'}
          </Text>
        );
      },
    },
    {
      title: '工具/脚本',
      key: 'extras',
      width: 150,
      render: (_: unknown, record: SkillView) => {
        const extras: React.ReactNode[] = [];
        (record.tools ?? []).forEach((tool) =>
          extras.push(
            <Text key={`t-${tool.name}`} code style={{ fontSize: 12 }}>
              {tool.name}
            </Text>,
          ),
        );
        (record.scripts ?? []).forEach((script) =>
          extras.push(
            <Space key={`s-${script.name}`} size={2}>
              <Text code style={{ fontSize: 12 }}>
                {script.name}
              </Text>
              {script.preAudit ? <Tag color="cyan" style={{ fontSize: 11 }}>钩子</Tag> : null}
            </Space>,
          ),
        );
        return extras.length ? <Space direction="vertical" size={0}>{extras}</Space> : <Text type="secondary">-</Text>;
      },
    },
    {
      title: '开关 / 操作',
      key: 'actions',
      width: 300,
      render: (_: unknown, record: SkillView) => {
        const pending = reviewStatusOf(record) === 'PENDING' && record.source === 'IMPORTED';
        return (
          <Space size={8} wrap>
            <Tooltip title={pending ? '待人工确认后才能启用' : undefined}>
              <Switch
                size="small"
                checked={pending ? false : record.effectiveEnabled}
                disabled={pending}
                onChange={(checked) => updateConfig(record.id, checked)}
              />
            </Tooltip>
            {pending ? (
              <Popconfirm
                title="确认放行该技能？"
                description="确认即启用（全项目生效）；请先在详情中核对规则内容与脚本。"
                okText="确认启用"
                cancelText="再看看"
                onConfirm={() => reviewSkill(record.id)}
              >
                <Button type="primary" size="small">
                  确认启用
                </Button>
              </Popconfirm>
            ) : null}
            {record.globalOverride ? (
              <Popconfirm title="还原为默认开关？" onConfirm={() => updateConfig(record.id, null)}>
                <Button type="link" size="small">
                  还原默认
                </Button>
              </Popconfirm>
            ) : null}
            <Button type="link" size="small" icon={<EyeOutlined />} onClick={() => setDetailSkill(record)}>
              详情
            </Button>
            {record.source === 'IMPORTED' ? (
              <Popconfirm title={`卸载导入技能 ${record.id}？`} onConfirm={() => uninstallSkill(record.id)}>
                <Button type="link" size="small" danger icon={<DeleteOutlined />}>
                  卸载
                </Button>
              </Popconfirm>
            ) : null}
          </Space>
        );
      },
    },
  ];

  return (
    <Card
      title="审计技能（可插拔能力包）"
      extra={
        <Space wrap>
          {scriptRuntime ? (
            <Tag color={scriptRuntime.enabled ? 'green' : 'red'}>
              Python: {scriptRuntime.pythonCommand} · 脚本执行{scriptRuntime.enabled ? '开' : '关'}
            </Tag>
          ) : null}
          <Upload accept=".zip" showUploadList={false} customRequest={customUpload} disabled={importing}>
            <Button icon={<UploadOutlined />} loading={importing}>
              导入技能(ZIP)
            </Button>
          </Upload>
          <Button icon={<CodeOutlined />} onClick={openPreview} loading={previewLoading}>
            预览注入
          </Button>
          <Button icon={<ReloadOutlined />} onClick={loadSkills} loading={loading}>
            刷新
          </Button>
        </Space>
      }
    >
      <Paragraph type="secondary" style={{ marginBottom: 12 }}>
        代码审计以技能（SKILL）驱动、AI 模型为执行器，技能包即审计能力的载体：L1 提示词技能注入首轮审计提示词；导入技能包可携带 Python 脚本，
        声明 pre_audit 钩子后在审计首轮自动执行，确定性结果（hints/data）一并注入提示词。
        导入包一律待人工确认放行（确认即启用）后方可参与审计；开关为平台级（全项目统一生效），
        技能是否参与某次审计由触发条件自动匹配；未命中技能时按引擎基线执行，审计行为不变。
        示例包见 docs/skill-package-example/。
      </Paragraph>

      <Row gutter={16} style={{ marginBottom: 12 }}>
        <Col><Statistic title="技能总数" value={stats.total} /></Col>
        <Col><Statistic title="生效启用" value={stats.effectiveEnabled} /></Col>
        <Col><Statistic title="待审核" value={stats.pendingReview} valueStyle={stats.pendingReview > 0 ? { color: '#fa8c16' } : undefined} /></Col>
        <Col><Statistic title="当前试算命中" value={stats.resolved} /></Col>
      </Row>

      <Space wrap style={{ marginBottom: 12 }}>
        <Select
          style={{ width: 130 }}
          placeholder="试算语言"
          allowClear
          value={language || undefined}
          onChange={(value) => setLanguage(value ?? '')}
          options={[
            { value: 'java', label: 'Java' },
            { value: 'php', label: 'PHP' },
            { value: 'go', label: 'Go' },
          ]}
        />
        <Input
          style={{ width: 190 }}
          placeholder="试算漏洞类型，如 SCA"
          value={defectType}
          onChange={(event) => setDefectType(event.target.value)}
          onPressEnter={loadSkills}
          allowClear
        />
        <Select
          style={{ width: 130 }}
          value={tierFilter}
          onChange={setTierFilter}
          options={[
            { value: 'ALL', label: '全部层级' },
            { value: 'PROMPT', label: 'L1 提示词' },
            { value: 'TOOL', label: 'L2 工具' },
            { value: 'FLOW', label: 'L3 流程' },
          ]}
        />
        <Select
          style={{ width: 130 }}
          value={reviewFilter}
          onChange={setReviewFilter}
          options={[
            { value: 'ALL', label: '全部审核状态' },
            { value: 'PENDING', label: '待审核' },
            { value: 'CONFIRMED', label: '已确认' },
            { value: 'BUILTIN', label: '内置' },
          ]}
        />
        <Input.Search
          style={{ width: 180 }}
          placeholder="搜索名称/ID"
          allowClear
          onSearch={setKeyword}
          onChange={(event) => setKeyword(event.target.value)}
        />
        <Button size="small" type="primary" loading={batching} onClick={() => batchUpdate(true)}>
          批量启用（当前筛选）
        </Button>
        <Popconfirm title={`批量停用当前筛选的 ${filteredSkills.length} 个技能？`} onConfirm={() => batchUpdate(false)}>
          <Button size="small" danger loading={batching}>
            批量停用
          </Button>
        </Popconfirm>
        <Checkbox checked={importForce} onChange={(event) => setImportForce(event.target.checked)}>
          导入覆盖同 ID
        </Checkbox>
      </Space>

      <HoverExpandAlert
        type="info"
        style={{ marginBottom: 12 }}
        message="开关为平台级，全项目统一生效；「命中」按当前试算语言/漏洞类型标注该技能是否会被注入审计，改动下一次审计即时生效。"
      />

      <Table
        rowKey="id"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={filteredSkills}
        pagination={false}
      />

      <Drawer
        title={
          detailSkill ? (
            <Space>
              <Text strong>{detailSkill.name}</Text>
              <Tag color={TIER_COLORS[detailSkill.tier] ?? 'default'}>{detailSkill.tierLabel}</Tag>
              <Tag color={detailSkill.source === 'IMPORTED' ? 'geekblue' : 'default'}>
                {detailSkill.source === 'IMPORTED' ? '导入' : '内置'}
              </Tag>
            </Space>
          ) : (
            '技能详情'
          )
        }
        width={600}
        open={detailSkill != null}
        onClose={() => setDetailSkill(null)}
      >
        {detailSkill ? (
          <Space direction="vertical" size={16} style={{ width: '100%' }}>
            <Descriptions size="small" column={2} bordered>
              <Descriptions.Item label="ID">{detailSkill.id}</Descriptions.Item>
              <Descriptions.Item label="版本">v{detailSkill.version}</Descriptions.Item>
              <Descriptions.Item label="层级">{detailSkill.tierLabel}（{detailSkill.tier}）</Descriptions.Item>
              <Descriptions.Item label="排序">{detailSkill.order}</Descriptions.Item>
              <Descriptions.Item label="生效开关" span={2}>
                {detailSkill.effectiveEnabled ? '启用' : '停用'}
                {detailSkill.globalOverride ? '（平台级覆盖，非清单默认）' : '（清单默认）'}
              </Descriptions.Item>
              <Descriptions.Item label="审核状态" span={2}>
                {(() => {
                  const status = reviewStatusOf(detailSkill);
                  if (status === 'BUILTIN') return '内置·已审核（随平台发布即受信）';
                  if (status === 'CONFIRMED') {
                    return `已确认${detailSkill.reviewedBy ? `（审核人: ${detailSkill.reviewedBy}）` : ''}`;
                  }
                  return '待审核（确认前不参与任何审计）';
                })()}
              </Descriptions.Item>
              <Descriptions.Item label="适用语言" span={2}>
                {detailSkill.triggersLanguages?.length ? detailSkill.triggersLanguages.join('、') : '全部'}
              </Descriptions.Item>
              <Descriptions.Item label="漏洞类型" span={2}>
                {detailSkill.triggersDefectTypes?.length ? detailSkill.triggersDefectTypes.join('、') : '全部'}
              </Descriptions.Item>
              <Descriptions.Item label="适用引擎" span={2}>
                {detailSkill.triggersEngines?.length ? detailSkill.triggersEngines.join('、') : '全部'}
              </Descriptions.Item>
              {detailSkill.author ? (
                <Descriptions.Item label="作者" span={2}>
                  {detailSkill.author}
                </Descriptions.Item>
              ) : null}
              {detailSkill.importedMeta ? (
                <Descriptions.Item label="导入信息" span={2}>
                  <Space direction="vertical" size={0}>
                    <Text style={{ fontSize: 12 }}>来源文件: {detailSkill.importedMeta.originalFilename ?? '-'}</Text>
                    <Text style={{ fontSize: 12 }}>导入时间: {detailSkill.importedMeta.importedAt ?? '-'}</Text>
                    <Text style={{ fontSize: 12 }}>文件数: {detailSkill.importedMeta.fileCount ?? '-'}</Text>
                    <Text code style={{ fontSize: 11 }}>
                      sha256: {detailSkill.importedMeta.zipSha256?.slice(0, 32) ?? '-'}
                    </Text>
                  </Space>
                </Descriptions.Item>
              ) : null}
            </Descriptions>
            {detailSkill.description ? (
              <Paragraph type="secondary">{detailSkill.description}</Paragraph>
            ) : null}
            {detailSkill.scripts?.length ? (
              <div>
                <Text strong>脚本（Python，stdin JSON → stdout JSON）</Text>
                {detailSkill.scripts.map((script) => (
                  <div
                    key={script.name}
                    style={{
                      marginTop: 8,
                      padding: 8,
                      border: '1px solid rgba(128,128,128,0.25)',
                      borderRadius: 6,
                    }}
                  >
                    <Space size={8} wrap>
                      <Text code>{script.name}</Text>
                      {script.preAudit ? <Tag color="cyan">pre_audit 钩子</Tag> : <Tag>manual</Tag>}
                      <Text type="secondary" style={{ fontSize: 12 }}>
                        {script.entry} · 超时 {script.timeoutSeconds || scriptRuntime?.defaultTimeoutSeconds || 60}s
                      </Text>
                      <Button
                        size="small"
                        icon={<PlayCircleOutlined />}
                        onClick={() => openRunScript(detailSkill, script)}
                      >
                        运行测试
                      </Button>
                    </Space>
                    {script.description ? (
                      <div>
                        <Text type="secondary" style={{ fontSize: 12 }}>
                          {script.description}
                        </Text>
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            ) : null}
            {detailSkill.tools?.length ? (
              <div>
                <Text strong>工具声明（L2）</Text>
                {detailSkill.tools.map((tool) => (
                  <div key={tool.name} style={{ marginTop: 8 }}>
                    <Text code>{tool.name}</Text>
                    <Text type="secondary" style={{ marginLeft: 8, fontSize: 12 }}>
                      {tool.description}
                    </Text>
                    {tool.endpoint ? (
                      <div>
                        <Text type="secondary" code style={{ fontSize: 12 }}>
                          {tool.endpoint}
                        </Text>
                      </div>
                    ) : null}
                  </div>
                ))}
              </div>
            ) : null}
            <div>
              <Text strong>规则内容（注入首轮提示词）</Text>
              <pre style={{ ...preStyle, marginTop: 8 }}>{detailSkill.promptSection || '（无）'}</pre>
            </div>
          </Space>
        ) : null}
      </Drawer>

      <Modal
        title="注入预览（试算）"
        open={previewOpen}
        onCancel={() => setPreviewOpen(false)}
        footer={null}
        width={720}
      >
        <Paragraph type="secondary" style={{ marginBottom: 8 }}>
          按当前试算条件（语言 {language || '-'} / 漏洞类型 {defectType.trim() || '-'}）解析，下一次审计将注入以下内容；不落库、不触发审计。
        </Paragraph>
        {previewLoading ? (
          <Text type="secondary">加载中…</Text>
        ) : preview ? (
          <Space direction="vertical" size={12} style={{ width: '100%' }}>
            <div>
              <Text strong>
                命中技能（{preview.resolvedCount} 个）：{preview.skillIds?.length ? preview.skillIds.join('、') : '无'}
              </Text>
            </div>
            <div>
              <Text strong>注入首轮 prompt 的技能段（{preview.sectionChars} 字符）</Text>
              <pre style={preStyle}>{preview.section || '（无命中技能，不注入任何内容，与主干行为一致）'}</pre>
            </div>
            <div>
              <Text strong>skill_manifest inputs</Text>
              <pre style={preStyle}>{preview.manifestJson ?? '（不发送）'}</pre>
            </div>
          </Space>
        ) : null}
      </Modal>

      <Modal
        title={runScript ? `脚本试运行：${runScript.skill.id} / ${runScript.script.name}` : '脚本试运行'}
        open={runScript != null}
        onCancel={() => setRunScript(null)}
        footer={null}
        width={720}
        destroyOnClose
      >
        <Paragraph type="secondary" style={{ marginBottom: 8 }}>
          输入 JSON 将作为 stdin 上下文传给脚本；脚本需向 stdout 输出
          {' '}
          <Text code>{'{"status":"success","hints":[...],"data":{...}}'}</Text>。
          {runScript?.script.preAudit
            ? ' 该脚本为 pre_audit 钩子：审计首轮会自动以真实漏洞上下文执行。'
            : ''}
        </Paragraph>
        <Input.TextArea
          rows={8}
          style={{ fontFamily: 'monospace', fontSize: 12 }}
          value={runInput}
          onChange={(event) => setRunInput(event.target.value)}
        />
        <Space style={{ marginTop: 12 }}>
          <Button type="primary" icon={<PlayCircleOutlined />} loading={runLoading} onClick={executeScript}>
            运行
          </Button>
        </Space>
        {runResult ? (
          <div style={{ marginTop: 12 }}>
            <Space size={8} style={{ marginBottom: 8 }}>
              <Tag color={runResult.outcome.status === 'success' ? 'green' : 'red'}>
                {runResult.outcome.status}
              </Tag>
              <Text type="secondary" style={{ fontSize: 12 }}>
                耗时 {runResult.outcome.durationMs}ms · 退出码 {runResult.outcome.exitCode ?? '-'}
                {runResult.outcome.timedOut ? ' · 超时被终止' : ''}
              </Text>
            </Space>
            {runResult.outcome.message ? (
              <Alert type={runResult.outcome.status === 'success' ? 'info' : 'error'} message={runResult.outcome.message} style={{ marginBottom: 8 }} />
            ) : null}
            {runResult.outcome.hints?.length ? (
              <div style={{ marginBottom: 8 }}>
                <Text strong>hints</Text>
                <ul style={{ margin: '4px 0', paddingLeft: 20 }}>
                  {runResult.outcome.hints.map((hint, index) => (
                    <li key={index}>
                      <Text style={{ fontSize: 12 }}>{hint}</Text>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
            {runResult.outcome.dataJson ? (
              <div>
                <Text strong>data</Text>
                <pre style={preStyle}>{runResult.outcome.dataJson}</pre>
              </div>
            ) : null}
            {runResult.outcome.stderrPreview ? (
              <div>
                <Text strong>stderr</Text>
                <pre style={preStyle}>{runResult.outcome.stderrPreview}</pre>
              </div>
            ) : null}
          </div>
        ) : null}
      </Modal>
    </Card>
  );
};

export default AuditSkillSettings;
