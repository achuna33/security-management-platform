import React, { useCallback, useEffect, useState } from 'react';
import {
  Button,
  Card,
  Collapse,
  Descriptions,
  Form,
  Input,
  InputNumber,
  Popconfirm,
  Radio,
  Space,
  Switch,
  Table,
  Tag,
  Typography,
  message,
} from 'antd';
import { CodeOutlined, ReloadOutlined, SaveOutlined, SearchOutlined } from '@ant-design/icons';
import HoverExpandAlert from '../../components/HoverExpandAlert';
import { get, post, put } from '../../utils/api';
import { useThemeTokens } from '../../hooks/useThemeTokens';

const { Text, Paragraph, Title } = Typography;

interface SastSettings {
  unpackMaxDepth: number;
  defaultScanMode: 'full' | 'incremental' | 'auto';
}

interface ChainDiagnosticsResponse {
  success: boolean;
  diagnostics: ChainDiagnostics;
  message?: string;
}

interface ChainDiagnostics {
  sinkCount?: number;
  rawPathCount?: number;
  returnedPathCount?: number;
  likelyLimited?: boolean;
  exactChainFound?: boolean;
  exactChainCount?: number;
  normalizedSinkPattern?: string;
  incrementalDiagnostics?: Record<string, unknown>;
  taintDiagnostics?: Record<string, unknown>;
  nearestReachableNodes?: Array<Record<string, unknown>>;
  missingCandidateEdges?: Array<Record<string, unknown>>;
  recommendations?: string[];
}

interface DiagnosticsFormValues {
  projectId: number;
  from?: string;
  sinkPattern?: string;
  callChainLimit?: number;
  changedFiles?: string;
  taint?: boolean;
}

const SAST_RECOMMENDED_DEFAULTS: SastSettings = {
  unpackMaxDepth: 2,
  defaultScanMode: 'full',
};

const UNPACK_DEPTH_OPTIONS = [
  { value: 1, label: '1 层 — 仅最外层 JAR/WAR（不进入嵌套 jar）' },
  { value: 2, label: '2 层 — 推荐：展开 Spring Boot BOOT-INF/lib 一层' },
  { value: 3, label: '3 层 — 更深嵌套（如 lib 内仍有 fat jar）' },
  { value: 4, label: '4 层' },
  { value: 5, label: '5 层' },
];

const SastSettingsPanel: React.FC = () => {
  const tokens = useThemeTokens();
  const [form] = Form.useForm<SastSettings>();
  const [diagnosticsForm] = Form.useForm<DiagnosticsFormValues>();
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [diagnosing, setDiagnosing] = useState(false);
  const [diagnostics, setDiagnostics] = useState<ChainDiagnostics | null>(null);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    try {
      const data = await get<SastSettings>('/api/system/sast/settings');
      form.setFieldsValue(data);
    } catch (err) {
      message.error(err instanceof Error ? err.message : '加载 SAST 设置失败');
    } finally {
      setLoading(false);
    }
  }, [form]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleSave = async () => {
    try {
      const values = await form.validateFields();
      setSaving(true);
      const data = await put<SastSettings>('/api/system/sast/settings', values);
      form.setFieldsValue(data);
      message.success('SAST 设置已保存；修改解包层数后请重新扫描以重建调用图');
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) {
        return;
      }
      message.error(err instanceof Error ? err.message : '保存失败');
    } finally {
      setSaving(false);
    }
  };

  const handleResetDefaults = async () => {
    setResetting(true);
    try {
      const data = await post<SastSettings>('/api/system/sast/settings/reset', {});
      form.setFieldsValue(data);
      message.success('已恢复为推荐默认（2 层解包）');
    } catch (err) {
      message.error(err instanceof Error ? err.message : '恢复默认失败');
    } finally {
      setResetting(false);
    }
  };

  const handleDiagnose = async () => {
    try {
      const values = await diagnosticsForm.validateFields();
      setDiagnosing(true);
      const params = new URLSearchParams();
      params.set('projectId', String(values.projectId));
      if (values.from?.trim()) params.set('from', values.from.trim());
      if (values.sinkPattern?.trim()) params.set('sinkPattern', values.sinkPattern.trim());
      if (values.callChainLimit) params.set('callChainLimit', String(values.callChainLimit));
      if (values.taint) params.set('taint', 'true');
      values.changedFiles
        ?.split('\n')
        .map((item) => item.trim())
        .filter(Boolean)
        .forEach((file) => params.append('changedFile', file));

      const data = await get<ChainDiagnosticsResponse>(`/api/sast/chain-diagnostics?${params.toString()}`);
      if (!data.success) {
        throw new Error(data.message || '诊断失败');
      }
      setDiagnostics(data.diagnostics);
      message.success('断链诊断完成');
    } catch (err) {
      if (err && typeof err === 'object' && 'errorFields' in err) {
        return;
      }
      message.error(err instanceof Error ? err.message : '诊断失败');
    } finally {
      setDiagnosing(false);
    }
  };

  const renderStatusTag = (value?: boolean, trueText = '是', falseText = '否') => (
    <Tag color={value ? 'red' : 'green'}>{value ? trueText : falseText}</Tag>
  );

  const renderDiagnosticStatus = (status?: unknown) => {
    const text = typeof status === 'string' ? status : 'UNKNOWN';
    const color = text === 'EVALUATED' || text === 'NEEDS_TAINT_TRACKING' ? 'blue' : 'default';
    return <Tag color={color}>{text}</Tag>;
  };

  const nearestRows = diagnostics?.nearestReachableNodes?.map((row, index) => ({
    key: index,
    logicalId: String(row.logicalId ?? '-'),
    depthFromStart: String(row.depthFromStart ?? '-'),
  })) ?? [];

  const missingEdgeRows = diagnostics?.missingCandidateEdges?.map((row, index) => ({
    key: index,
    from: String(row.from ?? '-'),
    toSinkPattern: String(row.toSinkPattern ?? '-'),
    reason: String(row.reason ?? '-'),
  })) ?? [];

  const taintHopRows = Array.isArray(diagnostics?.taintDiagnostics?.hops)
    ? (diagnostics?.taintDiagnostics?.hops as Array<Record<string, unknown>>).map((row, index) => ({
        key: index,
        index,
        from: String(row.from ?? '-'),
        to: String(row.to ?? '-'),
        status: String(row.status ?? '-'),
        isContinue: String(row.isContinue ?? '-'),
        taintedArgIndices: Array.isArray(row.taintedArgIndices)
          ? row.taintedArgIndices.join(', ')
          : '-',
      }))
    : [];

  return (
    <Card
      loading={loading}
      style={{
        borderRadius: tokens.radius.lg,
        border: `1px solid ${tokens.color.border.subtle}`,
      }}
      title={
        <Text strong>
          <CodeOutlined style={{ marginRight: 8 }} />
          SAST / 调用图
        </Text>
      }
    >
      <Paragraph type="secondary">
        内置 SAST 扫描在构建调用图前会解包上传的 JAR/WAR。嵌套解包层数决定能否扫到 Spring Boot Fat JAR 中{' '}
        <Text code>BOOT-INF/lib/*.jar</Text> 内的字节码。
        CodeQL CLI 的状态查询与安装在当前版本不提供（CLI 按部署文档在服务器上手工安装）；
        CodeQL 规则的维护请前往「SAST 规则中心」。
      </Paragraph>

      <HoverExpandAlert
        type="info"
        style={{ marginBottom: 16 }}
        message="推荐默认：2 层"
        description="第 1 层读取外层；第 2 层展开 BOOT-INF/lib 或 WEB-INF/lib 中的依赖 JAR。层数越大扫描越慢，上限 10 层。"
      />

      <Form form={form} layout="vertical" disabled={loading} initialValues={SAST_RECOMMENDED_DEFAULTS}>
        <Title level={5} style={{ marginTop: 0 }}>
          JAR/WAR 嵌套解包
        </Title>
        <Form.Item
          name="unpackMaxDepth"
          label="最大解包层数"
          rules={[{ required: true, type: 'number', min: 1, max: 10 }]}
          extra="影响内置 SAST 调用图与字节码解析范围，与 SCA 组件漏洞扫描无关"
        >
          <InputNumber min={1} max={10} style={{ width: 200 }} />
        </Form.Item>

        <Title level={5}>默认扫描模式</Title>
        <Form.Item
          name="defaultScanMode"
          label="新建任务默认模式"
          rules={[{ required: true }]}
          extra="代码审计页可临时切换；auto 表示 CI 接入时自动判断是否增量"
        >
          <Radio.Group>
            <Radio value="full">全量扫描</Radio>
            <Radio value="incremental">增量扫描</Radio>
            <Radio value="auto">自动（CI 专用）</Radio>
          </Radio.Group>
        </Form.Item>

        <Paragraph type="secondary" style={{ fontSize: 13 }}>
          层数说明：
        </Paragraph>
        <ul style={{ marginTop: 0, paddingLeft: 20, color: tokens.color.text.secondary, fontSize: 13 }}>
          {UNPACK_DEPTH_OPTIONS.map((opt) => (
            <li key={opt.value}>{opt.label}</li>
          ))}
          <li>6–10 层 — 极深嵌套场景，慎用</li>
        </ul>

        <Space wrap style={{ marginTop: 16 }}>
          <Button type="primary" icon={<SaveOutlined />} loading={saving} onClick={() => void handleSave()}>
            保存设置
          </Button>
          <Popconfirm
            title="恢复推荐默认？"
            description="将解包层数恢复为 2 层并立即生效。"
            onConfirm={() => void handleResetDefaults()}
            okText="恢复"
            cancelText="取消"
          >
            <Button icon={<ReloadOutlined />} loading={resetting} disabled={loading || saving}>
              恢复推荐默认
            </Button>
          </Popconfirm>
          <Button onClick={() => void loadSettings()} disabled={loading || saving || resetting}>
            重新加载
          </Button>
        </Space>
      </Form>

      <Collapse
        ghost
        style={{ marginTop: 8 }}
        items={[
          {
            key: 'chain-diagnostics',
            label: <Text strong>断链诊断</Text>,
            children: (
              <>
                <Paragraph type="secondary" style={{ marginBottom: 12 }}>
                  按项目排查某条污点链为什么没有连通：填入项目 ID 与起点、Sink，执行后给出最近可达点、缺失边与逐跳污点结果。
                  这是排障工具，不改变任何扫描配置。
                </Paragraph>
                <Form form={diagnosticsForm} layout="vertical">
                  <Space wrap align="start">
                    <Form.Item
                      name="projectId"
                      label="项目 ID"
                      rules={[{ required: true, type: 'number', min: 1 }]}
                    >
                      <InputNumber min={1} style={{ width: 160 }} />
                    </Form.Item>
                    <Form.Item name="callChainLimit" label="链路上限">
                      <InputNumber min={1} style={{ width: 160 }} />
                    </Form.Item>
                  </Space>
                  <Form.Item name="from" label="起点 logicalId">
                    <Input placeholder="com.example.Controller.entry(Ljava/lang/String;)V" />
                  </Form.Item>
                  <Form.Item name="sinkPattern" label="Sink pattern">
                    <Input placeholder="java.lang.Runtime.exec(java.lang.String)" />
                  </Form.Item>
                  <Form.Item name="changedFiles" label="增量变更文件">
                    <Input.TextArea rows={3} placeholder="src/main/java/com/example/Foo.java" />
                  </Form.Item>
                  <Form.Item name="taint" label="逐跳污点诊断" valuePropName="checked">
                    <Switch checkedChildren="执行" unCheckedChildren="跳过" />
                  </Form.Item>
                  <Button type="primary" icon={<SearchOutlined />} loading={diagnosing} onClick={() => void handleDiagnose()}>
                    执行诊断
                  </Button>
                </Form>

                {diagnostics && (
                  <div style={{ marginTop: 20 }}>
                    <Descriptions size="small" bordered column={2}>
                      <Descriptions.Item label="Sink 数">{diagnostics.sinkCount ?? '-'}</Descriptions.Item>
                      <Descriptions.Item label="Raw paths">{diagnostics.rawPathCount ?? '-'}</Descriptions.Item>
                      <Descriptions.Item label="返回路径">{diagnostics.returnedPathCount ?? '-'}</Descriptions.Item>
                      <Descriptions.Item label="疑似截断">
                        {renderStatusTag(Boolean(diagnostics.likelyLimited))}
                      </Descriptions.Item>
                      <Descriptions.Item label="精确链">
                        {renderStatusTag(Boolean(diagnostics.exactChainFound), '存在', '不存在')}
                      </Descriptions.Item>
                      <Descriptions.Item label="精确链数量">{diagnostics.exactChainCount ?? '-'}</Descriptions.Item>
                      <Descriptions.Item label="增量诊断">
                        {renderDiagnosticStatus(diagnostics.incrementalDiagnostics?.status)}
                      </Descriptions.Item>
                      <Descriptions.Item label="污点诊断">
                        {renderDiagnosticStatus(diagnostics.taintDiagnostics?.status)}
                      </Descriptions.Item>
                      <Descriptions.Item label="归一 Sink" span={2}>
                        <Text code>{diagnostics.normalizedSinkPattern}</Text>
                      </Descriptions.Item>
                    </Descriptions>

                    {diagnostics.recommendations && diagnostics.recommendations.length > 0 && (
                      <HoverExpandAlert
                        style={{ marginTop: 16 }}
                        type={diagnostics.likelyLimited ? 'warning' : 'info'}
                        message="诊断建议"
                        description={
                          <ul style={{ margin: 0, paddingLeft: 18 }}>
                            {diagnostics.recommendations.map((item) => (
                              <li key={item}>{item}</li>
                            ))}
                          </ul>
                        }
                      />
                    )}

                    <Table
                      size="small"
                      style={{ marginTop: 16 }}
                      pagination={false}
                      dataSource={nearestRows}
                      columns={[
                        { title: '最近可达 logicalId', dataIndex: 'logicalId', key: 'logicalId' },
                        { title: '深度', dataIndex: 'depthFromStart', key: 'depthFromStart', width: 100 },
                      ]}
                    />

                    {missingEdgeRows.length > 0 && (
                      <Table
                        size="small"
                        style={{ marginTop: 16 }}
                        pagination={false}
                        dataSource={missingEdgeRows}
                        columns={[
                          { title: '缺失边起点', dataIndex: 'from', key: 'from' },
                          { title: '目标 Sink', dataIndex: 'toSinkPattern', key: 'toSinkPattern' },
                          { title: '原因', dataIndex: 'reason', key: 'reason' },
                        ]}
                      />
                    )}

                    {taintHopRows.length > 0 && (
                      <Table
                        size="small"
                        style={{ marginTop: 16 }}
                        pagination={false}
                        dataSource={taintHopRows}
                        columns={[
                          { title: '#', dataIndex: 'index', key: 'index', width: 56 },
                          { title: 'From', dataIndex: 'from', key: 'from' },
                          { title: 'To', dataIndex: 'to', key: 'to' },
                          {
                            title: '状态',
                            dataIndex: 'status',
                            key: 'status',
                            width: 140,
                            render: (value: string) => (
                              <Tag color={value === 'PASS' ? 'green' : value === 'TAINT_BREAK' ? 'red' : 'orange'}>{value}</Tag>
                            ),
                          },
                          { title: '继续', dataIndex: 'isContinue', key: 'isContinue', width: 90 },
                          { title: '污染实参', dataIndex: 'taintedArgIndices', key: 'taintedArgIndices', width: 140 },
                        ]}
                      />
                    )}
                  </div>
                )}
              </>
            ),
          },
        ]}
      />
    </Card>
  );
};

export default SastSettingsPanel;
