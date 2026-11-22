import React, { useEffect, useMemo, useState } from 'react';
import { Button, Select, Space, Tag, Typography, message } from 'antd';
import { CopyOutlined, DownloadOutlined, ApiOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../hooks/useThemeTokens';
import {
  buildHttpRequestTemplates,
  formatHttpRequestDownload,
  httpRequestTemplateFilename,
  type HttpRequestRecord,
} from '../utils/httpRequestTemplate';

const { Text } = Typography;

type Props = {
  record: HttpRequestRecord;
  /** 一号多路径联动：详情页侧栏当前选中路径键（null=未选/最长链）。变化时自动切到
   *  该路径的 POC（无匹配则回落代表包）；不传（其他两个复用页面）行为不变。 */
  selectedPathKey?: string | null;
};

const HttpRequestTemplatePanel: React.FC<Props> = ({ record, selectedPathKey }) => {
  const tokens = useThemeTokens();
  const templates = useMemo(() => buildHttpRequestTemplates(record), [record]);
  const [selection, setSelection] = useState<{ recordId: HttpRequestRecord['id']; templateId: string } | null>(null);
  const selected = (selection?.recordId === record.id
    ? templates.find((template) => template.id === selection.templateId)
    : undefined) ?? templates[0];

  // 一号多路径联动：侧栏选中路径 → 自动切换到该路径的请求包；该路径无 POC（未确认）
  // 或传 null 时回落首个（代表包）。
  useEffect(() => {
    if (selectedPathKey === undefined) return;
    const matched = templates.find((template) => template.pathKey === selectedPathKey);
    const target = matched ?? templates[0];
    if (target) {
      setSelection({ recordId: record.id, templateId: target.id });
    }
  }, [selectedPathKey, templates, record.id]);
  const missingLabels = selected.missingFields.map((field) => {
    if (field === 'host') return '主机';
    if (field === 'method') return '请求方法';
    if (field === 'request_path') return '请求路径';
    if (field.startsWith('path.')) return `路径参数 ${field.slice(5)}`;
    if (field.startsWith('query.')) return `查询参数 ${field.slice(6)}`;
    return field;
  });

  const copyRequest = async () => {
    try {
      await navigator.clipboard.writeText(selected.requestText);
      message.success('已复制 HTTP 请求模板');
    } catch {
      message.error('复制失败，请选中下方请求文本后手动复制');
    }
  };

  const downloadRequest = () => {
    const content = formatHttpRequestDownload(record, selected);
    const url = URL.createObjectURL(new Blob([content], { type: 'text/plain;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = httpRequestTemplateFilename(record, selected);
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  /** 把 {{占位符}} 渲染为醒目的待填标记，避免被误读为请求原文/乱码；纯文本部分原样输出。 */
  const renderTemplateText = (text: string): React.ReactNode[] =>
    text.split(/(\{\{[^}]+\}\})/g).map((part, index) => {
      if (!part.startsWith('{{') || !part.endsWith('}}')) return part;
      return (
        <span
          key={index}
          title={`待补充字段：${part.slice(2, -2)}`}
          style={{
            padding: '0 4px',
            borderRadius: 4,
            border: `1px dashed ${tokens.color.status.warning}`,
            color: tokens.color.status.warning,
            background: tokens.color.bg.muted,
          }}
        >
          {part}
        </span>
      );
    });

  return (
    <section
      aria-label="漏洞 HTTP 请求"
      style={{
        minWidth: 0,
        marginBottom: 16,
        padding: 16,
        border: `1px solid ${tokens.color.border.default}`,
        borderRadius: 10,
        background: tokens.color.bg.surface,
      }}
    >
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, justifyContent: 'space-between', alignItems: 'center' }}>
        <Space wrap size={8}>
          <ApiOutlined style={{ color: tokens.color.primary }} />
          <Text strong>HTTP 请求</Text>
          <Tag color={selected.source === 'ai-packet' ? 'green' : selected.source === 'route-evidence' ? 'blue' : 'default'}>
            {selected.source === 'ai-packet' ? 'AI 请求包' : selected.source === 'route-evidence' ? '路由证据' : '待补充入口'}
          </Tag>
          <Tag>未验证</Tag>
          {(selected.entryMismatch || selected.paramMismatch) && <Tag color="orange">与入口不一致</Tag>}
        </Space>
        <Space wrap size={8}>
          <Button size="small" icon={<CopyOutlined />} onClick={() => void copyRequest()}>复制请求</Button>
          <Button size="small" icon={<DownloadOutlined />} onClick={downloadRequest}>下载 .http</Button>
        </Space>
      </div>

      <Text type="secondary" style={{ display: 'block', marginTop: 10, fontSize: 12 }}>
        {selected.source === 'ai-packet'
          ? '这是 AI 审计输出的原始请求包；平台未发送请求，仍需结合实际环境验证。'
          : selected.source === 'route-evidence'
          ? '根据本条漏洞已有的入口路由整理，尚未验证请求能否触发该漏洞。'
          : '当前结果没有明确的 HTTP 入口证据。请结合调用链和接口文档补充下方占位符；仅凭漏洞方法无法确定请求地址。'}
      </Text>

      {selected.entryMismatch && (
        <Text type="warning" style={{ display: 'block', marginTop: 8, fontSize: 12, overflowWrap: 'anywhere' }}>
          该请求包的请求行与入口清单权威路由不一致{selected.expectedEntryRoute ? `（期望：${selected.expectedEntryRoute}）` : ''}，
          疑似 AI 编造的接口——重放前须按真实入口人工改写。
        </Text>
      )}

      {selected.paramMismatch && (
        <Text type="warning" style={{ display: 'block', marginTop: 8, fontSize: 12, overflowWrap: 'anywhere' }}>
          该请求包的参数名与入口形参不一致{selected.expectedParams ? `（入口参数：${selected.expectedParams}）` : ''}，
          没有一个字段能被接口绑定——重放前须按入口签名改写字段名。
        </Text>
      )}

      {templates.length > 1 && (
        <Select
          aria-label="选择 HTTP 入口"
          value={selected.id}
          onChange={(templateId) => setSelection({ recordId: record.id, templateId })}
          options={templates.map((template) => ({ value: template.id, label: template.label }))}
          style={{ width: '100%', marginTop: 12 }}
        />
      )}

      {selected.entryLogicalId && (
        <Text type="secondary" style={{ display: 'block', marginTop: 10, fontSize: 12, overflowWrap: 'anywhere' }}>
          入口：{selected.entryLogicalId}
        </Text>
      )}

      {selected.pathId !== undefined && (
        <Text type="secondary" style={{ display: 'block', marginTop: 8, fontSize: 12 }}>
          {selected.derivedFromRepresentative
            ? '该请求包来自组会话代表路径的审计结果（复现入口对应代表路径，非当前路径）。'
            : '该请求包对应本漏洞多路径之一（见上方标签的路径编号），复现入口以该路径为准。'}
        </Text>
      )}

      <pre
        aria-label="HTTP 请求模板"
        style={{
          margin: '12px 0',
          padding: 14,
          maxHeight: 320,
          overflow: 'auto',
          whiteSpace: 'pre-wrap',
          overflowWrap: 'anywhere',
          borderRadius: 8,
          background: tokens.code.bg,
          color: tokens.color.text.primary,
          fontSize: 12,
          lineHeight: 1.7,
        }}
      ><code>{renderTemplateText(selected.requestText)}</code></pre>

      <Text type="secondary" style={{ display: 'block', fontSize: 12, overflowWrap: 'anywhere' }}>
        {missingLabels.length
          ? `待补充：${missingLabels.join('、')}。请求参数、请求体和鉴权要求需结合实际接口确认。`
          : '请求包中的参数、请求体和鉴权要求仍需结合实际接口确认。'}
      </Text>
    </section>
  );
};

export default HttpRequestTemplatePanel;
