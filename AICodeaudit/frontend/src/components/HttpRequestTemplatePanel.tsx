import React, { useEffect, useMemo, useState } from 'react';
import { Button, Select, Space, Tag, Typography, message } from 'antd';
import { CopyOutlined, DownloadOutlined, ApiOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../hooks/useThemeTokens';
import { fetchAuditDetail } from '../utils/auditDetailCache';
import { get } from '../utils/api';
import {
  buildHttpRequestTemplates,
  formatHttpRequestDownload,
  httpRequestStatusNote,
  httpRequestTemplateFilename,
  type HttpRequestRecord,
  type HttpRequestTemplate,
} from '../utils/httpRequestTemplate';

const { Text } = Typography;

type Props = {
  record: HttpRequestRecord;
  /** 一号多路径联动：详情页侧栏当前选中路径键（null=未选/最长链）。变化时自动切到
   *  该路径的 POC（无匹配则回落代表包）；不传（其他两个复用页面）行为不变。 */
  selectedPathKey?: string | null;
};

const NO_TEMPLATE_NOTE = '没有请求包，也没有可用的入口路由证据，无法生成请求模板。';

/** 来源标签：请求包按来源细分（对话审计 / 巡检深审 / 合并行），路由模板单独一类。 */
function sourceTag(template: HttpRequestTemplate | undefined): { color: string; label: string } {
  if (!template) return { color: 'default', label: '无请求包' };
  if (template.source === 'route-evidence') return { color: 'blue', label: '路由模板' };
  if (template.origin === 'patrol-deep') return { color: 'green', label: '深审请求包' };
  if (template.origin === 'merged-secondary') return { color: 'green', label: '合并行请求包' };
  return { color: 'green', label: 'AI 请求包' };
}

const NORMALIZED_LABELS: Record<string, string> = { version: 'HTTP 版本', host: 'Host 占位', crlf: 'CRLF 换行' };

const HttpRequestTemplatePanel: React.FC<Props> = ({ record, selectedPathKey }) => {
  const tokens = useThemeTokens();
  const templates = useMemo(() => buildHttpRequestTemplates(record), [record]);
  // 没有请求包时的原因（后端状态码对应说明）；有包时为 null
  const statusNote = useMemo(() => httpRequestStatusNote(record), [record]);
  const [selection, setSelection] = useState<{ recordId: HttpRequestRecord['id']; templateId: string } | null>(null);
  const selected = (selection?.recordId === record.id
    ? templates.find((template) => template.id === selection.templateId)
    : undefined) ?? templates[0];
  const tag = sourceTag(selected);
  // 路由模板是否出自入口清单（引擎没有产出可达链时由后端按入口清单解析）
  const fromInventory = templates.some((template) => template.source === 'route-evidence')
    && (record.routeEvidence?.length ?? 0) > 0;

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

  const missingLabels = (selected?.missingFields ?? []).map((field) => {
    if (field === 'host') return '主机';
    if (field === 'method') return '请求方法';
    if (field.startsWith('path.')) return `路径参数 ${field.slice(5)}`;
    if (field.startsWith('query.')) return `查询参数 ${field.slice(6)}`;
    return field;
  });

  const copyRequest = async () => {
    if (!selected) return;
    try {
      await navigator.clipboard.writeText(selected.requestText);
      message.success('已复制 HTTP 请求模板');
    } catch {
      message.error('复制失败，请选中下方请求文本后手动复制');
    }
  };

  const downloadRequest = () => {
    if (!selected) return;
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

  // 无模板：原因已由上方状态说明给出，描述行只补「没有路由证据」这一句，不重复原因
  const description = !selected
    ? NO_TEMPLATE_NOTE
    : selected.source === 'route-evidence'
      ? '根据本条漏洞的入口路由整理出的未验证模板；请求能否触发该漏洞尚未验证。'
      : selected.origin === 'patrol-deep'
        ? '这是入口巡检深审输出的请求包；平台未发送请求，仍需结合实际环境验证。'
        : selected.origin === 'merged-secondary'
          ? `该请求包来自同入口的合并行 #${selected.sourceVulnerabilityId}（本行结论由它传播而来）；平台未发送请求，仍需结合实际环境验证。`
          : '这是 AI 审计输出的原始请求包；平台未发送请求，仍需结合实际环境验证。';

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
          <Tag color={tag.color}>{tag.label}</Tag>
          {selected && <Tag>未验证</Tag>}
          {(selected?.entryMismatch || selected?.paramMismatch) && <Tag color="orange">与入口不一致</Tag>}
        </Space>
        {selected && (
          <Space wrap size={8}>
            <Button size="small" icon={<CopyOutlined />} onClick={() => void copyRequest()}>复制请求</Button>
            <Button size="small" icon={<DownloadOutlined />} onClick={downloadRequest}>下载 .http</Button>
          </Space>
        )}
      </div>

      {/* 没有请求包：先说原因（一审未深审 / 深审未过 / 无 HTTP 入口…），不再用空占位模板顶替 */}
      {statusNote && (
        <Text type="secondary" style={{ display: 'block', marginTop: 10, fontSize: 12 }}>
          {statusNote}
          {selected && (fromInventory
            ? ' 下方是按入口清单路由生成的未验证模板。'
            : ' 下方仅为按入口路由整理的未验证模板。')}
        </Text>
      )}

      <Text type="secondary" style={{ display: 'block', marginTop: statusNote ? 4 : 10, fontSize: 12 }}>
        {description}
      </Text>

      {selected?.normalized && selected.normalized.length > 0 && (
        <Text type="secondary" style={{ display: 'block', marginTop: 8, fontSize: 12 }}>
          平台补全了报文形态（仅补形态、不改内容）：
          {selected.normalized.map((item) => NORMALIZED_LABELS[item] ?? item).join('、')}。
        </Text>
      )}

      {selected?.entryMismatch && (
        <Text type="warning" style={{ display: 'block', marginTop: 8, fontSize: 12, overflowWrap: 'anywhere' }}>
          该请求包的请求行与入口清单权威路由不一致{selected.expectedEntryRoute ? `（期望：${selected.expectedEntryRoute}）` : ''}，
          疑似 AI 编造的接口——重放前须按真实入口人工改写。
        </Text>
      )}

      {selected?.paramMismatch && (
        <Text type="warning" style={{ display: 'block', marginTop: 8, fontSize: 12, overflowWrap: 'anywhere' }}>
          该请求包的参数名与入口形参不一致{selected.expectedParams ? `（入口参数：${selected.expectedParams}）` : ''}，
          没有一个字段能被接口绑定——重放前须按入口签名改写字段名。
        </Text>
      )}

      {templates.length > 1 && (
        <Select
          aria-label="选择 HTTP 入口"
          value={selected?.id}
          onChange={(templateId) => setSelection({ recordId: record.id, templateId })}
          options={templates.map((template) => ({ value: template.id, label: template.label }))}
          style={{ width: '100%', marginTop: 12 }}
        />
      )}

      {selected?.entryLogicalId && (
        // entryLogicalId 是内部标识：正文显示入口路由（方法 + 路径），标识只在悬停时给排查用
        <Text
          type="secondary"
          style={{ display: 'block', marginTop: 10, fontSize: 12, overflowWrap: 'anywhere' }}
          title={`入口标识：${selected.entryLogicalId}`}
        >
          入口：{[selected.method, selected.path].filter(Boolean).join(' ') || '未解析出路由'}
        </Text>
      )}

      {selected?.pathId !== undefined && (
        <Text type="secondary" style={{ display: 'block', marginTop: 8, fontSize: 12 }}>
          {selected.derivedFromRepresentative
            ? '该请求包来自组会话代表路径的审计结果（复现入口对应代表路径，非当前路径）。'
            : '该请求包对应本漏洞多路径之一（见上方标签的路径编号），复现入口以该路径为准。'}
        </Text>
      )}

      {selected && (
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
      )}

      {selected && (
        <Text type="secondary" style={{ display: 'block', fontSize: 12, overflowWrap: 'anywhere' }}>
          {missingLabels.length
            ? `待补充：${missingLabels.join('、')}。请求参数、请求体和鉴权要求需结合实际接口确认。`
            : '请求包中的参数、请求体和鉴权要求仍需结合实际接口确认。'}
        </Text>
      )}
    </section>
  );
};

/**
 * 列表行直接复用的懒加载壳：项目漏洞列表 / 漏洞页的行不带请求包（列表接口不下发 httpRequests），
 * 展开时按需拉一次审计详情补齐请求包与状态（LRU 缓存，来回展开不重复请求）。
 * 行已带审计全文或请求包时不再请求。
 */
export const LazyHttpRequestTemplatePanel: React.FC<Props> = (props) => {
  const { record } = props;
  const defectId = typeof record.id === 'number' ? record.id : Number(record.id);
  const [detail, setDetail] = useState<Partial<HttpRequestRecord> | null>(null);
  const needsDetail = !(record.httpRequests && record.httpRequests.length > 0) && record.aiAuditResult == null;
  useEffect(() => {
    if (!needsDetail || !Number.isFinite(defectId)) return;
    let cancelled = false;
    void fetchAuditDetail(defectId, get)
      .then((payload) => {
        if (!cancelled && payload) setDetail(payload);
      })
      .catch(() => { /* 详情拉取失败不阻断：按列表行已有信息展示 */ });
    return () => {
      cancelled = true;
    };
  }, [defectId, needsDetail]);
  return <HttpRequestTemplatePanel {...props} record={detail ? { ...record, ...detail } : record} />;
};

export default HttpRequestTemplatePanel;
