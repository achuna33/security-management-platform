import React, { useMemo } from 'react';
import { Collapse, Empty, Tooltip, Typography, message } from 'antd';
import { CopyOutlined } from '@ant-design/icons';

const { Text } = Typography;

interface EvidenceField {
  label: string;
  value: string;
}

interface EvidenceSection {
  key: string;
  title: string;
  fields: EvidenceField[];
}

interface MonitoringEvidenceContentProps {
  content?: string;
}

const RAW_EVIDENCE_FIELDS = new Set([
  '载荷内容',
  '请求头',
  '请求体',
  '响应头',
  '响应体',
  'webshell文件内容',
]);

function formatRawEvidence(value: string): string {
  let formatted: unknown = value.trim();

  // Imported cells often contain a JSON string wrapping another JSON payload.
  for (let depth = 0; depth < 2 && typeof formatted === 'string'; depth += 1) {
    const candidate = formatted.trim();
    if (!candidate || !['"', '{', '['].includes(candidate[0])) break;
    try {
      formatted = JSON.parse(candidate);
    } catch {
      break;
    }
  }

  if (typeof formatted !== 'string') {
    return JSON.stringify(formatted, null, 2);
  }

  return formatted
    .replace(/\\\\/g, '\\')
    .replace(/\\"/g, '"')
    .replace(/\\r\\n/g, '\n')
    .replace(/\\n/g, '\n')
    .replace(/\\t/g, '  ');
}

function parseMonitoringEvidence(content?: string): EvidenceSection[] {
  if (!content?.trim()) return [];

  const sections: EvidenceSection[] = [];
  let current: EvidenceSection | null = null;
  let currentField: EvidenceField | null = null;

  const ensureSection = () => {
    if (!current) {
      current = { key: `section-${sections.length}`, title: '其他信息', fields: [] };
      sections.push(current);
    }
    return current;
  };

  content.replace(/\r\n/g, '\n').split('\n').forEach((line) => {
    const heading = line.match(/^#{1,6}\s+(.+?)\s*$/);
    if (heading) {
      current = {
        key: `section-${sections.length}`,
        title: heading[1].trim(),
        fields: [],
      };
      currentField = null;
      sections.push(current);
      return;
    }

    const field = line.match(/^\s*[-*]\s+([^:：]+)[:：]\s*(.*)$/);
    if (field) {
      currentField = { label: field[1].trim(), value: field[2].trim() || '-' };
      ensureSection().fields.push(currentField);
      return;
    }

    if (line.trim() && currentField) {
      currentField.value += `\n${line}`;
    }
  });

  return sections.filter((section) => section.fields.length > 0);
}

const MonitoringEvidenceContent: React.FC<MonitoringEvidenceContentProps> = ({ content }) => {
  const sections = useMemo(() => parseMonitoringEvidence(content), [content]);

  if (sections.length === 0) {
    return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无结构化证据" />;
  }

  const defaultActiveKeys = sections
    .filter((section) => section.title !== '资产归属')
    .map((section) => section.key);

  return (
    <Collapse
      className="monitoring-evidence"
      bordered={false}
      defaultActiveKey={defaultActiveKeys}
      items={sections.map((section) => ({
        key: section.key,
        label: <span className="monitoring-evidence__section-title">{section.title}</span>,
        children: (
          <div className="monitoring-evidence__grid">
            {section.fields.map((field, index) => {
              const isRaw = RAW_EVIDENCE_FIELDS.has(field.label) || field.value.length > 180;
              if (isRaw) {
                return (
                  <div className="monitoring-evidence__raw" key={`${field.label}-${index}`}>
                    <div className="monitoring-evidence__raw-header">
                      <Text strong>{field.label}</Text>
                      <Tooltip title="复制原始内容">
                        <button
                          type="button"
                          className="monitoring-evidence__copy"
                          aria-label={`复制${field.label}`}
                          onClick={async () => {
                            try {
                              await navigator.clipboard.writeText(field.value);
                              message.success('已复制');
                            } catch {
                              message.error('复制失败');
                            }
                          }}
                        >
                          <CopyOutlined />
                        </button>
                      </Tooltip>
                    </div>
                    <pre>{formatRawEvidence(field.value)}</pre>
                  </div>
                );
              }

              return (
                <div className="monitoring-evidence__field" key={`${field.label}-${index}`}>
                  <Text type="secondary" className="monitoring-evidence__label">{field.label}</Text>
                  <Text className="monitoring-evidence__value">{field.value}</Text>
                </div>
              );
            })}
          </div>
        ),
      }))}
    />
  );
};

export default MonitoringEvidenceContent;
