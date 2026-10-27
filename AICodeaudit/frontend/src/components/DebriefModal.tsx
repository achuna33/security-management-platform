/**
 * 跨缺陷复盘弹窗——按钮 + 居中 Modal 一体。
 * POST /api/ai-audit/projects/{id}/debrief：二阶 Agent 通读全部已审判定，
 * 输出系统性模式（同根因聚类/疑似误报簇）。单轮 LLM，等待约 20-40 秒。
 */
import React, { useState } from 'react';
import { Alert, Button, Collapse, Modal, Spin, Tag, Tooltip, Typography } from 'antd';
import { RadarChartOutlined } from '@ant-design/icons';
import { post } from '../utils/api';

const { Text, Paragraph } = Typography;

interface DebriefPattern {
  title?: string | null;
  severity?: string | null;
  analysis?: string | null;
  suggestion?: string | null;
  affectedDefectIds?: number[] | null;
}

interface FalsePositiveSuspect {
  defectId?: number | null;
  reason?: string | null;
}

interface DebriefResponse {
  projectId?: number;
  defectCount?: number;
  summary?: string | null;
  patterns?: DebriefPattern[] | null;
  falsePositiveSuspects?: FalsePositiveSuspect[] | null;
  structured?: boolean;
  rawAnswer?: string | null;
  model?: string | null;
}

const SEVERITY_COLOR: Record<string, string> = {
  high: 'red',
  medium: 'orange',
  low: 'blue',
};

const severityLabel = (s?: string | null) => {
  const key = (s ?? '').toLowerCase();
  if (key === 'high') return '高';
  if (key === 'medium') return '中';
  if (key === 'low') return '低';
  return s || '—';
};

export interface DebriefModalProps {
  projectId: string | null;
  size?: 'small' | 'middle' | 'large';
}

const DebriefModal: React.FC<DebriefModalProps> = ({ projectId, size = 'small' }) => {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<DebriefResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runDebrief = () => {
    if (!projectId) return;
    setOpen(true);
    setLoading(true);
    setError(null);
    setReport(null);
    post<DebriefResponse>(`/api/ai-audit/projects/${projectId}/debrief`, {})
      .then((data) => setReport(data))
      .catch((e) => setError(String(e?.message ?? e)))
      .finally(() => setLoading(false));
  };

  const patterns = report?.patterns ?? [];
  const suspects = report?.falsePositiveSuspects ?? [];

  return (
    <>
      <Tooltip
        title={
          projectId
            ? '复盘 Agent 通读全部已审判定，二阶审视系统性模式（同根因聚类/疑似误报簇）'
            : '请先选择项目——复盘依赖该项目的已审判定记录'
        }
      >
        <Button
          size={size}
          icon={<RadarChartOutlined />}
          disabled={!projectId}
          onClick={runDebrief}
        >
          跨缺陷复盘
        </Button>
      </Tooltip>

      <Modal
        title={
          <span>
            📡 跨缺陷复盘
            {report?.defectCount != null && (
              <span style={{ marginLeft: 12, fontSize: 13, color: '#8c8c8c' }}>
                {report.defectCount} 条已审判定 {report.model ? ` · ${report.model}` : ''}
              </span>
            )}
          </span>
        }
        open={open}
        onCancel={() => setOpen(false)}
        footer={null}
        width={860}
        centered
        styles={{ body: { paddingTop: 12 } }}
      >
        {loading && (
          <div style={{ textAlign: 'center', padding: '48px 0' }}>
            <Spin size="large" />
            <div style={{ marginTop: 16, color: '#8c8c8c', fontSize: 13 }}>
              复盘 Agent 正在通读全部判定（单轮推理，约 20-40 秒）…
            </div>
          </div>
        )}

        {!loading && error && (
          <Alert type="error" showIcon message="复盘失败" description={error} />
        )}

        {!loading && report && (
          <div>
            {report.summary && (
              <Paragraph style={{ fontSize: 13, marginBottom: 14 }}>{report.summary}</Paragraph>
            )}

            {report.structured === false && (
              <Alert
                type="warning"
                showIcon
                message="模型未按结构化契约返回，以下为原文"
                style={{ marginBottom: 12 }}
              />
            )}

            {patterns.length > 0 && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {patterns.map((p, i) => (
                  <div
                    key={i}
                    style={{
                      border: '1px solid #f0f0f0',
                      borderRadius: 10,
                      padding: '10px 14px',
                      background: '#fff',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                      <Text strong style={{ fontSize: 13 }}>{p.title || `模式 ${i + 1}`}</Text>
                      {p.severity && (
                        <Tag color={SEVERITY_COLOR[(p.severity ?? '').toLowerCase()] ?? 'default'} style={{ margin: 0 }}>
                          {severityLabel(p.severity)}
                        </Tag>
                      )}
                    </div>
                    {p.analysis && (
                      <Text style={{ fontSize: 12, color: '#595959', display: 'block', marginBottom: 4 }}>
                        {p.analysis}
                      </Text>
                    )}
                    {p.suggestion && (
                      <Text type="secondary" style={{ fontSize: 12, display: 'block' }}>
                        💡 {p.suggestion}
                      </Text>
                    )}
                    {(p.affectedDefectIds?.length ?? 0) > 0 && (
                      <div style={{ marginTop: 6, display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                        {p.affectedDefectIds!.map((id) => (
                          <Tag key={id} style={{ margin: 0, fontSize: 11 }}>#{id}</Tag>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}

            {suspects.length > 0 && (
              <div style={{ marginTop: 14 }}>
                <Text strong style={{ fontSize: 12, display: 'block', marginBottom: 6 }}>
                  ⚠ 疑似误报（{suspects.length}）
                </Text>
                {suspects.map((s, i) => (
                  <div key={i} style={{ fontSize: 12, color: '#595959', marginBottom: 4 }}>
                    <Text code>#{s.defectId}</Text> {s.reason}
                  </div>
                ))}
              </div>
            )}

            {report.rawAnswer && (
              <Collapse
                size="small"
                style={{ marginTop: 14 }}
                items={[{
                  key: 'raw',
                  label: <Text type="secondary" style={{ fontSize: 11 }}>模型原文（点击展开）</Text>,
                  children: (
                    <pre style={{ margin: 0, fontSize: 11, whiteSpace: 'pre-wrap', wordBreak: 'break-word', maxHeight: 320, overflow: 'auto' }}>
                      {report.rawAnswer}
                    </pre>
                  ),
                }]}
              />
            )}
          </div>
        )}

        {!loading && !error && !report && (
          <div style={{ textAlign: 'center', padding: '32px 0', color: '#8c8c8c', fontSize: 13 }}>
            {projectId ? '点击下方按钮重新复盘' : '请先选择项目'}
          </div>
        )}

        {!loading && (
          <div style={{ textAlign: 'right', marginTop: 12 }}>
            <Button type="primary" ghost onClick={runDebrief} disabled={!projectId}>
              重新复盘
            </Button>
          </div>
        )}
      </Modal>
    </>
  );
};

export default DebriefModal;
