import React from 'react';
import { Button, Card, Progress, Space, Tag, Typography } from 'antd';
import HoverExpandAlert from './HoverExpandAlert';
import { CopyOutlined, DownloadOutlined, ReloadOutlined } from '@ant-design/icons';
import ReactMarkdown from 'react-markdown';

const { Text } = Typography;

export type ReportStatus = 'idle' | 'collecting' | 'generating' | 'retrying' | 'done' | 'error';

type Props = {
  status: ReportStatus;
  statusMessage: string;
  mdContent: string;
  qualityScore: number | null;
  validationIssues: string;
  retryCount: number;
  onGenerate: () => void;
  disabled?: boolean;
};

const statusToPercent: Record<ReportStatus, number> = {
  idle: 0,
  collecting: 15,
  generating: 50,
  retrying: 75,
  done: 100,
  error: 100,
};

const MarkdownReportPanel: React.FC<Props> = ({
  status,
  statusMessage,
  mdContent,
  qualityScore,
  validationIssues,
  retryCount,
  onGenerate,
  disabled = false,
}) => {
  const handleDownload = () => {
    const blob = new Blob([mdContent], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `audit-report-${Date.now()}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopy = () => {
    navigator.clipboard.writeText(mdContent).catch(() => {});
  };

  const isRunning = status === 'collecting' || status === 'generating' || status === 'retrying';
  const hasMd = mdContent && mdContent.trim().length > 0;

  return (
    <Card
      title="MD 审计报告"
      style={{ borderRadius: 12 }}
      extra={
        <Space>
          {hasMd && (
            <>
              <Button size="small" icon={<CopyOutlined />} onClick={handleCopy}>
                复制
              </Button>
              <Button size="small" icon={<DownloadOutlined />} onClick={handleDownload}>
                下载 .md
              </Button>
            </>
          )}
          <Button
            type="primary"
            size="small"
            icon={<ReloadOutlined spin={isRunning} />}
            onClick={onGenerate}
            disabled={disabled || isRunning}
          >
            {isRunning ? '生成中...' : hasMd ? '重新生成' : '生成报告'}
          </Button>
        </Space>
      }
    >
      {status !== 'idle' && (
        <Space direction="vertical" size={8} style={{ width: '100%', marginBottom: 12 }}>
          <Progress
            percent={statusToPercent[status]}
            status={status === 'error' ? 'exception' : status === 'done' ? 'success' : 'active'}
            size="small"
          />
          <Text type="secondary">{statusMessage}</Text>

          {status === 'done' && qualityScore !== null && (
            <Space>
              <Text>质量评分：</Text>
              <Tag color={qualityScore >= 80 ? 'green' : qualityScore >= 50 ? 'orange' : 'red'}>
                {qualityScore} / 100
              </Tag>
              {retryCount > 0 && <Text type="secondary">（重试 {retryCount} 次）</Text>}
            </Space>
          )}

          {validationIssues && (
            <HoverExpandAlert
              type="warning"
              message="报告完整性提示"
              description={validationIssues}
              style={{ fontSize: 12 }}
            />
          )}
        </Space>
      )}

      {status === 'idle' && !hasMd && (
        <Text type="secondary">点击「生成报告」，系统将汇聚已审计漏洞数据，通过 AI 生成完整 Markdown 审计报告。</Text>
      )}

      {hasMd && (
        <div
          style={{
            maxHeight: 480,
            overflowY: 'auto',
            border: '1px solid #f0f0f0',
            borderRadius: 8,
            padding: '12px 16px',
            background: '#fafcff',
            fontSize: 13,
            lineHeight: 1.7,
          }}
        >
          <ReactMarkdown>{mdContent}</ReactMarkdown>
        </div>
      )}

      {isRunning && !hasMd && (
        <div
          style={{
            minHeight: 120,
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: '#999',
          }}
        >
          <Text type="secondary">AI 正在生成报告，请稍候...</Text>
        </div>
      )}
    </Card>
  );
};

export default MarkdownReportPanel;
