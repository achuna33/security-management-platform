/**
 * PI Agent 对话日志——逐轮逐消息时间线展示。
 * 数据源 GET /api/ai-audit/defects/{id}/conversation。
 * 四种角色（system/user/assistant/tool）分色渲染，含 token/时延/模型。
 */
import React, { useEffect, useState } from 'react';
import { Collapse, Descriptions, Empty, Spin, Tag, Typography } from 'antd';
import { RobotOutlined, UserOutlined, ToolOutlined, SettingOutlined } from '@ant-design/icons';
import { get } from '../utils/api';

const { Text, Paragraph } = Typography;

interface ConvMessage {
  turn: number;
  role: string;
  content?: string | null;
  toolCallId?: string | null;
  toolName?: string | null;
  promptTokens?: number | null;
  completionTokens?: number | null;
  model?: string | null;
  durationMs?: number | null;
}

interface ConvResponse {
  messages?: ConvMessage[] | null;
  summary?: {
    totalTurns?: number;
    totalMessages?: number;
    toolCalls?: number;
    tokensIn?: number;
    tokensOut?: number;
    durationMs?: number;
  } | null;
}

const ROLE_META: Record<string, { label: string; color: string; icon: React.ReactNode }> = {
  system: { label: '系统', color: 'purple', icon: <SettingOutlined /> },
  user: { label: '用户', color: 'blue', icon: <UserOutlined /> },
  assistant: { label: 'AI', color: 'green', icon: <RobotOutlined /> },
  tool: { label: '工具', color: 'orange', icon: <ToolOutlined /> },
};

function formatMs(ms?: number | null): string {
  if (ms == null) return '';
  if (ms < 1000) return `${ms}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export interface ConversationLogProps {
  defectId: number;
  /** 默认折叠（点击展开） */
  defaultCollapsed?: boolean;
}

const ConversationLog: React.FC<ConversationLogProps> = ({ defectId, defaultCollapsed = true }) => {
  const [data, setData] = useState<ConvResponse | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!defectId) return;
    setLoading(true);
    get<ConvResponse>(`/api/ai-audit/defects/${defectId}/conversation`)
      .then((d) => setData(d))
      .catch(() => setData(null))
      .finally(() => setLoading(false));
  }, [defectId]);

  if (loading) return <Spin size="small" style={{ display: 'block', padding: 20 }} />;

  const messages = data?.messages ?? [];
  const summary = data?.summary;

  if (messages.length === 0) {
    return <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="暂无对话日志" />;
  }

  return (
    <div>
      {/* 汇总 */}
      {summary && (
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
          <Tag color="blue">{summary.totalTurns ?? 0} 轮</Tag>
          <Tag>{summary.totalMessages ?? 0} 条消息</Tag>
          <Tag color="orange">🔧 {summary.toolCalls ?? 0} 次工具</Tag>
          {(summary.tokensIn ?? 0) > 0 && (
            <Tag color="cyan">
              📊 {(summary.tokensIn ?? 0).toLocaleString()} in / {(summary.tokensOut ?? 0).toLocaleString()} out
            </Tag>
          )}
          {(summary.durationMs ?? 0) > 0 && <Tag>⏱ {formatMs(summary.durationMs)}</Tag>}
        </div>
      )}

      {/* 逐消息时间线 */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        {messages.map((msg, i) => {
          const meta = ROLE_META[msg.role] ?? { label: msg.role, color: 'default', icon: null };
          const isTool = msg.role === 'tool';
          const hasTokens = msg.promptTokens != null || msg.completionTokens != null;

          return (
            <div
              key={`${msg.turn}-${i}`}
              style={{
                display: 'flex',
                flexDirection: 'column',
                gap: 4,
                padding: '8px 10px',
                borderRadius: 8,
                background: isTool ? '#fff7e6' : msg.role === 'assistant' ? '#f6ffed' : '#fafafa',
                borderLeft: `3px solid ${
                  msg.role === 'system' ? '#722ed1' :
                  msg.role === 'user' ? '#1677ff' :
                  msg.role === 'assistant' ? '#52c41a' : '#fa8c16'
                }`,
              }}
            >
              {/* 头部：轮次 + 角色 + 元数据 */}
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                <Tag color={meta.color} style={{ margin: 0 }}>{meta.icon} {meta.label}</Tag>
                <Text type="secondary" style={{ fontSize: 11 }}>轮 {msg.turn}</Text>
                {msg.toolName && (
                  <Tag color="orange" style={{ margin: 0, fontSize: 11 }}>{msg.toolName}</Tag>
                )}
                {hasTokens && (
                  <Text type="secondary" style={{ fontSize: 11 }}>
                    {msg.promptTokens ?? 0}→{msg.completionTokens ?? 0} tok
                  </Text>
                )}
                {msg.durationMs != null && msg.durationMs > 0 && (
                  <Text type="secondary" style={{ fontSize: 11 }}>{formatMs(msg.durationMs)}</Text>
                )}
                {msg.model && (
                  <Text type="secondary" style={{ fontSize: 10 }}>{msg.model}</Text>
                )}
              </div>

              {/* 内容：tool 消息折叠（通常很长），其他直接显示 */}
              {msg.content && (
                isTool ? (
                  <Collapse
                    size="small"
                    ghost
                    items={[{
                      key: 'content',
                      label: <Text type="secondary" style={{ fontSize: 11 }}>工具返回（点击展开）</Text>,
                      children: (
                        <pre style={{ margin: 0, fontSize: 11, whiteSpace: 'pre-wrap', wordBreak: 'break-word', maxHeight: 300, overflow: 'auto' }}>
                          {msg.content}
                        </pre>
                      ),
                    }]}
                  />
                ) : msg.role === 'assistant' ? (
                  <Paragraph
                    style={{ margin: 0, fontSize: 12, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}
                    ellipsis={{ rows: defaultCollapsed ? 5 : 0, expandable: true, symbol: '展开全文' }}
                  >
                    {msg.content}
                  </Paragraph>
                ) : (
                  <pre style={{ margin: 0, fontSize: 11, whiteSpace: 'pre-wrap', wordBreak: 'break-word', color: '#595959', maxHeight: msg.role === 'system' ? 100 : 200, overflow: 'auto' }}>
                    {msg.content}
                  </pre>
                )
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};

export default ConversationLog;
