/**
 * PI Agent 对话日志 v2——按审计运行分组的逐轮逐消息时间线。
 * 数据源 GET /api/ai-audit/defects/{id}/conversation（v2：runId/afterId/runs[]）。
 * 特性：运行切换（重审不混排）、轮次分组卡片、thinking/工具参数折叠、
 * 工具返回配对缩进、截断标记、live 模式增量追加（SSE 通知/2s 轮询驱动）。
 */
import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Collapse, Empty, Select, Spin, Tag, Typography } from 'antd';
import { RobotOutlined, UserOutlined, ToolOutlined, SettingOutlined, ThunderboltOutlined } from '@ant-design/icons';
import { get } from '../utils/api';

const { Text, Paragraph } = Typography;

interface ConvMessage {
  id?: number;
  runId?: string | null;
  turn: number;
  role: string;
  content?: string | null;
  thinking?: string | null;
  toolArgs?: string | null;
  truncated?: boolean;
  toolCallId?: string | null;
  toolName?: string | null;
  promptTokens?: number | null;
  completionTokens?: number | null;
  model?: string | null;
  durationMs?: number | null;
}

interface ConvRun {
  runId: string;
  messages?: number;
  turns?: number;
  tokensIn?: number;
  tokensOut?: number;
  startedAt?: string | null;
}

interface ConvResponse {
  runId?: string | null;
  runs?: ConvRun[] | null;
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

function formatTime(iso?: string | null): string {
  if (!iso) return '';
  try {
    const d = new Date(iso);
    return `${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')} ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
  } catch {
    return '';
  }
}

const TruncationMark: React.FC = () => (
  <Text type="warning" style={{ fontSize: 11 }}>⚠ 内容超限已截断</Text>
);

/** 等宽折叠块（工具参数/返回） */
const MonoCollapse: React.FC<{ label: string; text: string | null | undefined; max?: number }> = ({ label, text, max = 320 }) => {
  if (!text) return null;
  return (
    <Collapse
      size="small"
      ghost
      items={[{
        key: 'body',
        label: <Text type="secondary" style={{ fontSize: 11 }}>{label}</Text>,
        children: (
          <pre style={{ margin: 0, fontSize: 11, whiteSpace: 'pre-wrap', wordBreak: 'break-word', maxHeight: max, overflow: 'auto' }}>
            {text}
          </pre>
        ),
      }]}
    />
  );
};

export interface ConversationLogProps {
  defectId: number;
  /** 默认折叠（点击展开） */
  defaultCollapsed?: boolean;
  /** live 模式：审计进行中增量追加（2s 轮询 afterId 游标） */
  live?: boolean;
  /** 外部刷新信号（SSE conversation 通知到达时 +1，触发立即增量拉取） */
  refreshSignal?: number;
}

const ConversationLog: React.FC<ConversationLogProps> = ({
  defectId,
  defaultCollapsed = true,
  live = false,
  refreshSignal = 0,
}) => {
  const [data, setData] = useState<ConvResponse | null>(null);
  const [messages, setMessages] = useState<ConvMessage[]>([]);
  const [loading, setLoading] = useState(false);
  const [selectedRun, setSelectedRun] = useState<string | null>(null);
  const lastIdRef = useRef<number>(0);
  const prevSignalRef = useRef<number>(refreshSignal);
  const containerRef = useRef<HTMLDivElement>(null);

  const loadFull = useCallback((runId?: string | null) => {
    if (!defectId) return;
    setLoading(true);
    const url = `/api/ai-audit/defects/${defectId}/conversation${runId ? `?runId=${encodeURIComponent(runId)}` : ''}`;
    get<ConvResponse>(url)
      .then((d) => {
        setData(d);
        setMessages(d?.messages ?? []);
        const ids = (d?.messages ?? []).map((m) => m.id ?? 0);
        lastIdRef.current = ids.length ? Math.max(...ids) : 0;
        setSelectedRun(d?.runId ?? null);
      })
      .catch(() => setData(null))
      .finally(() => setLoading(false));
  }, [defectId]);

  /** 增量拉取（afterId 游标，追加进当前运行） */
  const loadIncremental = useCallback(() => {
    if (!defectId || !lastIdRef.current) return;
    const runId = selectedRun ?? data?.runId;
    if (!runId) return;
    get<ConvResponse>(
      `/api/ai-audit/defects/${defectId}/conversation?runId=${encodeURIComponent(runId)}&afterId=${lastIdRef.current}`,
    )
      .then((d) => {
        const incoming = d?.messages ?? [];
        if (incoming.length > 0) {
          setMessages((prev) => [...prev, ...incoming]);
          const ids = incoming.map((m) => m.id ?? 0);
          lastIdRef.current = Math.max(lastIdRef.current, ...ids);
        }
      })
      .catch(() => {});
  }, [defectId, selectedRun, data?.runId]);

  // 初始/运行切换：全量加载
  useEffect(() => {
    loadFull(selectedRun);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [defectId]);

  // 运行切换（用户选择）
  const onRunChange = (runId: string) => {
    setSelectedRun(runId);
    loadFull(runId);
  };

  // live：2s 增量轮询；SSE 通知信号变化立即拉
  useEffect(() => {
    if (!live) return;
    loadIncremental();
    const timer = setInterval(loadIncremental, 2000);
    return () => clearInterval(timer);
  }, [live, loadIncremental]);

  useEffect(() => {
    if (refreshSignal !== prevSignalRef.current) {
      prevSignalRef.current = refreshSignal;
      if (live) loadIncremental();
    }
  }, [refreshSignal, live, loadIncremental]);

  // live 追加后滚动到底部
  useEffect(() => {
    if (live && containerRef.current) {
      containerRef.current.scrollTop = containerRef.current.scrollHeight;
    }
  }, [messages.length, live]);

  if (loading && messages.length === 0) {
    return <Spin size="small" style={{ display: 'block', padding: 20 }} />;
  }

  const summary = data?.summary;
  const runs = data?.runs ?? [];

  if (messages.length === 0) {
    return (
      <Empty
        image={Empty.PRESENTED_IMAGE_SIMPLE}
        description={
          <span>
            暂无对话日志
            <br />
            <Text type="secondary" style={{ fontSize: 12 }}>
              PI 运行时审计会逐轮记录对话全文（NATIVE 模式不记录）
            </Text>
          </span>
        }
      />
    );
  }

  // 轮次分组
  const turns: { turn: number; items: ConvMessage[] }[] = [];
  for (const msg of messages) {
    const last = turns[turns.length - 1];
    if (last && last.turn === msg.turn) {
      last.items.push(msg);
    } else {
      turns.push({ turn: msg.turn, items: [msg] });
    }
  }

  return (
    <div ref={containerRef} style={{ maxHeight: live ? 480 : 640, overflowY: 'auto', paddingRight: 4 }}>
      {/* 汇总 */}
      {summary && (
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
          <Tag color="blue">{summary.totalTurns ?? 0} 轮</Tag>
          <Tag>{summary.totalMessages ?? 0} 条消息</Tag>
          <Tag color="orange">🔧 {summary.toolCalls ?? 0} 次工具</Tag>
          {(summary.tokensIn ?? 0) > 0 && (
            <Tag color="cyan">
              📊 {(summary.tokensIn ?? 0).toLocaleString()} in / {(summary.tokensOut ?? 0).toLocaleString()} out
            </Tag>
          )}
          {(summary.durationMs ?? 0) > 0 && <Tag>⏱ {formatMs(summary.durationMs)}</Tag>}
          {live && <Tag color="processing">实时</Tag>}
        </div>
      )}

      {/* 运行切换条（多次审计可切换对比） */}
      {runs.length > 1 && (
        <div style={{ marginBottom: 10 }}>
          <Select
            size="small"
            style={{ minWidth: 260 }}
            value={selectedRun ?? undefined}
            onChange={onRunChange}
            options={runs.map((r) => ({
              value: r.runId,
              label: `${formatTime(r.startedAt)} · ${r.turns ?? '-'} 轮 · ${((r.tokensIn ?? 0) + (r.tokensOut ?? 0)).toLocaleString()} tok${selectedRun === r.runId ? '（当前）' : ''}`,
            }))}
          />
        </div>
      )}

      {/* 轮次分组卡片 */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
        {turns.map(({ turn, items }) => (
          <div
            key={`turn-${turn}`}
            style={{
              border: '1px solid #f0f0f0',
              borderRadius: 10,
              padding: '8px 10px',
              background: '#fff',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 6 }}>
              <ThunderboltOutlined style={{ color: '#1677ff', fontSize: 12 }} />
              <Text strong style={{ fontSize: 12 }}>轮 {turn}</Text>
              <Text type="secondary" style={{ fontSize: 11 }}>
                {items.length} 条消息
              </Text>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {items.map((msg, i) => {
                const meta = ROLE_META[msg.role] ?? { label: msg.role, color: 'default', icon: null };
                const isTool = msg.role === 'tool';
                const hasTokens = msg.promptTokens != null || msg.completionTokens != null;
                return (
                  <div
                    key={`${msg.id ?? `${turn}-${i}`}`}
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
                      marginLeft: isTool ? 24 : 0, // 工具返回配对缩进
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                      {isTool && <Text type="secondary" style={{ fontSize: 11 }}>↳</Text>}
                      <Tag color={meta.color} style={{ margin: 0 }}>{meta.icon} {meta.label}</Tag>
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
                      {msg.model && <Text type="secondary" style={{ fontSize: 10 }}>{msg.model}</Text>}
                    </div>

                    {/* thinking 推理链（灰斜体折叠） */}
                    {msg.role === 'assistant' && msg.thinking && (
                      <Collapse
                        size="small"
                        ghost
                        items={[{
                          key: 'thinking',
                          label: <Text type="secondary" italic style={{ fontSize: 11 }}>🧠 推理过程（点击展开）</Text>,
                          children: (
                            <Text type="secondary" italic style={{ fontSize: 11, whiteSpace: 'pre-wrap', wordBreak: 'break-word', display: 'block' }}>
                              {msg.thinking}
                            </Text>
                          ),
                        }]}
                      />
                    )}

                    {/* 正文 */}
                    {msg.content && (
                      isTool || msg.toolArgs ? (
                        <MonoCollapse
                          label={isTool ? '工具返回（点击展开）' : '回复全文'}
                          text={msg.content}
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

                    {/* 工具调用参数（assistant 发起的 function call） */}
                    {msg.role === 'assistant' && msg.toolArgs && (
                      <MonoCollapse label="🔧 调用参数（点击展开）" text={msg.toolArgs} max={220} />
                    )}

                    {msg.truncated && <TruncationMark />}
                  </div>
                );
              })}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

export default ConversationLog;
