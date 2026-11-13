/**
 * PI Agent 对话日志 v2——按审计运行分组的逐轮逐消息时间线。
 * 数据源 GET /api/ai-audit/defects/{id}/conversation（v2：runId/afterId/runs[]）。
 * 特性：运行切换（重审不混排）、轮次分组卡片、thinking/工具参数折叠、
 * 工具返回配对缩进、截断标记、live 模式增量追加（SSE 通知/2s 轮询驱动）。
 */
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Collapse, Empty, Select, Spin, Tag, Tooltip, Typography } from 'antd';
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

/**
 * 长审计输入（system/user prompt）展示：
 * 默认只显示前几行预览，点击展开后在 480px 滚动窗内阅读全文，并提供复制。
 * 替代旧的 100~200px 小滚动窗——超长 prompt（数十 KB）不再需要在小窗内滚几十屏。
 */
const PromptPre: React.FC<{ text: string; previewLines?: number }> = ({ text, previewLines = 6 }) => {
  const [expanded, setExpanded] = useState(false);
  const lines = useMemo(() => text.split('\n'), [text]);
  const collapsible = lines.length > previewLines;
  const sizeLabel =
    text.length >= 1024 ? `${(text.length / 1024).toFixed(1)} KB` : `${text.length} 字符`;
  return (
    <div>
      <pre
        style={{
          margin: 0,
          fontSize: 11,
          whiteSpace: 'pre-wrap',
          wordBreak: 'break-word',
          color: '#595959',
          maxHeight: expanded ? 480 : undefined,
          overflow: expanded ? 'auto' : undefined,
        }}
      >
        {expanded || !collapsible ? text : `${lines.slice(0, previewLines).join('\n')}\n…`}
      </pre>
      {collapsible ? (
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginTop: 4 }}>
          <a style={{ fontSize: 11 }} onClick={() => setExpanded((v) => !v)}>
            {expanded ? '收起' : `展开完整输入（共 ${lines.length} 行 · ${sizeLabel}）`}
          </a>
          <Text
            type="secondary"
            style={{ fontSize: 11, cursor: 'pointer' }}
            copyable={{ text, tooltips: ['复制完整输入', '已复制'] }}
          >
            复制
          </Text>
        </div>
      ) : null}
    </div>
  );
};

/** 判断 system 消息是否与同轮 user 消息内容完全一致（后端把同一份 prompt 同时记了两条） */
const isDuplicatedSystemMessage = (msg: ConvMessage, allInTurn: ConvMessage[]): boolean =>
  msg.role === 'system' &&
  !!msg.content &&
  allInTurn.some((m) => m !== msg && m.role === 'user' && m.content === msg.content);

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
  /** 新审计开始时丢弃的旧 runId——发现模式只采纳与之不同的新 run（新 run 首条消息落库前，后端“最新 run”仍是旧 run，不能采纳） */
  const discardedRunRef = useRef<string | null>(null);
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

  /**
   * 增量拉取（afterId 游标，追加进当前运行）。
   * 发现模式：无当前 run 或游标为空（新审计首轮/无历史日志）时，不带 runId 拉最新 run——
   * 后端返回最新消息所在 run；新 run 出现或首批消息到达即全量采纳，随后转入正常增量。
   * （修复：此前两个早退使无历史缺陷在新审计期间轮询永远空转，新 run 发现不了。）
   */
  const loadIncremental = useCallback(() => {
    if (!defectId) return;
    const currentRun = selectedRun ?? data?.runId ?? null;
    if (!currentRun || !lastIdRef.current) {
      get<ConvResponse>(`/api/ai-audit/defects/${defectId}/conversation`)
        .then((d) => {
          const incoming = d?.messages ?? [];
          if (!d?.runId || incoming.length === 0) return;
          // 只采纳真正的新 run：新 run 首条消息落库前“最新 run”仍是旧 run（预热期），等下一拍
          if (discardedRunRef.current && d.runId === discardedRunRef.current) return;
          if (d.runId !== currentRun || !lastIdRef.current) {
            setData(d);
            setMessages(incoming);
            const ids = incoming.map((m) => m.id ?? 0);
            lastIdRef.current = ids.length ? Math.max(...ids) : 0;
            setSelectedRun(d.runId);
          }
        })
        .catch(() => {});
      return;
    }
    get<ConvResponse>(
      `/api/ai-audit/defects/${defectId}/conversation?runId=${encodeURIComponent(currentRun)}&afterId=${lastIdRef.current}`,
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

  // 新一轮审计开始（refreshSignal +1）：丢弃旧 run 与游标进入发现模式——新 run 首条消息落库即切换
  useEffect(() => {
    if (refreshSignal !== prevSignalRef.current) {
      prevSignalRef.current = refreshSignal;
      if (live) {
        discardedRunRef.current = selectedRun ?? data?.runId ?? null;
        setSelectedRun(null);
        setData(null);
        setMessages([]);
        lastIdRef.current = 0;
        loadIncremental();
      }
    }
  }, [refreshSignal, live, loadIncremental]);

  // 审计刚结束（live true→false）：兜底拉最新 run 全量（含最终收束消息与 summary；
  // 修复：此前结束后不再拉取，面板停留在旧 run 或「暂无对话日志」直到手动重开）
  const prevLiveRef = useRef(live);
  useEffect(() => {
    if (prevLiveRef.current && !live) {
      loadFull(null);
    }
    prevLiveRef.current = live;
  }, [live, loadFull]);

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
                // system 与 user 逐字相同时合并展示，避免同一份超长 prompt 滚两遍
                if (isDuplicatedSystemMessage(msg, items)) {
                  return (
                    <div
                      key={`${msg.id ?? `${turn}-${i}`}`}
                      style={{ display: 'flex', alignItems: 'center', gap: 6, padding: '4px 10px' }}
                    >
                      <Tag color={meta.color} style={{ margin: 0 }}>{meta.icon} {meta.label}</Tag>
                      <Text type="secondary" style={{ fontSize: 11 }}>
                        系统提示与下方用户输入完全一致，已合并展示（可从用户消息复制全文）
                      </Text>
                    </div>
                  );
                }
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
                        <Tooltip
                          title={`模型调用 Token 用量：输入 ${(msg.promptTokens ?? 0).toLocaleString()} → 输出 ${(msg.completionTokens ?? 0).toLocaleString()}`}
                        >
                          <Text type="secondary" style={{ fontSize: 11 }}>
                            {(msg.promptTokens ?? 0).toLocaleString()}→{(msg.completionTokens ?? 0).toLocaleString()} tok
                          </Text>
                        </Tooltip>
                      )}
                      {msg.durationMs != null && msg.durationMs > 0 && (
                        <Tooltip title="该条消息的模型调用耗时">
                          <Text type="secondary" style={{ fontSize: 11 }}>{formatMs(msg.durationMs)}</Text>
                        </Tooltip>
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
                        <PromptPre text={msg.content} />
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
