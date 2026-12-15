/**
 * 项目知识区块——项目配置页专用（工作流 C6 + D）。
 *
 * 展示 project_knowledge 表的架构事实条目（确定性提取的鉴权控制汇总 + 批次蒸馏的
 * 审计观察），这些事实会作为背景段注入后续缺陷审计 prompt（事实不裁决，冲突以
 * 调用链为准）。条目本身只读（写入方为覆盖计算、批次末与巡检末蒸馏），本区块提供
 * 蒸馏状态行、手动「重新蒸馏」与逐条证据，便于核对一次蒸馏的结果与未入库原因。
 * GET  /api/ai-audit/knowledge?projectId=
 * POST /api/ai-audit/knowledge/distill?projectId=
 */
import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Badge, Button, Empty, List, Space, Tag, Typography } from 'antd';

import { get, post } from '../utils/api';

const { Text } = Typography;

type EvidenceRef = {
  file?: string | null;
  line?: number | null;
  quote?: string | null;
};

type KnowledgeItem = {
  id: number;
  kind?: string;
  title?: string;
  content?: string;
  origin?: string;
  status?: string;
  updatedAt?: string;
  evidence?: EvidenceRef[] | null;
  sourceFile?: string | null;
};

type LastRunItem = {
  title?: string;
  kind?: string;
  disposition?: string;
  detail?: string;
};

type LastRun = {
  at?: string | null;
  eventType?: string;
  status?: string;
  outcome?: string;
  reason?: string;
  note?: string;
  factCount?: number;
  accepted?: number;
  filtered?: number;
  model?: string | null;
  operator?: string | null;
  errorCode?: string | null;
  errorMessage?: string | null;
  reasons?: Record<string, number> | null;
  items?: LastRunItem[] | null;
};

type KnowledgeResponse = {
  available: boolean;
  items: KnowledgeItem[];
  total: number;
  distillEnabled?: boolean;
  injectEnabled?: boolean;
  running?: boolean;
  lastRun?: LastRun | null;
  lastRunAvailable?: boolean;
};

const KIND_LABEL: Record<string, string> = {
  AUTHZ_CONTROL: '鉴权控制',
  ARCH_FACT: '架构事实',
  PATTERN_OBSERVATION: '模式观察',
};

const ORIGIN_LABEL: Record<string, string> = {
  DETERMINISTIC: '确定性提取',
  AGENT_DISTILL: '批次蒸馏',
  HUMAN: '人工维护',
};

/** 蒸馏结果口径（事件 outcome）。 */
const OUTCOME_LABEL: Record<string, string> = {
  ACCEPTED: '已入库',
  NO_FACTS: '模型未提取出事实',
  ALL_FILTERED: '全部未通过校验',
  UNPARSEABLE: '回答无法解析',
  FAILED: '执行失败',
};

/** 逐条处置码。 */
const DISPOSITION_LABEL: Record<string, string> = {
  ACCEPTED: '已入库',
  FILTER_NO_EVIDENCE: '未带证据',
  FILTER_EVIDENCE_UNRESOLVED: '证据路径无法定位',
  FILTER_EVIDENCE_CLASS_NOT_FOUND: '证据类不在制品内',
  REJECT_EVALUATIVE: '含评价性表述、缺失断言或转述判定',
  REJECT_BLANK: '标题或正文为空',
  ERROR: '写入异常',
};

/** 触发后未执行的原因。 */
const SKIP_REASON_LABEL: Record<string, string> = {
  RUNNING: '同项目的蒸馏正在进行',
  NO_NEW_CORPUS: '语料与上次相同',
  DISABLED: '蒸馏总开关已关闭',
  SHUTDOWN: '应用正在关闭',
  QUEUE_FULL: '蒸馏队列已满',
  PROJECT_DELETED: '项目已删除',
};

/** 蒸馏在后台执行（单次约 3–4 分钟）：运行中按此间隔刷新状态。 */
const POLL_INTERVAL_MS = 10000;

const formatTime = (value?: string | null) => (value ? String(value).slice(0, 16).replace('T', ' ') : '');

const describeLastRun = (run: LastRun): string => {
  if (run.eventType === 'KNOWLEDGE_DISTILL_SKIPPED') {
    return `未执行：${SKIP_REASON_LABEL[run.reason ?? ''] ?? run.reason ?? '原因未记录'}`;
  }
  if (run.status === 'failed') {
    return run.errorMessage || run.errorCode || OUTCOME_LABEL.FAILED;
  }
  return OUTCOME_LABEL[run.outcome ?? ''] ?? run.outcome ?? '结果未记录';
};

const ProjectKnowledgeSection: React.FC<{ projectId: string }> = ({ projectId }) => {
  const [data, setData] = useState<KnowledgeResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [distilling, setDistilling] = useState(false);
  const [distillMessage, setDistillMessage] = useState<{ tone: 'info' | 'error'; text: string } | null>(null);
  const [showLastRunItems, setShowLastRunItems] = useState(false);

  const fetchKnowledge = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!projectId) return;
      if (!opts?.silent) setLoading(true);
      try {
        const r = await get<KnowledgeResponse>(`/api/ai-audit/knowledge?projectId=${projectId}`);
        setData(r as KnowledgeResponse);
        setError(null);
      } catch (e) {
        // 失败保留为错误态：不回落成「暂无知识」，否则接口故障与「确实没有知识」无法区分
        setError(e instanceof Error && e.message ? e.message : '项目知识读取失败');
      } finally {
        if (!opts?.silent) setLoading(false);
      }
    },
    [projectId],
  );

  useEffect(() => {
    void fetchKnowledge();
  }, [fetchKnowledge]);

  const running = !!data?.running;
  useEffect(() => {
    if (!running) return;
    const timer = setInterval(() => {
      void fetchKnowledge({ silent: true });
    }, POLL_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [running, fetchKnowledge]);

  const distill = async () => {
    setDistilling(true);
    setDistillMessage(null);
    try {
      const r = await post<{ accepted?: boolean; message?: string }>(
        `/api/ai-audit/knowledge/distill?projectId=${projectId}`,
        {},
      );
      const accepted = !!r?.accepted;
      setDistillMessage({ tone: accepted ? 'info' : 'error', text: r?.message ?? (accepted ? '已提交' : '蒸馏未提交') });
      if (accepted) await fetchKnowledge({ silent: true });
    } catch (e) {
      setDistillMessage({ tone: 'error', text: e instanceof Error && e.message ? e.message : '蒸馏触发失败' });
    } finally {
      setDistilling(false);
    }
  };

  const items = data?.items ?? [];
  const lastRun = data?.lastRun ?? null;
  const lastRunItems = lastRun?.items ?? [];
  const reasonEntries = Object.entries(lastRun?.reasons ?? {});

  if (error) {
    return (
      <Alert
        type="error"
        showIcon
        message="项目知识读取失败"
        description={error}
        action={
          <Button size="small" danger loading={loading} onClick={() => void fetchKnowledge()}>
            重试
          </Button>
        }
      />
    );
  }

  return (
    <div>
      <Space size={14} wrap style={{ marginBottom: 12 }}>
        <Badge
          status={items.length > 0 ? 'success' : 'default'}
          text={items.length > 0 ? `已沉淀 ${items.length} 条` : '暂无知识'}
        />
        {data && !data.available && <Tag>后端未装配知识服务</Tag>}
        {data && !data.distillEnabled && <Tag>自动蒸馏已关闭</Tag>}
        {data && !data.injectEnabled && <Tag color="warning">知识注入已关闭</Tag>}
        {running && <Tag color="processing">蒸馏中</Tag>}
      </Space>

      <Space size={8} wrap style={{ marginBottom: 12 }}>
        <Button
          size="small"
          type="primary"
          loading={distilling || running}
          disabled={!data?.distillEnabled}
          onClick={() => void distill()}
        >
          重新蒸馏
        </Button>
        {/* 首次加载与后台轮询不转圈：只有已有数据时的手动刷新才显示 loading */}
        <Button size="small" loading={loading && data !== null} onClick={() => void fetchKnowledge()}>
          刷新
        </Button>
      </Space>

      {distillMessage && (
        <Alert
          style={{ marginBottom: 12 }}
          type={distillMessage.tone === 'error' ? 'error' : 'info'}
          showIcon
          message={distillMessage.text}
          closable
          onClose={() => setDistillMessage(null)}
        />
      )}

      {lastRun && (
        <div style={{ marginBottom: 12 }} data-testid="knowledge-last-run">
          <Text type="secondary" style={{ fontSize: 12 }}>
            上次蒸馏 {formatTime(lastRun.at)} · {describeLastRun(lastRun)}
            {lastRun.model ? ` · 模型 ${lastRun.model}` : ''}
            {typeof lastRun.factCount === 'number'
              ? ` · 提出 ${lastRun.factCount} 条 / 入库 ${lastRun.accepted ?? 0} 条 / 未通过 ${lastRun.filtered ?? 0} 条`
              : ''}
          </Text>
          {reasonEntries.length > 0 && (
            <Space size={[4, 4]} wrap style={{ marginTop: 4 }}>
              {reasonEntries.map(([reason, count]) => (
                <Tag key={reason}>{DISPOSITION_LABEL[reason] ?? reason} {count}</Tag>
              ))}
            </Space>
          )}
          {lastRunItems.length > 0 && (
            <div style={{ marginTop: 4 }}>
              <Button type="link" size="small" style={{ padding: 0 }} onClick={() => setShowLastRunItems((v) => !v)}>
                {showLastRunItems ? '收起逐条处置' : `查看逐条处置（${lastRunItems.length}）`}
              </Button>
              {showLastRunItems && (
                <List
                  size="small"
                  dataSource={lastRunItems.map((item, index) => ({ ...item, key: String(index) }))}
                  rowKey="key"
                  renderItem={(item) => (
                    <List.Item>
                      <Text style={{ fontSize: 12 }}>
                        <Tag color={item.disposition === 'ACCEPTED' ? 'green' : 'default'} style={{ marginInlineEnd: 6 }}>
                          {DISPOSITION_LABEL[item.disposition ?? ''] ?? item.disposition}
                        </Tag>
                        {item.title}
                        {item.detail ? (
                          <Text type="secondary" style={{ fontSize: 12, marginLeft: 6 }}>
                            {item.detail}
                          </Text>
                        ) : null}
                      </Text>
                    </List.Item>
                  )}
                />
              )}
            </div>
          )}
        </div>
      )}

      <Text type="secondary" style={{ fontSize: 12, display: 'block', marginBottom: 12 }}>
        入口巡检与批量审计结束后自动沉淀的项目架构事实（鉴权层级、身份来源、数据取值模式），
        将作为背景注入后续漏洞审计；知识只描述「是什么/在哪」，不参与裁决，
        与调用链证据冲突时以调用链为准。
      </Text>

      {items.length === 0 ? (
        <Empty
          image={Empty.PRESENTED_IMAGE_SIMPLE}
          description="完成一次入口巡检或批量审计后，这里会出现自动沉淀的项目事实"
        />
      ) : (
        <List
          size="small"
          dataSource={items}
          rowKey={(item) => String(item.id)}
          renderItem={(item) => {
            const evidence = item.evidence ?? [];
            return (
              <List.Item>
                <List.Item.Meta
                  title={
                    <Space size={6} wrap>
                      <span>{item.title}</span>
                      {item.kind && <Tag>{KIND_LABEL[item.kind] ?? item.kind}</Tag>}
                      {item.origin && (
                        <Tag color={item.origin === 'AGENT_DISTILL' ? 'purple' : 'blue'}>
                          {ORIGIN_LABEL[item.origin] ?? item.origin}
                        </Tag>
                      )}
                      {item.status === 'STALE' && <Tag color="orange">已失效（不再注入）</Tag>}
                    </Space>
                  }
                  description={
                    <div>
                      <Text type="secondary" style={{ fontSize: 12 }}>
                        {item.content}
                        {item.updatedAt ? ` · ${formatTime(item.updatedAt)}` : ''}
                      </Text>
                      {evidence.length > 0 && (
                        <Space size={[4, 4]} wrap style={{ marginTop: 4 }}>
                          {evidence.map((ref, index) => (
                            <Tag key={index} style={{ fontSize: 12, marginInlineEnd: 0 }}>
                              {ref.file}
                              {ref.line ? `:${ref.line}` : ''}
                            </Tag>
                          ))}
                        </Space>
                      )}
                      {evidence.some((ref) => ref.quote) && (
                        <Text type="secondary" style={{ fontSize: 12, display: 'block' }}>
                          {`语料摘录：${evidence
                            .map((ref) => ref.quote)
                            .filter(Boolean)
                            .join(' ｜ ')}`}
                        </Text>
                      )}
                      {item.sourceFile && (
                        <Text type="secondary" style={{ fontSize: 12, display: 'block' }}>
                          {`来源文件：${item.sourceFile}`}
                        </Text>
                      )}
                    </div>
                  }
                />
              </List.Item>
            );
          }}
        />
      )}
    </div>
  );
};

export default ProjectKnowledgeSection;
