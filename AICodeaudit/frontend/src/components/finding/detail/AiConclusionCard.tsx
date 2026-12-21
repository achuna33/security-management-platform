import React, { useMemo, useState } from 'react';
import { Alert, Button, Collapse, Space, Tag, Tooltip, Typography } from 'antd';
import { FileTextOutlined } from '@ant-design/icons';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import { formatDateTime } from '../../../utils/dateTime';
import { VERDICT_META } from '../../../utils/verdictDisplay';
import type { ChainDispositionSummary } from '../../../utils/chainDispositions';
import { get } from '../../../utils/api';
import { fetchAuditDetail } from '../../../utils/auditDetailCache';
import { AiConclusionTag, ReasonBucketTag, VerdictTag } from '../primitives';
import AiAuditSummaryCard from '../../AiAuditSummaryCard';
import {
  AI_DISCLAIMER,
  AI_PATH_DISPOSITION_LABELS,
  describeJudgement,
  type AiCardModel,
  type CalibrationLine,
  type AiEvidenceRef,
  type AiPathDisposition,
} from './aiConclusionModel';

const { Text } = Typography;

const CIRCLED = ['①', '②', '③', '④', '⑤', '⑥', '⑦', '⑧', '⑨', '⑩', '⑪', '⑫', '⑬', '⑭', '⑮', '⑯', '⑰', '⑱', '⑲', '⑳'];

const PATH_DISPOSITION_COLOR: Record<AiPathDisposition, string> = {
  confirmed: 'volcano',
  refuted: 'green',
  uncertain: 'default',
  exempt: 'cyan',
  failed: 'warning',
  skipped: 'default',
  unknown: 'default',
};

const MONO = 'var(--font-mono, ui-monospace, monospace)';

type AiConclusionCardProps = {
  model: AiCardModel;
  aiAuditResult?: string | null;
  /** 完整形态必填；折叠成三行的紧凑形态用不到 */
  aiAuditEnabled?: boolean;
  findingId?: number | null;
  canUpdate?: boolean;
  /** 单栏布局：折叠成三行放在源码上方 */
  compact?: boolean;
  onExpand?: () => void;
  /** 链级处置自带的证据引用（有行号） */
  chainEvidence?: AiEvidenceRef[];
  /**
   * 链处置汇总（按后端保存的调用链计数）。与下面「逐路径 · 审计结论」不是同一来源：
   * 后者来自 AI 审计单元（pathResults），两边条数不要求一致，所以分开写。
   */
  chainSummary?: ChainDispositionSummary | null;
  /** 路径清单（调用图路径）的条数：链处置汇总用它说明「对应路径清单」的口径 */
  chainPathTotal?: number;
  onStartAiAudit?: () => void;
  /** 「人工判断」：把视图带回动作栏 */
  onJumpToActionBar?: () => void;
  onLocateEvidence?: (ref: AiEvidenceRef) => void;
  /** 打开「不认同 AI」弹窗（理由必填） */
  onDissent?: () => void;
  dissentBusy?: boolean;
  /** 一致率（calibrationLine 的结果）：只在完整形态、有终局结论时显示；紧凑形态不加。 */
  calibration?: CalibrationLine | null;
};

type SectionProps = { label: string; children: React.ReactNode };

const Section: React.FC<SectionProps> = ({ label, children }) => {
  const tokens = useThemeTokens();
  return (
    <div style={{ display: 'flex', gap: 8, alignItems: 'flex-start', padding: '5px 0' }}>
      <span style={{ width: 44, flex: 'none', fontSize: 12, lineHeight: '20px', color: tokens.color.text.tertiary }}>
        {label}
      </span>
      <div style={{ flex: 1, minWidth: 0, fontSize: 12, lineHeight: '20px', color: tokens.color.text.primary, wordBreak: 'break-word' }}>
        {children}
      </div>
    </div>
  );
};

const Muted: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <Text type="secondary" style={{ fontSize: 12 }}>
    {children}
  </Text>
);

/**
 * AI 结论卡：替代原先默认折叠的「AI 评审结果」区，按数据情况呈现 9 种状态
 * （未审计 / 审计中 / 有结论 / 需人工复核 / 与引擎相反 / 与人工相反 / 路径间不一致 /
 * 第三方代码豁免 / 结论可能过期）。
 * 固定文案「AI 结论辅助判断，高危需人工终审。」不折叠。
 * 有终局结论时在固定文案上方多一行一致率（近 30 天与人工一致的比例，带样本量；样本不足如实写不足）。
 */
const AiConclusionCard: React.FC<AiConclusionCardProps> = ({
  model,
  aiAuditResult,
  aiAuditEnabled = false,
  findingId,
  canUpdate = false,
  compact = false,
  onExpand,
  chainEvidence,
  chainSummary = null,
  chainPathTotal,
  onStartAiAudit,
  onJumpToActionBar,
  onLocateEvidence,
  onDissent,
  dissentBusy = false,
  calibration = null,
}) => {
  const tokens = useThemeTokens();
  const [rawOpen, setRawOpen] = useState(false);
  const [fullOpen, setFullOpen] = useState(false);
  // 代表路径审计全文（派生回填行的依据所在，同 finding 兄弟行，按需经 /audit-detail 拉取）
  const [repState, setRepState] = useState<{ status: 'idle' | 'loading' | 'done' | 'error'; result: string | null }>({
    status: 'idle',
    result: null,
  });
  const [repOpen, setRepOpen] = useState(false);

  const handleRepresentative = () => {
    if (repState.status === 'done') {
      setRepOpen((open) => !open);
      return;
    }
    const defectId = model.derived?.fromDefectId;
    if (defectId == null) return;
    setRepState({ status: 'loading', result: null });
    fetchAuditDetail(defectId, get)
      .then((payload) => {
        if (payload?.aiAuditResult) {
          setRepState({ status: 'done', result: payload.aiAuditResult });
          setRepOpen(true);
        } else {
          setRepState({ status: 'error', result: null });
        }
      })
      .catch(() => setRepState({ status: 'error', result: null }));
  };

  const evidenceRefs = useMemo(
    () => [...model.evidenceRefs, ...(chainEvidence ?? [])],
    [model.evidenceRefs, chainEvidence]
  );

  const boxStyle: React.CSSProperties = {
    borderRadius: 6,
    padding: '8px 10px',
    background: tokens.color.bg.muted,
    border: `1px solid ${tokens.color.border.default}`,
    fontSize: 12,
    lineHeight: 1.7,
    whiteSpace: 'pre-wrap',
    wordBreak: 'break-word',
    color: tokens.color.text.primary,
  };
  const divider = { borderTop: `1px solid ${tokens.color.border.divider}`, marginTop: 6, paddingTop: 6 };

  const metaParts = [
    model.auditedAt ? `审计于 ${formatDateTime(model.auditedAt)}` : '审计时间未记录',
    model.auditedTaskId != null ? `任务 #${model.auditedTaskId}` : '任务未记录',
  ];

  const flags = (
    <>
      {model.engineOpposite && <Tag color="warning" style={{ margin: 0 }}>与引擎判定不一致</Tag>}
      {model.humanOpposite && <Tag color="warning" style={{ margin: 0 }}>与人工结论不一致</Tag>}
      {model.stale && <Tag color="warning" style={{ margin: 0 }}>结论可能过期</Tag>}
    </>
  );

  const startDisabled = !aiAuditEnabled || !onStartAiAudit;
  const startButton = (label: string) => (
    <Tooltip title={!aiAuditEnabled ? '项目未开启 AI 审计，无法发起' : undefined}>
      <Button size="small" disabled={startDisabled} onClick={onStartAiAudit}>
        {label}
      </Button>
    </Tooltip>
  );

  // 没有单独的「判断」段时退而给传播路径、第一段证据——三段证据都在却说「未给出判断依据」会误导（#162692）
  const summaryLine =
    model.phase === 'unaudited'
      ? '未审计'
      : model.phase === 'in_progress'
        ? '审计中，结论未定'
        : model.exempt
          ? '第三方/依赖代码，AI 未审计'
          : model.stale
            ? `此结论基于任务 #${model.stale.auditedTaskId} 的代码，该漏洞在任务 #${model.stale.currentTaskId} 再次报出`
            : (model.reason
              ?? model.propagationPath
              ?? (model.ai === 'failed'
                ? '审计失败，重审可解'
                : model.ai === 'pending'
                  ? 'AI 结论无法解析'
                  : model.derived
                    ? '结论继承自同语义组代表路径，依据与证据见代表路径'
                    : model.evidence[0]?.text ?? 'AI 未给出判断依据'));
  /** 「判断」段：有原文给原文；没有判断段时指向传播路径 / 证据，不写「未给出」 */
  const judgement = describeJudgement(model);

  if (compact) {
    return (
      <div
        role="button"
        tabIndex={0}
        style={{
          ...boxStyle,
          cursor: 'pointer',
          padding: '8px 12px',
          lineHeight: '20px',
        }}
        onClick={onExpand}
        onKeyDown={(event) => {
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault();
            onExpand?.();
          }
        }}
        title="点击展开 AI 结论卡"
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <span style={{ fontSize: 12, fontWeight: 600, color: tokens.color.text.primary }}>AI 结论</span>
          <AiConclusionTag verdict={model.ai} />
          {model.confidenceText && (
            <span style={{ fontSize: 12, color: tokens.color.text.secondary, fontVariantNumeric: 'tabular-nums' }}>
              {model.confidenceText}
            </span>
          )}
          <span style={{ fontSize: 12, color: tokens.color.text.tertiary, fontVariantNumeric: 'tabular-nums' }}>
            {metaParts.join(' · ')}
          </span>
          {flags}
        </div>
        <div style={{ fontSize: 12, color: tokens.color.text.primary, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
          {summaryLine}
        </div>
        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
          <span style={{ fontSize: 12, color: tokens.color.text.secondary }}>{AI_DISCLAIMER}</span>
          <span style={{ fontSize: 12, color: tokens.color.primary, flex: 'none' }}>展开</span>
        </div>
      </div>
    );
  }

  const engineKey = model.engine;
  const engineDescription = VERDICT_META[engineKey as keyof typeof VERDICT_META]?.description;

  const renderState = (): React.ReactNode => {
    if (model.phase === 'unaudited') {
      return (
        <div style={{ padding: '4px 0' }}>
          <Text style={{ fontSize: 12, color: tokens.color.text.primary }}>未审计</Text>
          <div style={{ marginTop: 6 }}>
            {aiAuditEnabled ? (
              startButton('发起 AI 审计')
            ) : (
              <Text type="secondary" style={{ fontSize: 12 }}>
                项目未开启 AI 审计，无法发起；请在项目配置里开启后再审。
              </Text>
            )}
          </div>
        </div>
      );
    }
    if (model.phase === 'in_progress') {
      return (
        <Alert
          type="info"
          showIcon
          title={
            model.progress
              ? `审计中：已完成 ${model.progress.done}/${model.progress.total} 条路径`
              : '审计中'
          }
          description="结论未定"
        />
      );
    }
    if (model.exempt) {
      return (
        <Alert
          type="info"
          showIcon
          title="第三方/依赖代码，AI 未审计"
          description="这是豁免声明，既不是肯定也不是否定；是否需要处理请人工核对代码来源与使用方式。"
        />
      );
    }
    return null;
  };

  const needsHuman = model.reviewAction != null;
  const hasEvidence = model.evidence.length > 0 || evidenceRefs.length > 0;

  return (
    <div style={{ fontSize: 12 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
        <span style={{ fontSize: 13, fontWeight: 600, color: tokens.color.text.primary }}>AI 结论</span>
        <AiConclusionTag verdict={model.ai} />
        {model.confidenceText && (
          <span style={{ color: tokens.color.text.secondary, fontVariantNumeric: 'tabular-nums' }}>{model.confidenceText}</span>
        )}
        {flags}
      </div>
      <div
        style={{
          marginTop: 4,
          fontSize: 12,
          color: tokens.color.text.tertiary,
          fontVariantNumeric: 'tabular-nums',
        }}
      >
        {metaParts.join(' · ')}
        {model.paths.length > 0 ? ` · AI 审计路径 ${model.paths.length} 条` : ''}
        {model.mixedModel ? ' · 各路径结论来自不同模型/轮次' : ''}
      </div>

      {renderState()}

      {model.stale && model.phase === 'concluded' && !model.exempt && (
        <Alert
          type="warning"
          showIcon
          style={{ marginTop: 8 }}
          title={`此结论基于任务 #${model.stale.auditedTaskId} 的代码，该漏洞在任务 #${model.stale.currentTaskId} 再次报出`}
          description="代码可能已经变化，建议重新审计后再据此处置。"
          action={startButton('重新审计')}
        />
      )}

      {model.engineOpposite && (
        <div style={{ ...boxStyle, ...divider, display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8 }}>
          <div>
            <div style={{ color: tokens.color.text.tertiary, marginBottom: 2 }}>引擎判定</div>
            <Space size={4} wrap>
              <VerdictTag verdict={engineKey} />
            </Space>
            <div style={{ color: tokens.color.text.secondary, whiteSpace: 'normal' }}>
              {engineDescription ?? '引擎未给出判定依据'}
            </div>
          </div>
          <div>
            <div style={{ color: tokens.color.text.tertiary, marginBottom: 2 }}>AI 结论</div>
            <AiConclusionTag verdict={model.ai} />
            <div style={{ color: tokens.color.text.secondary, whiteSpace: 'normal' }}>
              {model.reason
                ?? model.propagationPath
                ?? model.evidence[0]?.text
                ?? (model.derived ? '结论继承自同语义组代表路径，依据与证据见代表路径全文' : 'AI 未给出判断依据')}
            </div>
          </div>
        </div>
      )}

      {model.humanOpposite && (
        <div style={{ ...boxStyle, ...divider }}>
          人工已处置为「{model.ai === 'not_vulnerable' ? '已确认' : '误报'}」，AI 结论为「{model.ai === 'not_vulnerable' ? '不是漏洞' : '存在漏洞'}」。
          人工处置是最终裁量；AI 结论保留在此供复核参考，不会被改写。
        </div>
      )}

      {needsHuman && (
        <div style={{ ...boxStyle, ...divider }}>
          <Space size={6} wrap>
            <span>需人工复核</span>
            {model.reviewBucket && <ReasonBucketTag bucket={model.reviewBucket} />}
          </Space>
          {model.reviewDetail && (
            <div style={{ color: tokens.color.text.secondary, marginTop: 2 }}>复核原因：{model.reviewDetail}</div>
          )}
          {!model.reviewDetail && model.reviewReasonText && (
            <div style={{ color: tokens.color.text.secondary, marginTop: 2 }}>复核原因：{model.reviewReasonText}</div>
          )}
          <div style={{ marginTop: 6, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {model.reviewAction?.key === 'reaudit' && startButton(model.reviewAction.label)}
            {model.reviewAction?.key === 'human' && (
              <Button size="small" type="primary" disabled={!onJumpToActionBar} onClick={onJumpToActionBar}>
                {model.reviewAction.label}
              </Button>
            )}
            <Tooltip
              title={
                !model.rawText
                  ? '该行未加载到模型原答案全文（列表行只带结论短字段），重新选中该漏洞或刷新页面可重试拉取'
                  : undefined
              }
            >
              <Button size="small" type="link" style={{ padding: 0 }} disabled={!model.rawText} onClick={() => setRawOpen(true)}>
                查看模型原答案
              </Button>
            </Tooltip>
          </div>
        </div>
      )}

      {model.phase === 'concluded' && !model.exempt && (
        <>
          {model.derived && (
            <div style={{ ...boxStyle, ...divider, marginTop: 8 }}>
              <Space size={6} wrap>
                <Tag color="purple" style={{ margin: 0 }}>结论继承</Tag>
                <span>
                  本行结论由同语义组代表路径派生回填
                  {model.derived.groupSize ? `（组内 ${model.derived.groupSize} 条同入口/sink/判定）` : ''}
                  {model.derived.fromPathId ? `，代表路径 #${model.derived.fromPathId}` : ''}
                  ；判断依据与完整证据记录在代表路径上，本行未复制。
                </span>
                {model.derived.fromDefectId != null && (
                  <Button size="small" loading={repState.status === 'loading'} onClick={handleRepresentative}>
                    {repState.status === 'done' && repOpen ? '收起代表路径全文' : '查看代表路径审计全文'}
                  </Button>
                )}
              </Space>
              {repState.status === 'error' && (
                <div style={{ color: tokens.color.status.warning, marginTop: 4 }}>
                  拉取代表路径审计全文失败，可稍后重试。
                </div>
              )}
            </div>
          )}

          {repOpen && repState.result && (
            <Collapse
              size="small"
              style={{ marginTop: 8 }}
              activeKey={['rep']}
              onChange={() => setRepOpen(false)}
              items={[
                {
                  key: 'rep',
                  label: '代表路径审计原始结构（同漏洞编号的兄弟链路行）',
                  children: <AiAuditSummaryCard aiAuditResult={repState.result} />,
                },
              ]}
            />
          )}

          <div style={{ ...divider, marginTop: 8 }}>
            <Section label="判断">
              {judgement.text ? (
                <>
                  {judgement.note && <Muted>{judgement.note}</Muted>}
                  <div style={{ whiteSpace: 'pre-wrap' }}>{judgement.text}</div>
                </>
              ) : model.derived ? (
                <Muted>结论由代表路径{model.derived.fromPathId ? ` #${model.derived.fromPathId}` : ''} 派生回填，判断依据在代表路径上（本行未复制）</Muted>
              ) : judgement.note ? (
                <Muted>{judgement.note}</Muted>
              ) : (
                <Muted>AI 未给出判断依据</Muted>
              )}
            </Section>
            <Section label="证据">
              {!hasEvidence ? (
                model.derived ? <Muted>证据记录在代表路径上，本行为派生回填未复制</Muted> : <Muted>AI 未列出可定位的证据</Muted>
              ) : (
                <>
                  {model.evidence.map((item, index) => (
                    <div key={`ev-${index}`} style={{ marginBottom: 2 }}>
                      {item.label ? `${item.label}：` : ''}
                      {item.text}
                    </div>
                  ))}
              {evidenceRefs.map((ref) => (
                <div key={ref.key} style={{ display: 'flex', gap: 6, alignItems: 'flex-start', marginTop: 4 }}>
                  <FileTextOutlined style={{ color: tokens.color.text.tertiary, lineHeight: '18px', flex: 'none' }} />
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div
                      style={{
                        fontFamily: MONO,
                        fontSize: 11,
                        color: tokens.color.text.primary,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                      }}
                      title={ref.file}
                    >
                      {ref.file}
                      {ref.functionName ? ` · ${ref.functionName}` : ''}
                      {ref.line ? ` :L${ref.line}${ref.lineEnd && ref.lineEnd !== ref.line ? `-${ref.lineEnd}` : ''}` : ''}
                    </div>
                    {ref.description && (
                      <div style={{ color: tokens.color.text.secondary }}>{ref.description}</div>
                    )}
                    {ref.snippet && (
                      <pre style={{ margin: 0, fontSize: 11, whiteSpace: 'pre-wrap', color: tokens.color.text.secondary, fontFamily: MONO }}>
                        {ref.snippet}
                      </pre>
                    )}
                  </div>
                  {onLocateEvidence && (
                    <Tooltip title={ref.line ? '在源码区打开并定位' : '证据不带行号：按源码片段匹配定位，匹配不到时定位到函数'}>
                      <Button size="small" type="link" style={{ padding: 0, flex: 'none' }} onClick={() => onLocateEvidence(ref)}>
                        定位
                      </Button>
                    </Tooltip>
                  )}
                </div>
              ))}
                </>
              )}
            </Section>
            <Section label="不确定">
              {model.uncertainties.length > 0 ? (
                model.uncertainties.map((item, index) => <div key={`un-${index}`}>{item}</div>)
              ) : model.derived ? (
                <Muted>不确定项随代表路径记录，本行未复制</Muted>
              ) : (
                <Muted>AI 未声明不确定项</Muted>
              )}
            </Section>
          </div>

          {chainSummary && chainSummary.total > 0 && (
            <div style={{ ...divider, marginTop: 4, display: 'flex', alignItems: 'flex-start', gap: 8, padding: '3px 0' }}>
              <span style={{ width: 44, flex: 'none', fontSize: 12, lineHeight: '20px', color: tokens.color.text.tertiary }}>
                链处置
              </span>
              <div style={{ flex: 1, minWidth: 0, fontSize: 12, lineHeight: '20px', fontVariantNumeric: 'tabular-nums' }}>
                <div style={{ color: tokens.color.text.primary }}>
                  确认 {chainSummary.CONFIRMED} · 已否决 {chainSummary.REFUTED} · 存疑 {chainSummary.INCONCLUSIVE} · AI 未判定 {chainSummary.undisposed}
                </div>
                <div style={{ color: tokens.color.text.secondary }}>
                  共 {chainSummary.total} 条链，其中 {chainSummary.matched} 条对应路径清单
                  {chainPathTotal != null ? `（${chainPathTotal} 条调用图路径）` : ''}
                  。按后端保存的调用链逐条计数，与下面的逐路径审计结论不是同一来源，条数不要求一致。
                </div>
              </div>
            </div>
          )}

          {model.paths.length > 0 && (
            <div style={{ ...divider, marginTop: 4 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 2, flexWrap: 'wrap' }}>
                <span style={{ width: 44, flex: 'none', color: tokens.color.text.tertiary }}>逐路径</span>
                <span style={{ fontSize: 12, fontWeight: 600, color: tokens.color.text.primary }}>审计结论</span>
                <Tooltip title="按 AI 审计单元逐条给出（pathResults）；审计单元与上面的链处置、左侧的调用图路径不是同一口径，条数与序号不保证一一对应">
                  <span style={{ fontSize: 12, color: tokens.color.text.tertiary }}>AI 审计单元 {model.paths.length} 条</span>
                </Tooltip>
                {model.pathNote && (
                  <span style={{ color: tokens.color.status.warning, fontVariantNumeric: 'tabular-nums' }}>{model.pathNote}</span>
                )}
              </div>
              {model.paths.map((path) => (
                <div
                  key={path.key}
                  style={{ display: 'flex', gap: 8, alignItems: 'flex-start', padding: '3px 0 3px 52px' }}
                >
                  <span style={{ fontFamily: MONO, color: tokens.color.text.secondary, flex: 'none', width: 16 }}>
                    {CIRCLED[path.index - 1] ?? `#${path.index}`}
                  </span>
                  <Tag color={PATH_DISPOSITION_COLOR[path.disposition]} style={{ margin: 0, flex: 'none' }}>
                    {AI_PATH_DISPOSITION_LABELS[path.disposition]}
                  </Tag>
                  {path.derived && (
                    <Tooltip
                      title={
                        model.derived?.note
                        ?? '结论由等价类组会话派生回填（同入口/sink/判定），非模型对本路径直接判定'
                      }
                    >
                      <Tag style={{ margin: 0, flex: 'none' }}>继承</Tag>
                    </Tooltip>
                  )}
                  <span
                    style={{
                      flex: 1,
                      minWidth: 0,
                      color: tokens.color.text.secondary,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                    title={
                      path.reasonText
                      ?? path.conclusionText
                      ?? (path.status === 'failed'
                        ? `该路径审计失败${path.errorMessage ? `：${path.errorMessage}` : ''}`
                        : path.status === 'skipped'
                          ? '该路径被跳过'
                          : '该路径未出结论')
                    }
                  >
                    {path.reasonText
                      ?? path.conclusionText
                      ?? (path.status === 'failed'
                        ? `该路径审计失败${path.errorMessage ? `：${path.errorMessage}` : ''}`
                        : path.status === 'skipped'
                          ? '该路径被跳过'
                          : '该路径未出结论')}
                  </span>
                </div>
              ))}
            </div>
          )}
        </>
      )}

      {model.fullTextMissing && (
        <div style={{ ...divider, color: tokens.color.text.tertiary }}>
          行上只有 AI 结论短字段，审计全文尚未加载；重新选中该漏洞或刷新页面可重试拉取全文。
        </div>
      )}

      {calibration && model.phase === 'concluded' && !model.exempt && (
        <div
          data-testid="ai-calibration-line"
          style={{ ...divider, marginTop: 8, color: tokens.color.text.secondary, fontVariantNumeric: 'tabular-nums' }}
        >
          {calibration.text}
        </div>
      )}

      <div style={{ ...divider, marginTop: 8, color: tokens.color.text.secondary }}>{AI_DISCLAIMER}</div>

      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginTop: 8 }}>
        {model.rawText && (
          <Button size="small" onClick={() => setRawOpen((open) => !open)}>
            原文
          </Button>
        )}
        {startButton('重新审计')}
        <Tooltip
          title={
            !canUpdate
              ? '没有处置权限'
              : !findingId
                ? '该行未关联台账，无法记录'
                : model.phase === 'unaudited'
                  ? '尚无 AI 结论'
                  : undefined
          }
        >
          <Button
            size="small"
            danger
            disabled={!canUpdate || !findingId || model.phase === 'unaudited' || !onDissent}
            loading={dissentBusy}
            onClick={onDissent}
          >
            不认同
          </Button>
        </Tooltip>
        {aiAuditResult && (
          <Button size="small" type="link" style={{ padding: 0, marginLeft: 'auto' }} onClick={() => setFullOpen((open) => !open)}>
            {fullOpen ? '收起完整证据' : '展开完整证据'}
          </Button>
        )}
      </div>

      {rawOpen && model.rawText && (
        <pre
          style={{
            margin: '8px 0 0',
            padding: 8,
            maxHeight: 320,
            overflow: 'auto',
            fontSize: 11,
            lineHeight: 1.6,
            whiteSpace: 'pre-wrap',
            wordBreak: 'break-word',
            background: tokens.color.bg.muted,
            border: `1px solid ${tokens.color.border.default}`,
            borderRadius: 6,
            color: tokens.color.text.primary,
          }}
        >
          {model.rawText}
        </pre>
      )}

      {fullOpen && aiAuditResult && (
        <Collapse
          size="small"
          style={{ marginTop: 8 }}
          activeKey={['full']}
          onChange={() => setFullOpen(false)}
          items={[
            {
              key: 'full',
              label: '完整证据（AI 审计原始结构）',
              children: <AiAuditSummaryCard aiAuditResult={aiAuditResult} />,
            },
          ]}
        />
      )}
    </div>
  );
};

export default AiConclusionCard;
