/**
 * 批量审计收尾总结卡片——渲染会话最后一条消息（category=batch_summary）的结构化总结：
 * 结论分桶（按缺陷）、确认与需复核的严重级分布、各桶清单（确认默认展开，其余折叠且展开才挂载）。
 * 数据由后端在批次结束时生成（不进 LLM）；清单有条数上限，超出的部分只显示「另有 N 条」。
 *
 * 卡片只做信息展示：条目的逐缺陷深链依赖缺陷审计页的定位参数（目前未提供），
 * 项目级入口（批次报告 / 漏洞审计页）仍在会话顶部进度卡上。
 */
import React, { useMemo } from 'react';
import { Typography } from 'antd';
import { ThunderboltOutlined } from '@ant-design/icons';
import { buildAiAuditTokens } from '../themes/aiAuditStyles';
import { useThemeTokens } from '../hooks/useThemeTokens';
import type { ThemeTokens } from '../themes/types';
import { severityLabel, severityTokenKey } from '../utils/severityDisplay';
import LazyDetails from './LazyDetails';
import {
  BATCH_SEVERITY_KEYS,
  batchFindingLocation,
  batchSummaryCount,
  batchSummaryOmitted,
  formatBatchDuration,
  type BatchSeverityKey,
  type BatchSeveritySplit,
  type BatchSummary,
  type BatchSummaryFalsePositive,
  type BatchSummaryFinding,
  type BatchSummaryIssue,
  type BatchSummaryListKey,
} from './batchAudit/batchSummary';

const { Text } = Typography;

const SEVERITY_SPLIT_LABELS: Record<BatchSeverityKey, string> = {
  critical: '严重',
  high: '高危',
  medium: '中危',
  low: '低危',
  other: '其他',
};

/** 严重级分档文本：严重 a · 高危 b · 中危 c · 低危 d（「其他」为 0 时不出现）。 */
const severitySplitText = (split?: BatchSeveritySplit): string => {
  if (!split) return '';
  return BATCH_SEVERITY_KEYS
    .filter((key) => key !== 'other' || (split[key] ?? 0) > 0)
    .map((key) => `${SEVERITY_SPLIT_LABELS[key]} ${split[key] ?? 0}`)
    .join(' · ');
};

/** 严重级标签配色：主题风险色阶（与报告导出等处的严重度标签同源）。 */
const severityTagStyle = (tokens: ThemeTokens, severity?: string | null): React.CSSProperties => {
  const risk = tokens.color.risk[severityTokenKey(severity)];
  return { color: risk.fg, background: risk.bg, border: `1px solid ${risk.border}` };
};

const Stat: React.FC<{ k: string; label: string; value: number; color: string }> = ({ k, label, value, color }) => (
  <span data-testid={`batch-summary-stat-${k}`} style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
    <span style={{ color, fontWeight: 700, fontSize: 14 }}>{value}</span>{' '}
    <span>{label}</span>
  </span>
);

const BatchSummaryCard: React.FC<{ summary: BatchSummary }> = ({ summary }) => {
  const themeTokens = useThemeTokens();
  const T = useMemo(() => buildAiAuditTokens(themeTokens), [themeTokens]);

  const cancelled = summary.status === 'cancelled';
  /** 2026-12 暂停续跑：预算熔断挂起（未审目标不进复核台账，续跑入口在批次进度卡） */
  const paused = summary.status === 'paused';
  /** 批次以 failed 收尾（如 INV-1 门禁未过）：目标可能全部审成功，但批次没有完整收尾 */
  const failed = summary.status === 'failed';
  const pausedCount = summary.targets?.paused ?? 0;
  const defectTotal = batchSummaryCount(summary, 'defectTotal');
  const confirmedCount = batchSummaryCount(summary, 'confirmed');
  const reviewCount = batchSummaryCount(summary, 'review');
  const falsePositiveCount = batchSummaryCount(summary, 'falsePositive');
  const skippedCount = batchSummaryCount(summary, 'skipped');
  const failedCount = batchSummaryCount(summary, 'failed');
  const unprocessedCount = batchSummaryCount(summary, 'unprocessed');
  /** 一条结论都没生成、候选全部被跳过（如整批被同缺陷互斥跳过）：不能只显示成「跳过 N」 */
  const allSkipped = defectTotal > 0 && skippedCount === defectTotal
    && confirmedCount + reviewCount + falsePositiveCount === 0;

  const duration = formatBatchDuration(summary.durationMs);
  const model = summary.model?.llmModelAudit?.trim() || null;
  const confirmedSplit = severitySplitText(summary.severity?.confirmed);
  const reviewSplit = severitySplitText(summary.severity?.review);

  const tagStyle = { borderRadius: 4, padding: '0 6px', fontSize: 11, lineHeight: '18px', whiteSpace: 'nowrap' } as const;
  const sectionSummaryStyle = { fontSize: 12, color: T.text, fontWeight: 600, userSelect: 'none' } as const;

  const renderFinding = (item: BatchSummaryFinding) => {
    const location = batchFindingLocation(item);
    return (
      <div
        key={item.defectId}
        style={{ display: 'flex', alignItems: 'baseline', gap: 8, padding: '3px 0', flexWrap: 'wrap' }}
      >
        <span style={{ ...tagStyle, ...severityTagStyle(themeTokens, item.severity) }}>
          {severityLabel(item.severity)}
        </span>
        <Text strong style={{ fontSize: 12, color: T.text }}>#{item.defectId} {item.name || '未命名漏洞'}</Text>
        {location && (
          <Text type="secondary" style={{ fontSize: 11, fontFamily: T.fontMono }}>{location}</Text>
        )}
        {item.conclusion && (
          <span
            title={item.conclusion}
            style={{ flex: '1 1 240px', minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontSize: 11, color: T.textSub }}
          >
            {item.conclusion}
          </span>
        )}
        {/* 理由单独一行、最多两行（与误报的理由同一做法）：确认写成立依据，需复核写复核原因；旧消息没有 reason 就不出这一行 */}
        {item.reason && (
          <div
            title={item.reason}
            data-testid="batch-summary-finding-reason"
            style={{ flex: '1 1 100%', minWidth: 0, marginTop: 1, fontSize: 11, color: T.textSub, overflow: 'hidden', display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical' }}
          >
            {item.reason}
          </div>
        )}
      </div>
    );
  };

  // 误报也要给理由：只列名字的「误报 5 条」让人无法判断能不能信。
  // reason 是模型给的理由（后端从答「否」的那一问的证据里取首句）；只有标签或没有标签的旧消息依次退回
  const renderFalsePositive = (item: BatchSummaryFalsePositive) => {
    const note = item.reason || item.conclusion;
    return (
      <div key={item.defectId} style={{ padding: '3px 0' }}>
        <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, flexWrap: 'wrap' }}>
          <Text style={{ fontSize: 12, color: T.text }}>#{item.defectId} {item.name || '未命名漏洞'}</Text>
          {item.severity && (
            <Text type="secondary" style={{ fontSize: 11 }}>{severityLabel(item.severity)}</Text>
          )}
        </div>
        {/* 理由单独一行、最多两行：一句话才能判断这条误报能不能信，挤在名字后面会被省略成几个字 */}
        {note && (
          <div
            title={note}
            data-testid="batch-summary-fp-reason"
            style={{ marginTop: 1, fontSize: 11, color: T.textSub, overflow: 'hidden', display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical' }}
          >
            {note}
          </div>
        )}
      </div>
    );
  };

  const renderIssue = (item: BatchSummaryIssue) => (
    <div
      key={item.defectId}
      style={{ display: 'flex', alignItems: 'baseline', gap: 8, padding: '3px 0', flexWrap: 'wrap' }}
    >
      <Text style={{ fontSize: 12, color: T.text }}>#{item.defectId} {item.name || '未命名漏洞'}</Text>
      {item.code && <Text code style={{ fontSize: 11 }}>{item.code}</Text>}
      {item.message && <Text type="secondary" style={{ fontSize: 11 }}>{item.message}</Text>}
    </div>
  );

  const section = (listKey: BatchSummaryListKey, title: string, total: number, body: React.ReactNode, open = false) => (
    <LazyDetails
      key={listKey}
      open={open}
      style={{ marginTop: 6 }}
      summary={(open) => <span style={sectionSummaryStyle}>{open ? '▾' : '▸'} {title}（{total}）</span>}
    >
      <div style={{ marginTop: 4, padding: '2px 0 2px 12px', borderLeft: `2px solid ${T.borderSub}` }}>
        {body}
        {batchSummaryOmitted(summary, listKey) > 0 && (
          <Text type="secondary" style={{ fontSize: 11 }}>
            另有 {batchSummaryOmitted(summary, listKey)} 条未列出，见漏洞审计页
          </Text>
        )}
      </div>
    </LazyDetails>
  );

  // 左边条与图标：未完成为红色（有必检项没审到），取消 / 挂起为橙色，其余绿色
  const accent = failed ? T.red : cancelled || paused ? T.orange : T.green;

  return (
    <div
      data-testid="batch-summary-card"
      style={{
        border: `1px solid ${T.borderSub}`,
        borderLeft: `3px solid ${accent}`,
        borderRadius: T.radiusMd,
        background: T.bgSurface,
        padding: '10px 14px',
        fontSize: 12,
        color: T.text,
        lineHeight: 1.7,
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
        <ThunderboltOutlined style={{ color: accent }} />
        <Text strong data-testid="batch-summary-title">
          {paused ? '批次审计已暂停（预算熔断）'
            : cancelled ? '批次审计已取消'
              : failed ? '批次审计未完成'
                : '批次审计完成'}
        </Text>
        {duration && <Text type="secondary" style={{ fontSize: 11 }}>耗时 {duration}</Text>}
        {model && <Text type="secondary" style={{ fontSize: 11 }}>模型 {model}</Text>}
      </div>
      {failed && (
        <Text type="danger" style={{ fontSize: 11, display: 'block', marginTop: 4 }} data-testid="batch-summary-incomplete-note">
          {summary.reason?.trim() || '有必检项未完成审计，批次没有完整收尾；重新执行批量审计会自动补审未完成项'}
        </Text>
      )}
      {paused && (
        <Text type="warning" style={{ fontSize: 11, display: 'block', marginTop: 4 }}>
          未审计的 {pausedCount} 项已挂起（不占用人工复核台账）；批次进度卡可一键续跑，只重派挂起项、预算重新计
          {summary.targets?.budgetMaxTokens
            ? `（上轮预算 ${summary.targets.budgetUsedTokens ?? 0} / ${summary.targets.budgetMaxTokens} token）`
            : ''}
          。
        </Text>
      )}

      {defectTotal === 0 ? (
        <Text type="secondary" style={{ fontSize: 12, display: 'block', marginTop: 6 }}>
          本批次没有可审计的漏洞（引擎没有报出问题，或报出的问题都已处理）。
        </Text>
      ) : (
        <>
          {allSkipped && (
            <Text type="warning" style={{ fontSize: 11, display: 'block', marginTop: 6 }} data-testid="batch-summary-all-skipped-note">
              本批 {defectTotal} 条全部被跳过，没有生成新的审计结论；原因见「跳过」清单
            </Text>
          )}
          <div style={{ display: 'flex', alignItems: 'baseline', gap: 14, flexWrap: 'wrap', marginTop: 6 }}>
            <Stat k="confirmed" label="确认" value={confirmedCount} color={T.red} />
            <Stat k="review" label="需人工复核" value={reviewCount} color={T.orange} />
            <Stat k="falsePositive" label="误报" value={falsePositiveCount} color={T.textSub} />
            <Stat k="skipped" label="跳过" value={skippedCount} color={T.textSub} />
            <Stat k="failed" label="失败" value={failedCount} color={failedCount > 0 ? T.red : T.textSub} />
            {unprocessedCount > 0 && (
              <Stat k="unprocessed" label="待处理" value={unprocessedCount} color={T.textSub} />
            )}
            <Text type="secondary" style={{ fontSize: 11 }}>共 {defectTotal} 个漏洞</Text>
          </div>

          {confirmedCount > 0 && confirmedSplit && (
            <div style={{ fontSize: 11, color: T.textSub, marginTop: 4 }}>确认漏洞严重级：{confirmedSplit}</div>
          )}
          {reviewCount > 0 && reviewSplit && (
            <div style={{ fontSize: 11, color: T.textSub, marginTop: 4 }}>需人工复核的严重程度分布：{reviewSplit}</div>
          )}

          {confirmedCount > 0 && section('confirmed', '确认漏洞', confirmedCount, (summary.confirmed ?? []).map(renderFinding), true)}
          {reviewCount > 0 && section('review', '需人工复核', reviewCount, (summary.review ?? []).map(renderFinding))}
          {falsePositiveCount > 0 && section('falsePositive', '误报', falsePositiveCount, (summary.falsePositive ?? []).map(renderFalsePositive))}
          {skippedCount > 0 && section('skipped', '跳过', skippedCount, (summary.skipped ?? []).map(renderIssue))}
          {failedCount > 0 && section('failed', '失败', failedCount, (summary.failed ?? []).map(renderIssue))}
        </>
      )}
    </div>
  );
};

export default BatchSummaryCard;
