import React from 'react';
import { Space, Tag, Tooltip } from 'antd';
import type { ThemeTokens } from '../../../themes';
import { getSeverityTagStyle } from '../../../themes/riskStyles';
import { useThemeTokens } from '../../../hooks/useThemeTokens';
import {
  aiVerdictLabel,
  ENGINE_VERDICT_LABELS,
  NEXT_STEP_LABELS,
  NEXT_STEP_REASON_LABELS,
  type AiVerdict,
  type EngineVerdict,
  type NextStep,
  type NextStepReason,
} from '../../../utils/nextStep';
import { severityLabel } from '../../../utils/severityDisplay';
import { vulnerabilityStatusLabel, vulnerabilityStatusTagColor } from '../../../utils/vulnerabilityStatus';
import { resolutionLabel, syncStatusLabel } from './labels';

/**
 * 统一标签基元：队列、概览、详情、看板都从这里取词与色，保证同一个概念只有一种写法。
 * 严重程度 / 处理状态沿用既有词表函数；「下一步」与引擎判定、AI 结论的词表见 utils/nextStep.ts。
 */

const tagStyle = (tokens: ThemeTokens): React.CSSProperties => ({
  margin: 0,
  fontSize: 11,
  lineHeight: '18px',
  borderRadius: 4,
  borderColor: tokens.color.border.default,
});

export const SeverityTag: React.FC<{ severity?: string | null; style?: React.CSSProperties }> = ({ severity, style }) => {
  const tokens = useThemeTokens();
  const key = (severity || '').trim().toUpperCase();
  return (
    <span
      data-sev={key || 'UNKNOWN'}
      style={{
        ...getSeverityTagStyle(tokens, severity),
        ...tagStyle(tokens),
        display: 'inline-flex',
        alignItems: 'center',
        gap: 5,
        padding: '0 6px',
        fontFamily: 'var(--font-mono, ui-monospace, monospace)',
        fontVariantNumeric: 'tabular-nums',
        ...style,
      }}
    >
      <span aria-hidden style={{ width: 6, height: 6, borderRadius: '50%', background: 'currentColor', flex: 'none 0 0 auto' }} />
      {severityLabel(severity)}
    </span>
  );
};

export const StatusTag: React.FC<{
  status?: string | null;
  resolutionType?: string | null;
  regressionCount?: number | null;
}> = ({ status, resolutionType, regressionCount }) => {
  const tokens = useThemeTokens();
  return (
    <Space size={4}>
      <Tag color={vulnerabilityStatusTagColor(status)} style={tagStyle(tokens)}>
        {vulnerabilityStatusLabel(status ?? undefined)}
      </Tag>
      {resolutionType === 'manual_closed' && (
        <Tooltip title="未经扫描验证，建议改为提交复测">
          <Tag color="warning" style={tagStyle(tokens)}>
            未经复测
          </Tag>
        </Tooltip>
      )}
      {(regressionCount ?? 0) > 0 && (
        <Tooltip title="修复后再次被报出的次数；重开是事件，不是状态">
          <Tag color="warning" style={tagStyle(tokens)}>
            已重开 ×{regressionCount}
          </Tag>
        </Tooltip>
      )}
    </Space>
  );
};

const NEXT_STEP_COLOR: Record<NextStep, string> = {
  priority_confirm: 'blue',
  pending_reverify: 'cyan',
  suspected_fp: 'default',
  divergent: 'warning',
  needs_human: 'purple',
  pending_ai: 'geekblue',
  pending_notify: 'gold',
  pending_retest: 'orange',
  follow_up: 'default',
  disposed: 'default',
};

export const NextStepTag: React.FC<{ step: NextStep; note?: string; bucket?: NextStepReason }> = ({ step, note, bucket }) => {
  const tokens = useThemeTokens();
  const label =
    bucket && bucket !== 'none' && step === 'needs_human'
      ? `${NEXT_STEP_LABELS[step]} · ${NEXT_STEP_REASON_LABELS[bucket]}`
      : NEXT_STEP_LABELS[step];
  return (
    <Tooltip title={note || undefined}>
      <Tag color={NEXT_STEP_COLOR[step] ?? 'default'} style={tagStyle(tokens)}>
        {label}
      </Tag>
    </Tooltip>
  );
};

export const ReasonBucketTag: React.FC<{ bucket: NextStepReason }> = ({ bucket }) => {
  const tokens = useThemeTokens();
  if (bucket === 'none') return null;
  return <Tag style={tagStyle(tokens)}>{NEXT_STEP_REASON_LABELS[bucket]}</Tag>;
};

export const VerdictTag: React.FC<{ verdict?: EngineVerdict | string | null; confidence?: number | null }> = ({
  verdict,
  confidence,
}) => {
  const tokens = useThemeTokens();
  const key = (verdict || '').toUpperCase() as EngineVerdict;
  if (!key || key === 'NONE') {
    return <Tag style={tagStyle(tokens)}>引擎未给出判定</Tag>;
  }
  const color =
    key === 'PROVEN'
      ? 'red'
      : key === 'CANDIDATE'
        ? 'orange'
        : key === 'SANITIZED'
          ? 'cyan'
          : key === 'NOT_REACHABLE'
            ? 'green'
            : 'default';
  const pct = confidence != null && confidence >= 0 ? ` ${Math.round(confidence * 100)}%` : '';
  return (
    <Tag color={color} style={{ ...tagStyle(tokens), fontVariantNumeric: 'tabular-nums' }}>
      {ENGINE_VERDICT_LABELS[key] ?? key}
      {pct}
    </Tag>
  );
};

const AI_COLOR: Record<AiVerdict, string> = {
  vulnerable: 'red',
  not_vulnerable: 'default',
  uncertain: 'gold',
  pending: 'default',
  unaudited: 'default',
  failed: 'warning',
  exempt: 'cyan',
};

export const AiConclusionTag: React.FC<{ verdict: AiVerdict }> = ({ verdict }) => {
  const tokens = useThemeTokens();
  return (
    <Tag color={AI_COLOR[verdict] ?? 'default'} style={tagStyle(tokens)}>
      {aiVerdictLabel(verdict)}
    </Tag>
  );
};

export const SyncStatusTag: React.FC<{ status?: string | null; error?: string | null }> = ({ status, error }) => {
  const tokens = useThemeTokens();
  const key = (status || '').toLowerCase();
  const color =
    key === 'synced'
      ? 'green'
      : key === 'failed'
        ? 'red'
        : key === 'partial'
          ? 'orange'
          : key === 'pending'
            ? 'processing'
            : 'default';
  return (
    <Tooltip title={error || undefined}>
      <Tag color={color} style={tagStyle(tokens)}>
        {syncStatusLabel(status)}
      </Tag>
    </Tooltip>
  );
};

export const ResolutionTag: React.FC<{ resolution?: string | null; status?: string | null }> = ({ resolution, status }) => {
  const label = resolutionLabel(resolution);
  if (!label || (status || '') !== 'fixed') return null;
  return <Tag style={{ margin: 0, fontSize: 11, lineHeight: '18px' }}>{label}</Tag>;
};
