/**
 * TODO-095 调用图摘要行（零门槛入口）——项目内常驻一行调用图健康度。
 * 数据：GET /api/blackboard/summary（全局：合并图是跨项目的世界模型）。
 * 展示：调用图：N 个方法 · N 条调用关系；审计模型补充的调用关系 > 0 时追加一个标签
 * （为 0 不显示）。悬停 Popover 展开来源分布与判定分布。
 * 失败静默（返回 null），不打扰宿主页面。两处复用：漏洞审计页任务条 + 执行过程弹窗头。
 * 面向用户的文案不出现「黑板 / 修边 / ∪ 图」等内部叫法。
 */
import React from 'react';
import { Popover, Spin, Tag } from 'antd';
import { ArrowRightOutlined, PartitionOutlined } from '@ant-design/icons';
import { get } from '../utils/api';
import { useThemeTokens } from '../hooks/useThemeTokens';

interface BlackboardSummary {
  methods?: number;
  edges?: number;
  entryPoints?: number;
  byOrigin?: Record<string, number> | null;
  verdicts?: Record<string, number> | null;
}

/** 调用关系来源（边 origin）的用户可读名称 */
const ORIGIN_LABEL: Record<string, string> = {
  SAST_SEEDED: 'SAST 规则确认',
  LEGACY: '历史迁移',
  LLM_PROPOSED: '模型补充',
  UNMARKED: '未标注来源',
};

const VERDICT_LABEL: Record<string, string> = {
  CONFIRMED: '确认',
  REFUTED: '已否决',
  INCONCLUSIVE: '存疑',
};

const tabular: React.CSSProperties = { fontVariantNumeric: 'tabular-nums' };

const BlackboardSummaryBadge: React.FC<{ compact?: boolean; onClick?: () => void }> = ({ compact, onClick }) => {
  const tokens = useThemeTokens();
  const [summary, setSummary] = React.useState<BlackboardSummary | null>(null);
  const [failed, setFailed] = React.useState(false);
  const [hovered, setHovered] = React.useState(false);

  React.useEffect(() => {
    let cancelled = false;
    get<BlackboardSummary>('/api/blackboard/summary')
      .then((data) => {
        if (!cancelled) setSummary(data ?? null);
      })
      .catch(() => {
        if (!cancelled) setFailed(true);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  if (failed) return null;
  if (!summary) {
    return (
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12 }}>
        <Spin size="small" /> 调用图…
      </span>
    );
  }

  const llmEdges = Number(summary.byOrigin?.LLM_PROPOSED ?? 0);
  const originRows = Object.entries(summary.byOrigin ?? {})
    .sort((a, b) => b[1] - a[1])
    .map(([k, v]) => ({ key: k, label: ORIGIN_LABEL[k] ?? k, value: v }));
  const verdictRows = Object.entries(summary.verdicts ?? {})
    .filter(([k]) => VERDICT_LABEL[k])
    .map(([k, v]) => ({ key: k, label: VERDICT_LABEL[k], value: v }));

  const rowStyle: React.CSSProperties = {
    display: 'flex',
    justifyContent: 'space-between',
    fontSize: 12,
    lineHeight: '22px',
  };
  const rowLabelStyle: React.CSSProperties = { color: tokens.color.text.tertiary };

  const content = (
    <div style={{ minWidth: 220 }}>
      <div style={{ fontWeight: 600, marginBottom: 6 }}>调用图构成（全部项目）</div>
      <div style={{ ...rowStyle, color: tokens.color.text.tertiary }}>调用关系来源</div>
      {originRows.map((r) => (
        <div key={r.key} style={rowStyle}>
          <span style={rowLabelStyle}>{r.label}</span>
          <span style={tabular}>{r.value.toLocaleString()}</span>
        </div>
      ))}
      {llmEdges > 0 && (
        <div style={{ fontSize: 12, lineHeight: '20px', color: tokens.color.text.tertiary, marginTop: 2 }}>
          「模型补充」：审计模型提出、经代码证据复核后并入调用图的调用关系
        </div>
      )}
      <div style={rowStyle}>
        <span style={rowLabelStyle}>入口方法</span>
        <span style={tabular}>{Number(summary.entryPoints ?? 0).toLocaleString()}</span>
      </div>
      {verdictRows.length > 0 && (
        <>
          <div style={{ fontWeight: 600, margin: '8px 0 2px' }}>链级判定</div>
          {verdictRows.map((r) => (
            <div key={r.key} style={rowStyle}>
              <span style={rowLabelStyle}>{r.label}</span>
              <span style={tabular}>{r.value.toLocaleString()}</span>
            </div>
          ))}
        </>
      )}
    </div>
  );

  return (
    <Popover content={content} placement="bottomLeft" trigger={onClick ? ['hover'] : ['hover', 'click']}>
      <span
        onClick={onClick}
        title={onClick ? '点击打开当前选中漏洞的调用链路图' : undefined}
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: 4,
          cursor: 'pointer',
          fontSize: compact ? 12 : 13,
          padding: '2px 8px',
          borderRadius: 6,
          border: onClick
            ? `1px solid ${hovered ? tokens.color.primary : tokens.color.border.default}`
            : '1px solid transparent',
          background: onClick
            ? (hovered ? tokens.color.interactive.selectedBg : tokens.color.bg.muted)
            : 'transparent',
          transition: 'all .2s',
        }}
        onMouseEnter={() => setHovered(true)}
        onMouseLeave={() => setHovered(false)}
      >
        <PartitionOutlined style={{ color: tokens.color.primary }} />
        调用图：
        <span style={tabular}>{Number(summary.methods ?? 0).toLocaleString()}</span> 个方法 ·
        <span style={tabular}>{Number(summary.edges ?? 0).toLocaleString()}</span> 条调用关系
        {llmEdges > 0 && (
          <Tag color="orange" style={{ marginInlineEnd: 0, fontSize: 11, lineHeight: '18px' }}>
            模型补充 {llmEdges.toLocaleString()} 条
          </Tag>
        )}
        {onClick && <ArrowRightOutlined style={{ fontSize: 11, color: tokens.color.text.tertiary }} />}
      </span>
    </Popover>
  );
};

export default BlackboardSummaryBadge;
