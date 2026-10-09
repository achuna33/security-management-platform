/**
 * TODO-095 黑板摘要行（零门槛入口）——项目内常驻一行黑板健康度。
 * 数据：GET /api/blackboard/summary（全局：∪ 图是世界模型，跨项目）。
 * 展示：黑板：N 方法 · M 边 · 修边 K；悬停 Popover 展开来源分布与判定分布。
 * 失败静默（返回 null），不打扰宿主页面。两处复用：缺陷复核页任务条 + 执行黑板弹窗头。
 */
import React from 'react';
import { Popover, Spin, Tag } from 'antd';
import { ArrowRightOutlined, PartitionOutlined } from '@ant-design/icons';
import { get } from '../utils/api';

interface BlackboardSummary {
  methods?: number;
  edges?: number;
  entryPoints?: number;
  byOrigin?: Record<string, number> | null;
  verdicts?: Record<string, number> | null;
}

const ORIGIN_LABEL: Record<string, string> = {
  SAST_SEEDED: 'SAST 引擎边',
  LEGACY: '存量迁移边',
  LLM_PROPOSED: '模型修边',
  UNMARKED: '未标记',
};

const VERDICT_LABEL: Record<string, string> = {
  CONFIRMED: '确认',
  REFUTED: '否决',
  INCONCLUSIVE: '存疑',
};

const BlackboardSummaryBadge: React.FC<{ compact?: boolean; onClick?: () => void }> = ({ compact, onClick }) => {
  const [summary, setSummary] = React.useState<BlackboardSummary | null>(null);
  const [failed, setFailed] = React.useState(false);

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
        <Spin size="small" /> 黑板…
      </span>
    );
  }

  const llmEdges = Number(summary.byOrigin?.LLM_PROPOSED ?? 0);
  const originRows = Object.entries(summary.byOrigin ?? {})
    .sort((a, b) => b[1] - a[1])
    .map(([k, v]) => ({ key: k, label: ORIGIN_LABEL[k] ?? k, value: v }));
  const verdictRows = Object.entries(summary.verdicts ?? {})
    .filter(([k]) => VERDICT_LABEL[k])
    .map(([k, v]) => ({ label: VERDICT_LABEL[k], value: v }));

  const content = (
    <div style={{ minWidth: 220 }}>
      <div style={{ fontWeight: 600, marginBottom: 6 }}>∪ 调用图黑板</div>
      {originRows.map((r) => (
        <div key={r.key} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, lineHeight: '22px' }}>
          <span style={{ color: '#8c8c8c' }}>{r.label}</span>
          <span style={{ fontVariantNumeric: 'tabular-nums' }}>{r.value.toLocaleString()}</span>
        </div>
      ))}
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, lineHeight: '22px' }}>
        <span style={{ color: '#8c8c8c' }}>入口（EntryPoint）</span>
        <span style={{ fontVariantNumeric: 'tabular-nums' }}>{Number(summary.entryPoints ?? 0).toLocaleString()}</span>
      </div>
      {verdictRows.length > 0 && (
        <>
          <div style={{ fontWeight: 600, margin: '8px 0 2px' }}>链级判定</div>
          {verdictRows.map((r) => (
            <div key={r.label} style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, lineHeight: '22px' }}>
              <span style={{ color: '#8c8c8c' }}>{r.label}</span>
              <span style={{ fontVariantNumeric: 'tabular-nums' }}>{r.value.toLocaleString()}</span>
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
        title={onClick ? '点击打开当前选中漏洞的黑板链图' : undefined}
        style={{
          display: 'inline-flex',
          alignItems: 'center',
          gap: 4,
          cursor: 'pointer',
          fontSize: compact ? 12 : 13,
          padding: '2px 8px',
          borderRadius: 6,
          border: onClick ? '1px solid #d9d9d9' : '1px solid transparent',
          background: onClick ? '#fafafa' : 'transparent',
          transition: 'all .2s',
        }}
        onMouseEnter={(e) => {
          if (onClick) {
            e.currentTarget.style.borderColor = '#91caff';
            e.currentTarget.style.background = '#e6f4ff';
          }
        }}
        onMouseLeave={(e) => {
          if (onClick) {
            e.currentTarget.style.borderColor = '#d9d9d9';
            e.currentTarget.style.background = '#fafafa';
          }
        }}
      >
        <PartitionOutlined style={{ color: '#1677ff' }} />
        黑板：
        <span style={{ fontVariantNumeric: 'tabular-nums' }}>{Number(summary.methods ?? 0).toLocaleString()}</span> 方法 ·
        <span style={{ fontVariantNumeric: 'tabular-nums' }}>{Number(summary.edges ?? 0).toLocaleString()}</span> 边 ·
        修边
        <Tag color={llmEdges > 0 ? 'orange' : 'default'} style={{ marginInlineEnd: 0, fontSize: 11, lineHeight: '18px' }}>
          {llmEdges}
        </Tag>
        {onClick && <ArrowRightOutlined style={{ fontSize: 11, color: '#8c8c8c' }} />}
      </span>
    </Popover>
  );
};

export default BlackboardSummaryBadge;
