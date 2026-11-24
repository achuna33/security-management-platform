import React, { useState } from 'react';
import { Tag, Typography } from 'antd';
import { describeExcluded, EXCLUDED_REASON_LABELS, type PatrolCoverageInfo } from './patrolCoverage';

/**
 * 覆盖漏斗的"未纳入"提示（TODO-227 / W1）：没巡检的入口有数量、有原因、有清单。
 * 数量与分项常驻；清单按需展开（未纳入可达数十上百条，不默认铺开）。
 * 旧批次摘要没有 coverage 字段、或本批无未纳入时不渲染。
 */
type Props = { coverage?: PatrolCoverageInfo | null; style?: React.CSSProperties };

const PatrolCoverageNotice: React.FC<Props> = ({ coverage, style }) => {
  const [open, setOpen] = useState(false);
  const { total, parts } = describeExcluded(coverage);
  if (!coverage || total === 0) {
    return null;
  }
  const groups = (coverage.excluded ?? []).filter((group) => (group.count ?? 0) > 0);
  return (
    <span data-testid="patrol-coverage-notice" style={style}>
      <Typography.Text type="warning" style={{ fontSize: 12 }}>
        {' '}· 未纳入 {total}{parts ? `（${parts}）` : ''}
      </Typography.Text>
      <Typography.Link style={{ fontSize: 12, marginLeft: 6 }} onClick={() => setOpen(!open)}>
        {open ? '收起清单' : '查看清单'}
      </Typography.Link>
      {open && (
        <div style={{ marginTop: 6 }}>
          {groups.map((group) => (
            <div key={group.reason} style={{ marginBottom: 4 }}>
              <Tag color="default" style={{ marginInlineEnd: 6 }}>
                {EXCLUDED_REASON_LABELS[group.reason] ?? group.reason} {group.count}
              </Tag>
              <span style={{ display: 'inline-flex', flexWrap: 'wrap', gap: '2px 12px', fontSize: 12 }}>
                {(group.entries ?? []).map((entry) => (
                  <code key={entry} style={{ fontSize: 12 }}>{entry}</code>
                ))}
              </span>
            </div>
          ))}
        </div>
      )}
    </span>
  );
};

export default PatrolCoverageNotice;
