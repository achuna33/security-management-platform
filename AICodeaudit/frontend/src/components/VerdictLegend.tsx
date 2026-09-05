import React from 'react';
import { Tag, Typography } from 'antd';
import { VERDICT_LEGEND_ITEMS } from '../utils/verdictDisplay';

/**
 * 分析判定颜色图例：判定/颜色含义的集中说明处。
 * 悬停在列表"分析判定"表头的 ℹ 图标上即可看到；其他页面需要时直接复用本组件。
 */
const VerdictLegend: React.FC = () => (
  <div style={{ display: 'flex', flexDirection: 'column', gap: 8, maxWidth: 340 }}>
    {VERDICT_LEGEND_ITEMS.map((item) => (
      <div key={item.key} style={{ display: 'flex', alignItems: 'flex-start', gap: 8 }}>
        <Tag color={item.color} style={{ margin: 0, flexShrink: 0 }}>
          {item.label}
        </Tag>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {item.description}
        </Typography.Text>
      </div>
    ))}
    <Typography.Text type="secondary" style={{ fontSize: 12, marginTop: 4 }}>
      徽章上的百分比为引擎可信度（证据强度评分），与颜色（判定结论）是两个独立维度。
    </Typography.Text>
  </div>
);

export default VerdictLegend;
