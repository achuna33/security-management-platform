import React from 'react';
import { Divider, Tag, Typography } from 'antd';
import { VERDICT_LEGEND_ITEMS } from '../utils/verdictDisplay';
import { CHAIN_VERDICT_META, REFUTE_REASON_LABELS } from '../utils/chainDispositions';

/**
 * 分析判定颜色图例：判定/颜色含义的集中说明处。
 * 悬停在列表"分析判定"表头的 ℹ 图标上即可看到；其他页面需要时直接复用本组件。
 * S2/TODO-070：追加「链级处置」词条（与引擎判定并立的第二判定维度，词表集中在
 * utils/chainDispositions，与后端 audit-chain-v1 契约对齐）。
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
    <Divider style={{ margin: '4px 0' }} />
    <Typography.Text strong style={{ fontSize: 12 }}>
      链级处置（AI 审计对该漏洞每条调用链的结论）
    </Typography.Text>
    {(Object.keys(CHAIN_VERDICT_META) as Array<keyof typeof CHAIN_VERDICT_META>).map((key) => (
      <div key={key} style={{ display: 'flex', alignItems: 'flex-start', gap: 8 }}>
        <Tag color={CHAIN_VERDICT_META[key].color} style={{ margin: 0, flexShrink: 0 }}>
          {CHAIN_VERDICT_META[key].label}
        </Tag>
        <Typography.Text type="secondary" style={{ fontSize: 12 }}>
          {CHAIN_VERDICT_META[key].description}
        </Typography.Text>
      </div>
    ))}
    <Typography.Text type="secondary" style={{ fontSize: 12 }}>
      否决原因：{Object.values(REFUTE_REASON_LABELS).join(' / ')}。已否决的链必须给出
      file:line 证据，缺失即触发超集校验追问。
    </Typography.Text>
  </div>
);

export default VerdictLegend;
