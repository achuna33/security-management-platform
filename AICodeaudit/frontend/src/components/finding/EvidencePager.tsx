import React from 'react';
import { Button, Space, Tooltip, Typography } from 'antd';
import type { EvidenceNav } from '../../utils/evidenceNav';
import { EVIDENCE_NAV_KEYS_HINT, nextNavItem, prevNavItem } from '../../utils/evidenceNav';

export type EvidencePagerProps = {
  nav: EvidenceNav;
  onPrev: () => void;
  onNext: () => void;
};

/** 证据面板右上角的翻页：「第 i / N 条」+ 上一条 / 下一条；抽样核对时写明是抽样。 */
const EvidencePager: React.FC<EvidencePagerProps> = ({ nav, onPrev, onNext }) => (
  <Space size={6}>
    <Tooltip title={EVIDENCE_NAV_KEYS_HINT}>
      <Typography.Text
        type="secondary"
        style={{ fontSize: 12, fontVariantNumeric: 'tabular-nums' }}
        data-testid="evidence-pager-position"
      >
        {nav.kind === 'sample' ? `抽样核对 ${nav.index + 1}/${nav.items.length}` : `第 ${nav.index + 1} / ${nav.items.length} 条`}
      </Typography.Text>
    </Tooltip>
    <Button size="small" disabled={!prevNavItem(nav)} onClick={onPrev} aria-label="上一条" data-testid="evidence-prev">
      上一条
    </Button>
    <Button size="small" disabled={!nextNavItem(nav)} onClick={onNext} aria-label="下一条" data-testid="evidence-next">
      下一条
    </Button>
  </Space>
);

export default EvidencePager;
